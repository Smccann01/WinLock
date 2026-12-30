package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
	"winlock/internal/records"
)

type armRecord struct {
	Key, ID, Owner, State, Decision string
	At                              time.Time
}

// Caller holds the setup/response lock. Consumed before waiting for evidence.
// Reserve the entire wait, lease, and cooldown even on interruption.
func armPath(dir string) string { return filepath.Join(dir, "secrets", "live-arm.json") }
func armUsed(dir, key string) string {
	return filepath.Join(dir, "secrets", fmt.Sprintf("arm-used-%x", sha256.Sum256([]byte(key))))
}
func readArm(dir string) (r armRecord, e error) {
	data, e := os.ReadFile(armPath(dir))
	if e != nil {
		return r, e
	}
	if json.Unmarshal(data, &r) != nil || r.Key == "" || r.At.IsZero() {
		return r, errors.New("invalid reservation")
	}
	return r, nil
}
func availableArm(dir, key string, at time.Time) error {
	old, e := readArm(dir)
	if e == nil {
		if old.Key == key || at.Before(old.At.Add(21*time.Minute)) {
			return errors.New("arm consumed or in cooldown. Require a new fingerprint and 21 minutes from reservation")
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	if _, e = os.Stat(armUsed(dir, key)); !os.IsNotExist(e) {
		return errors.New("fingerprint previously consumed or unavailable")
	}
	return nil
}
func reserveArm(dir, key string, at time.Time) error {
	return reserveSession(dir, armRecord{Key: key, At: at.UTC()})
}
func reserveSession(dir string, r armRecord) error {
	if e := availableArm(dir, r.Key, r.At); e != nil {
		return e
	}
	f, e := os.OpenFile(armUsed(dir, r.Key), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	if e = errors.Join(f.Sync(), f.Close()); e != nil {
		return e
	}
	return saveArm(dir, r)
}

// Caller holds the response lock. Cancellation and dispatch are mutually exclusive.
func moveArm(dir, id, next, decision string, now time.Time) error {
	r, e := readArm(dir)
	if e != nil {
		return e
	}
	if id == "" || r.ID != id {
		return errors.New("one-shot session changed")
	}
	valid := false
	switch next {
	case "Cancel requested":
		valid = r.State == "Waiting"
	case "Canceled":
		valid = r.State == "Cancel requested"
	case "Dispatched":
		valid = r.State == "Waiting" && decision != "" && !now.Before(r.At) && now.Before(r.At.Add(10*time.Minute))
	case "Completed":
		valid = r.State == "Dispatched"
	case "Expired":
		valid = r.State == "Waiting" && !now.Before(r.At.Add(10*time.Minute))
	case "Interrupted":
		valid = r.State == "Waiting" || r.State == "Dispatched" || r.State == "Cancel requested"
	}
	if !valid {
		return errors.New("one-shot state changed. Check recovery and release any active restriction")
	}
	r.State = next
	if next == "Dispatched" {
		r.Decision = decision
	}
	return saveArm(dir, r)
}
func saveArm(dir string, r armRecord) error {
	path := armPath(dir)
	f, e := os.CreateTemp(filepath.Dir(path), ".arm-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = errors.Join(json.NewEncoder(f).Encode(r), f.Sync(), f.Close()); e != nil {
		return e
	}
	return records.Replace(f.Name(), path)
}

// The release marker is an epoch, not a consumable flag. A second
// controller must never clear another response's pending release request.
func releaseEpoch(dir string) (string, error) {
	data, e := os.ReadFile(filepath.Join(dir, "secrets", "live.release"))
	if os.IsNotExist(e) {
		return "", nil
	}
	if e != nil || len(data) == 0 || len(data) > 128 {
		return "", errors.New("invalid live release marker")
	}
	return string(data), nil
}
func reserveDecision(dir, key string) error {
	if len(key) != 64 {
		return errors.New("invalid live decision")
	}
	if _, e := hex.DecodeString(key); e != nil {
		return e
	}
	f, e := os.OpenFile(filepath.Join(dir, "secrets", "used-"+key), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return errors.New("decision already consumed or ledger unavailable")
	}
	return errors.Join(f.Sync(), f.Close())
}

// Go JSON otherwise accepts duplicated or differently cased field names.
func checkPolicyFields(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	start, e := d.Token()
	if e != nil || start != json.Delim('{') {
		return errors.New("expected live policy object")
	}
	seen := map[string]bool{}
	for d.More() {
		k, e := d.Token()
		key, ok := k.(string)
		if e != nil || !ok || seen[key] {
			return errors.New("duplicate policy field")
		}
		switch key {
		case "Machine", "Scope", "Application", "SHA256", "Destination", "Expires", "AllowOnce":
		default:
			return errors.New("unknown live policy field")
		}
		seen[key] = true
		var raw json.RawMessage
		if d.Decode(&raw) != nil || string(raw) == "null" {
			return errors.New("invalid live policy field")
		}
	}
	if _, e = d.Token(); e != nil || len(seen) != 7 || d.Decode(new(any)) != io.EOF {
		return errors.New("expected seven live policy fields")
	}
	return nil
}

func (r armRecord) permits(id, decision, owner, key string, now time.Time) bool {
	return r.State == "Dispatched" && r.ID == id && id != "" && decision != "" && decision == r.Decision && r.Owner == owner && r.Key == key && !now.Before(r.At) && now.Before(r.At.Add(10*time.Minute))
}
