package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"winlock/internal/layout"
	"winlock/internal/operations"
)

func (a *Admin) readArmReview(root string) (v operations.ArmReview, err error) {
	if a.reconciliation != "" || recovery(root) == "Check required" {
		return v, errors.New("resolve recovery before arming")
	}
	if state, e := serviceAction(root, "status"); e != nil || state != "Running" {
		return v, errors.New("monitoring service unavailable")
	}
	raw, e := a.controller(root, "live", "arm-review")
	if e != nil {
		return v, e
	}
	if json.Unmarshal([]byte(raw), &v) != nil || len(v.Fingerprint) != 64 || v.Operator == "" || v.Application == "" || len(v.Digest) != 64 || v.Endpoint == "" || v.Recovery == "" || v.Limit <= 0 || v.Limit > 48 {
		return v, errors.New("incomplete pilot review")
	}
	return v, nil
}
func (a *Admin) PreviewArm() (operations.ArmReview, error) {
	var empty operations.ArmReview
	if !a.busy.TryLock() {
		return empty, errors.New("another action is in progress")
	}
	defer a.busy.Unlock()
	a.armPreview = empty
	root, e := managedRoot()
	if e != nil {
		return empty, e
	}
	v, e := a.readArmReview(root)
	if e != nil {
		return empty, e
	}
	v.Ticket = rand.Text()
	v.ReviewExpires = time.Now().UTC().Add(2 * time.Minute)
	a.armPreview = v
	return v, nil
}
func (a *Admin) DiscardArm(key string) {
	if !a.busy.TryLock() {
		return
	}
	defer a.busy.Unlock()
	if a.armPreview.Ticket == key {
		a.armPreview = operations.ArmReview{}
	}
}
func (a *Admin) ConfirmArm(key, reason string) (id string, err error) {
	if !a.busy.TryLock() {
		return "", errors.New("another action is in progress")
	}
	defer a.busy.Unlock()
	v, e := takeArm(&a.armPreview, key, reason, time.Now())
	if e != nil {
		return "", e
	}
	root, e := managedRoot()
	if e != nil {
		return "", e
	}
	check := func() error {
		fresh, e := a.readArmReview(root)
		if e != nil {
			return e
		}
		fresh.Ticket = v.Ticket
		fresh.ReviewExpires = v.ReviewExpires
		if fresh != v || !time.Now().Before(v.ReviewExpires) {
			return errors.New("one-shot approval changed or expired")
		}
		return nil
	}
	if e = check(); e != nil {
		return "", e
	}
	session := rand.Text()
	log, e := os.OpenFile(filepath.Join(root, "secrets", "admin.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return "", e
	}
	defer log.Close()
	record := func(state string) error {
		if e := json.NewEncoder(log).Encode(map[string]any{"at": time.Now().UTC(), "operator": v.Operator, "action": "Arm once", "target": v.Endpoint, "note": reason, "state": state, "session": session, "fingerprint": v.Fingerprint}); e != nil {
			return e
		}
		return log.Sync()
	}
	if e = record("requested"); e != nil {
		return "", e
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, record("declined or start unconfirmed"))
		}
	}()
	prompt := fmt.Sprintf("Authorize one automatic Scalpel restriction on %s?\nMay trigger immediately. Wait up to 10 minutes, even if the dashboard closes. No automatic retry.\n%s\nSHA-256 %s\nObserved endpoint %s · new outbound TCP on ALL ports to that IP for every instance at this path, up to %d seconds. Existing sessions may continue.\nRecovery %s\nOperator %s\nFingerprint %s\nReason · %s\nCancel while waiting or release after dispatch. Cooldown 21 minutes from reservation.", v.Machine, v.Application, v.Digest, v.Endpoint, v.Limit, v.Recovery, v.Operator, v.Fingerprint, reason)
	if e = approveNetwork(prompt); e != nil {
		return "", e
	}
	if e = check(); e != nil {
		return "", e
	}
	if e = record("approved"); e != nil {
		return "", e
	}
	cmd := exec.Command(filepath.Join(layout.Binaries(root), "control.exe"), "live", "arm-once", v.Fingerprint, session, v.ReviewExpires.Format(time.RFC3339Nano))
	cmd.Dir = root
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if e = cmd.Start(); e != nil {
		return "", e
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timeout := time.NewTimer(18 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case e := <-done:
			if e != nil {
				return "", fmt.Errorf("controller exited. Check recovery: %w %s", e, stderr.String())
			}
			return session, nil
		case <-timeout.C:
			return "", errors.New("start unconfirmed. Controller may still act. Check status and pause live defense if needed")
		case <-time.After(250 * time.Millisecond):
			var state struct{ ID string }
			b, e := os.ReadFile(filepath.Join(root, "secrets", "live-arm.json"))
			if e == nil && json.Unmarshal(b, &state) == nil && state.ID == session {
				return session, nil
			}
		}
	}
}
func (a *Admin) CancelArm(id string) error {
	root, e := managedRoot()
	if e != nil {
		return e
	}
	if len(id) != 26 {
		return errors.New("invalid session")
	}
	_, e = a.controller(root, "live", "cancel-arm", id)
	return e
}
