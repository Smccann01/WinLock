package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
	"winlock/internal/records"
)

// A heartbeat is evidence of a recent evaluation, never authority to act.
// Separate records allow concurrent shadow controllers without hiding an arm.
type watchSession struct {
	ID, Mode, Owner     string
	Heartbeat, Deadline time.Time
}
type watchState struct {
	Arm           *armRecord
	Sessions      []watchSession
	Uncertain     bool
	CooldownUntil *time.Time
}

func (s watchSession) path(dir string) string {
	return filepath.Join(dir, "secrets", "watch-"+s.ID+".json")
}
func newWatch(mode, owner string, deadline time.Time) watchSession {
	return watchSession{ID: rand.Text(), Mode: mode, Owner: owner, Deadline: deadline.UTC()}
}
func (s watchSession) publish(dir string, now time.Time) error {
	s.Heartbeat = now.UTC()
	dest := s.path(dir)
	f, err := os.CreateTemp(filepath.Dir(dest), ".watch-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = errors.Join(json.NewEncoder(f).Encode(s), f.Close()); err != nil {
		return err
	}
	return records.Replace(f.Name(), dest)
}
func readWatchState(dir string, now time.Time) (v watchState) {
	root := filepath.Join(dir, "secrets")
	entries, err := os.ReadDir(root)
	if err != nil {
		v.Uncertain = true
		return
	}
	for _, item := range entries {
		name := item.Name()
		if name != "live-arm.json" && !(strings.HasPrefix(name, "watch-") && strings.HasSuffix(name, ".json")) {
			continue
		}
		info, e := item.Info()
		if e != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
			v.Uncertain = true
			continue
		}
		b, e := os.ReadFile(filepath.Join(root, name))
		if e != nil {
			v.Uncertain = true
			continue
		}
		if name == "live-arm.json" {
			var arm armRecord
			if json.Unmarshal(b, &arm) != nil || arm.Key == "" || arm.At.IsZero() || arm.At.After(now) {
				v.Uncertain = true
				continue
			}
			if arm.ID != "" {
				v.Arm = &arm
			}
			until := arm.At.Add(21 * time.Minute)
			if until.After(now) {
				v.CooldownUntil = &until
			}
			continue
		}
		var s watchSession
		if json.Unmarshal(b, &s) != nil || s.ID == "" || name != "watch-"+s.ID+".json" || s.Owner == "" || (s.Mode != "arm-once" && s.Mode != "shadow") || s.Heartbeat.IsZero() || s.Heartbeat.After(now) || !s.Deadline.After(s.Heartbeat) {
			v.Uncertain = true
			continue
		}
		if !s.Deadline.After(now) {
			continue
		}
		if now.Sub(s.Heartbeat) > 15*time.Second || len(v.Sessions) >= 16 {
			v.Uncertain = true
			continue
		}
		v.Sessions = append(v.Sessions, s)
	}
	return
}
