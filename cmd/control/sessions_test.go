package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWatchStatus(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	if !readWatchState(dir, now).Uncertain {
		t.Fatal("missing secrets")
	}
	if err := os.Mkdir(filepath.Join(dir, "secrets"), 0700); err != nil {
		t.Fatal(err)
	}
	if v := readWatchState(dir, now); v.Uncertain || len(v.Sessions) != 0 {
		t.Fatal(v)
	}
	if err := reserveArm(dir, "fixture", now); err != nil {
		t.Fatal(err)
	}
	a := newWatch("arm-once", "operator", now.Add(10*time.Minute))
	b := newWatch("shadow", "operator", now.Add(time.Hour))
	for _, s := range []watchSession{a, b} {
		if err := s.publish(dir, now); err != nil {
			t.Fatal(err)
		}
	}
	v := readWatchState(dir, now)
	if v.Uncertain || len(v.Sessions) != 2 || v.CooldownUntil == nil || !v.CooldownUntil.Equal(now.Add(time.Minute*21)) {
		t.Fatal(v)
	}
	if err := b.publish(dir, now.Add(20*time.Second)); err != nil {
		t.Fatal(err)
	}
	v = readWatchState(dir, now.Add(21*time.Second))
	if !v.Uncertain || len(v.Sessions) != 1 || v.Sessions[0].ID != b.ID {
		t.Fatal(v)
	}
	v = readWatchState(dir, now.Add(time.Hour))
	if v.Uncertain || v.CooldownUntil != nil || len(v.Sessions) != 0 {
		t.Fatal(v)
	}
	if err := os.WriteFile(a.path(dir), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if !readWatchState(dir, now.Add(time.Hour)).Uncertain {
		t.Fatal("invalid session hidden")
	}
}
