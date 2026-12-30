package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
	"winlock/internal/evidence"
)

func TestPlan(t *testing.T) {
	now := time.Now()
	s := evidence.Sample{At: now, Network: []evidence.Connection{{Remote: "203.0.113.42:443"}, {Remote: "192.168.1.2:22"}, {Remote: "[::1]:443"}}}
	if _, err := plan(s, "203.0.113.42", now); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"203.0.113.43", "203.0.113.42/24", "192.168.1.2", "::1", ""} {
		if _, err := plan(s, ip, now); err == nil {
			t.Fatal(ip)
		}
	}
	for _, delta := range []time.Duration{-time.Second, 3 * time.Minute} {
		if _, err := plan(s, "203.0.113.42", now.Add(delta)); err == nil {
			t.Fatal(delta)
		}
	}
}
func TestRecovery(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := repair(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || evidence.ValidatePolicy(data) != nil {
		t.Fatal(err)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "policy-backup-*"))
	if len(matches) != 1 {
		t.Fatal(matches)
	}
	old, err := os.ReadFile(matches[0])
	if err != nil || string(old) != "invalid" {
		t.Fatal(err)
	}
	if repair(dir) == nil {
		t.Fatal("overwrote a valid policy")
	}
}
