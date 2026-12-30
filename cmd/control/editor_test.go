package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"winlock/internal/operations"
)

func TestPolicyEditor(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "secrets")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	old, err := editorStateFor(dir)
	if err != nil || old.Policy != nil {
		t.Fatal(old, err)
	}
	now := time.Now().UTC()
	draft := operations.PolicyDraft{Revision: old.Revision, Scope: "Scalpel", Destination: "203.0.113.42:9443", Recovery: "10.0.0.74:9444", Protected: []string{"10.0.0.0/8"}, Minutes: 60, MaxSeconds: 25, Reason: "Local test"}
	edit := operations.PolicyEdit{Draft: draft, Application: "Training.exe", SHA256: strings.Repeat("a", 64), Reviewed: now.Unix()}
	for name, mutate := range map[string]func(*operations.PolicyDraft){
		"no reason":        func(d *operations.PolicyDraft) { d.Reason = " " },
		"stale":            func(d *operations.PolicyDraft) { d.Revision = "old" },
		"invalid scope":    func(d *operations.PolicyDraft) { d.Scope = "All" },
		"private target":   func(d *operations.PolicyDraft) { d.Destination = "192.168.1.23:443" },
		"management":       func(d *operations.PolicyDraft) { d.Destination = "203.0.113.42:3389" },
		"protected":        func(d *operations.PolicyDraft) { d.Protected = []string{"10.0.0.0/8", "203.0.113.0/24"} },
		"missing coverage": func(d *operations.PolicyDraft) { d.Protected = []string{"192.168.0.0/16"} },
		"invalid prefix":   func(d *operations.PolicyDraft) { d.Protected = []string{"10.0.0.1/8"} },
		"duplicates":       func(d *operations.PolicyDraft) { d.Protected = []string{"10.0.0.0/8", "10.0.0.0/8"} },
		"local recovery":   func(d *operations.PolicyDraft) { d.Recovery = "127.0.0.1:9444"; d.Protected = []string{"127.0.0.1/32"} },
		"missing port":     func(d *operations.PolicyDraft) { d.Destination = "203.0.113.42" },
		"long":             func(d *operations.PolicyDraft) { d.MaxSeconds = 49 },
		"short":            func(d *operations.PolicyDraft) { d.MaxSeconds = 9 },
		"expiry":           func(d *operations.PolicyDraft) { d.Minutes = 1441 },
	} {
		t.Run(name, func(t *testing.T) {
			q := edit
			mutate(&q.Draft)
			if _, e := buildSettings(old, q, "host", now); e == nil {
				t.Fatal("accepted invalid draft")
			}
		})
	}
	if _, e := buildSettings(old, edit, "host", now.Add(121*time.Second)); e == nil {
		t.Fatal("stale preview")
	}
	s, e := buildSettings(old, edit, "host", now)
	if e != nil || s.limit() != 25 || s.Manual.AllowOnce || s.Manual.Scope != "Scalpel" {
		t.Fatal(s, e)
	}
	if err = writeSettings(dir, s, os.Rename); err != nil {
		t.Fatal(err)
	}
	stored, err := editorStateFor(dir)
	if err != nil || stored.Policy == nil || stored.Policy.AllowOnce || stored.Revision == old.Revision || stored.Safety.limit() != 25 {
		t.Fatal(stored, err)
	}
	if _, e = buildSettings(stored, edit, "host", now); e == nil {
		t.Fatal("stale revision")
	}
	edit.Draft.Revision = stored.Revision
	edit.Draft.Scope = "Shield"
	next, e := buildSettings(stored, edit, "host", now)
	if e != nil {
		t.Fatal(e)
	}
	interrupted := errors.New("interrupted replace")
	if e = writeSettings(dir, next, func(string, string) error { return interrupted }); !errors.Is(e, interrupted) {
		t.Fatal(e)
	}
	check, e := editorStateFor(dir)
	entries, _ := os.ReadDir(root)
	if e != nil || check.Revision != stored.Revision || len(entries) != 1 {
		t.Fatal("prior file changed or staging residue", e)
	}
	if e = writeSettings(dir, next, os.Rename); e != nil {
		t.Fatal(e)
	}
	check, e = editorStateFor(dir)
	if e != nil || check.Policy.Scope != "Shield" || check.Policy.AllowOnce {
		t.Fatal(e)
	}
	next.Manual.AllowOnce = true
	if err = writeSettings(dir, next, os.Rename); err == nil {
		t.Fatal("armed policy accepted")
	}
}

func TestLegacyPolicySuperseded(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "secrets")
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	s, e := decodeSafety([]byte(`{"protected":["10.0.0.0/8"],"recovery":"10.0.0.74:9444"}`))
	if e != nil || s.limit() != 48 {
		t.Fatal(e)
	}
	p := operations.LivePolicy{Machine: "host", Scope: "Scalpel", AllowOnce: true}
	raw, _ := json.Marshal(p)
	if e = os.WriteFile(filepath.Join(root, "live.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	legacy, e := savedPolicy(dir, s)
	if e != nil || !legacy.AllowOnce {
		t.Fatal(e)
	}
	p.AllowOnce = false
	s.Manual = &p
	selected, e := savedPolicy(dir, s)
	if e != nil || selected.AllowOnce {
		t.Fatal(e)
	}
}
