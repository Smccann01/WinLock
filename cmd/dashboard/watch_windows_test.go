package main

import (
	"context"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"testing"
	"time"
	"winlock/internal/watch"
)

// Only run on a disposable lab installation. Never print raw inventory.
func TestNativeReview(t *testing.T) {
	if os.Getenv("WINLOCK_REVIEW_SMOKE") != "1" {
		t.Skip("requires disposable Windows installation")
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "WinLock")
	version, err := guard(root)
	if err != nil {
		t.Fatal(err)
	}
	state, err := serviceAction(root, "status")
	if err != nil || state != "Running" {
		t.Fatal(state, err)
	}
	t.Log("verified installed release", version, state)
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := watch.Capture{Mission: "Full review", At: time.Now().UTC()}
	db, err := watch.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg, err := watch.Settings(db)
	if err != nil {
		t.Fatal(err)
	}
	names, _ := watch.Sources(c.Mission, cfg.Policy)
	for _, name := range names {
		g := watch.Group{Name: name}
		if err := collectGroup(ctx, sys, root, &g); err != nil {
			g.Warning = err.Error()
			t.Errorf("%s: %v", name, err)
		}
		t.Logf("%s rows=%d", name, len(g.Rows))
		if name == "Services" {
			found := false
			for _, r := range g.Rows {
				if r.Name == "WinLock" && r.State == "Running" {
					found = true
				}
			}
			if !found {
				t.Error("WinLock absent from service inventory")
			}
		}
		if name == "Tasks" && len(g.Rows) == 0 {
			t.Error("no task files")
		}
		c.Groups = append(c.Groups, g)
	}
	watch.Compare(&c, cfg)
	req := watch.Request{Action: "create", Title: "Test review", Token: watch.Token(&c), Note: "temporary lab"}
	if err := watch.Apply(db, req, &c, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := watch.Evidence(db, 1); err != nil {
		t.Fatal(err)
	}
	req.Action = "approve"
	if err := watch.Apply(db, req, &c, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	cfg, err = watch.Settings(db)
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(filepath.Join(root, "canary.txt"))
	if err != nil {
		t.Fatal(err)
	}
	canary := filepath.Join(root, "canary.txt")
	if err = os.WriteFile(canary, append(original, []byte("lab drift")...), 0600); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := os.WriteFile(canary, original, 0600); e != nil {
			t.Error(e)
		}
	}()
	for _, want := range []int{1, 0} {
		if want == 0 {
			if err = os.WriteFile(canary, original, 0600); err != nil {
				t.Fatal(err)
			}
		}
		g := watch.Group{Name: "Files"}
		if err = collectGroup(ctx, sys, root, &g); err != nil {
			t.Fatal(err)
		}
		next := watch.Capture{Groups: []watch.Group{g}}
		watch.Compare(&next, cfg)
		if len(next.Changes) != want {
			t.Fatalf("expected %d differences, got %d", want, len(next.Changes))
		}
	}
	t.Log("case evidence, canary drift and restoration verified")
}

// Exercise the same service operations as Admin, on the isolated lab only.
func TestNativeMonitoringControls(t *testing.T) {
	if os.Getenv("WINLOCK_REVIEW_SMOKE") != "1" {
		t.Skip("requires disposable Windows installation")
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "WinLock")
	if _, err := guard(root); err != nil {
		t.Fatal(err)
	}
	if state, err := serviceAction(root, "status"); err != nil || state != "Running" {
		t.Fatal(state, err)
	}
	defer func() {
		if state, _ := serviceAction(root, "status"); state == "Stopped" {
			if _, err := serviceAction(root, "start"); err != nil {
				t.Error(err)
			}
		}
	}()
	for _, op := range []string{"stop", "start", "restart"} {
		if _, err = serviceAction(root, op); err != nil {
			t.Fatal(op, err)
		}
		want := "Running"
		if op == "stop" {
			want = "Stopped"
		}
		if state, err := serviceAction(root, "status"); err != nil || state != want {
			t.Fatal(op, state, err)
		}
		t.Log(op, want)
	}
}
