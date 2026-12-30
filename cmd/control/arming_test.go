package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestArmCooldown(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "secrets"), 0700); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	if e := reserveArm(dir, "a", at); e != nil {
		t.Fatal(e)
	}
	if reserveArm(dir, "b", at.Add(-time.Second)) == nil || reserveArm(dir, "b", at.Add(20*time.Minute)) == nil || reserveArm(dir, "a", at.Add(time.Hour)) == nil {
		t.Fatal("accepted stale arm")
	}
	if e := reserveArm(dir, "b", at.Add(21*time.Minute)); e != nil {
		t.Fatal(e)
	}
}
func TestDecisionReplay(t *testing.T) {
	dir := t.TempDir()
	if e := os.Mkdir(filepath.Join(dir, "secrets"), 0700); e != nil {
		t.Fatal(e)
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if reserveDecision(dir, a) != nil || reserveDecision(dir, b) != nil || reserveDecision(dir, a) == nil || reserveDecision(dir, "../x") == nil {
		t.Fatal("decision reuse")
	}
	before, e := releaseEpoch(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, "secrets", "live.release"), []byte("release"), 0600); e != nil {
		t.Fatal(e)
	}
	after, e := releaseEpoch(dir)
	if e != nil || before == after {
		t.Fatal("release lost")
	}
}
func TestStrictLivePolicy(t *testing.T) {
	s := `{"Machine":"lab","Scope":"Scalpel","Application":"Training.exe","SHA256":"a","Destination":"203.0.113.8:443","Expires":"today","AllowOnce":false}`
	if e := checkPolicyFields([]byte(s)); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{s + "{}", strings.Replace(s, "Scope", "scope", 1), strings.Replace(s, "false", "null", 1), strings.Replace(s, "false", "false, \"AllowOnce\":true", 1), "{}"} {
		if checkPolicyFields([]byte(bad)) == nil {
			t.Fatal(bad)
		}
	}
}

func TestArmLifecycle(t *testing.T) {
	for _, action := range []string{"cancel", "dispatch", "expire", "interrupt"} {
		t.Run(action, func(t *testing.T) {
			root := t.TempDir()
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			must(os.Mkdir(filepath.Join(root, "secrets"), 0700))
			at := time.Now().UTC()
			r := armRecord{Key: "fingerprint", ID: "first", Owner: "admin", State: "Waiting", At: at}
			must(reserveSession(root, r))
			if moveArm(root, "stale", "Cancel requested", "", at) == nil || moveArm(root, r.ID, "Canceled", "", at) == nil || moveArm(root, r.ID, "Expired", "", at) == nil {
				t.Fatal("invalid transition")
			}
			end := at.Add(10 * time.Minute)
			switch action {
			case "cancel":
				must(moveArm(root, r.ID, "Cancel requested", "", at))
				if moveArm(root, r.ID, "Dispatched", "d", at) == nil {
					t.Fatal("dispatched after cancellation")
				}
				must(moveArm(root, r.ID, "Canceled", "", at))
			case "dispatch":
				must(moveArm(root, r.ID, "Dispatched", "d", at))
				if moveArm(root, r.ID, "Cancel requested", "", at) == nil {
					t.Fatal("canceled after dispatch")
				}
				saved, e := readArm(root)
				must(e)
				if !saved.permits(r.ID, "d", "admin", r.Key, at) || saved.permits(r.ID, "d", "other", r.Key, at) || saved.permits(r.ID, "d", "admin", "changed", at) || saved.permits(r.ID, "d", "admin", r.Key, end) || saved.permits(r.ID, "other", "admin", r.Key, at) {
					t.Fatal("operator, decision, policy or expiry")
				}
				must(moveArm(root, r.ID, "Completed", "", at))
			case "expire":
				if moveArm(root, r.ID, "Dispatched", "d", end) == nil {
					t.Fatal("late dispatch")
				}
				must(moveArm(root, r.ID, "Expired", "", end))
			case "interrupt":
				must(moveArm(root, r.ID, "Interrupted", "", at))
			}
			if moveArm(root, r.ID, "Dispatched", "d", at) == nil {
				t.Fatal("replayed")
			}
			must(reserveArm(root, "different", at.Add(21*time.Minute)))
			if reserveArm(root, r.Key, at.Add(time.Hour)) == nil {
				t.Fatal("reused earlier fingerprint")
			}
		})
	}
}
