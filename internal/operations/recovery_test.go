package operations

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestPauseInvalidatesAndPersists(t *testing.T) {
	l := labReview(t)
	ticket := l.ticket(t, 0, "Approve simulation")
	s, e := Recovery(l.root, l.now, "Pause", "operator", 0)
	mustOK(t, e)
	if _, e = Protect(l.root, l.clock, ticket); e == nil {
		t.Fatal("accepted during pause")
	}
	next, e := Recovery(l.root, l.now, "Startup", "", 0)
	mustOK(t, e)
	if !next.Paused || slices.Contains(l.board(t).Items[0].Actions, "Approve simulation") {
		t.Fatal("pause lost")
	}
	if _, e = Recovery(l.root, l.now, "Resume", "operator", 0); e == nil {
		t.Fatal("stale resume")
	}
	_, e = Recovery(l.root, l.now, "Resume", "operator", s.Generation)
	mustOK(t, e)
	if _, e = Protect(l.root, l.clock, ticket); e == nil {
		t.Fatal("ticket survived pause cycle")
	}
}
func TestInterruptedSimulation(t *testing.T) {
	for _, mode := range []string{"before commit", "after commit", "timeout", "manual", "clock"} {
		t.Run(mode, func(t *testing.T) {
			l := labReview(t)
			r := l.ticket(t, 0, "Approve simulation")
			if mode == "before commit" {
				db, e := ledger(t.Context(), l.root)
				mustOK(t, e)
				// Fail after starting a simulated lease but before receipt commit.
				_, e = db.Exec("CREATE TRIGGER fail_receipt BEFORE INSERT ON receipts BEGIN SELECT RAISE(ABORT,'disk failure'); END")
				mustOK(t, e)
				db.Close()
			}
			_, e := Protect(l.root, l.clock, r)
			if mode == "before commit" {
				if e == nil {
					t.Fatal("receipt failure ignored")
				}
				s, e := Recovery(l.root, l.now, "Startup", "", 0)
				mustOK(t, e)
				if s.Active != "" || len(s.Events) != 0 || len(l.board(t).History) != 0 {
					t.Fatal(s)
				}
				return
			}
			mustOK(t, e)
			s, e := Recovery(l.root, l.now, "Status", "", 0)
			mustOK(t, e)
			if s.Active != r.ID || s.Until.Sub(l.now) != time.Minute {
				t.Fatal(s)
			}
			action := "Startup"
			switch mode {
			case "clock":
				l.now = l.now.Add(-time.Second)
				action = "Status"
			case "timeout":
				l.now = s.Until
				action = "Status"
			case "manual":
				s, e = Recovery(l.root, l.now, "Pause", "op", s.Generation)
				mustOK(t, e)
				if s.Active == "" {
					t.Fatal("pause hid recovery")
				}
				l.db.Close()
				mustOK(t, os.Remove(filepath.Join(l.root, "data", "observe.db")))
				action = "Release"
			}
			s, e = Recovery(l.root, l.now, action, "op", s.Generation)
			mustOK(t, e)
			if s.Active != "" || s.Paused != (mode == "manual" || mode == "clock") {
				t.Fatal(s)
			}
			again, e := Recovery(l.root, l.now, "Startup", "", 0)
			mustOK(t, e)
			if again.Generation != s.Generation || again.Active != "" {
				t.Fatal("replayed after restart")
			}
			if mode != "manual" && len(l.board(t).History) != 1 {
				t.Fatal("receipt lost")
			}
		})
	}
}
