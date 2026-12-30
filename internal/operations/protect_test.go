package operations

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"winlock/internal/evidence"
)

type reviewLab struct {
	root string
	db   *sql.DB
	p    evidence.DecisionPolicy
	prev evidence.Sample
	now  time.Time
}

func mustOK(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func labReview(t *testing.T) *reviewLab {
	l := &reviewLab{root: t.TempDir(), now: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC), p: evidence.DefaultDecisions()}
	for _, d := range []string{"data", "secrets", "releases"} {
		mustOK(t, os.Mkdir(filepath.Join(l.root, d), 0700))
	}
	db, e := evidence.Open(filepath.Join(l.root, "data", "observe.db"))
	mustOK(t, e)
	l.db = db
	t.Cleanup(func() { db.Close() })
	l.p.Enabled = true
	l.p.Revision = 1
	l.p.Owner = "S-1-5-18"
	l.p.FileThreshold = 1
	l.p.FailureThreshold = 1
	l.policy(t)
	l.sample(t, "changed", true)
	return l
}
func (l *reviewLab) policy(t *testing.T) {
	raw, e := json.Marshal(l.p)
	mustOK(t, e)
	mustOK(t, os.WriteFile(filepath.Join(l.root, "secrets", "decisions.json"), raw, 0600))
}
func (l *reviewLab) sample(t *testing.T, value string, security bool) {
	s := evidence.Sample{At: l.now, Files: map[string]string{"training.ini": value}, SecurityRead: "Available"}
	if l.prev.At.IsZero() {
		s.Findings = []evidence.Finding{{Rule: "FIM-01", Change: &evidence.FileChange{Path: "training.ini", Before: "original", After: value}}}
		s.Events = []evidence.Event{{Source: "Identity", Time: l.now, Detail: "4625 · Record 11"}}
	}
	if !security {
		s.SecurityRead = "Access denied"
	}
	evidence.ApplyDecisions(filepath.Join(l.root, "secrets", "decisions.json"), l.prev, &s)
	mustOK(t, evidence.Save(l.db, s))
	l.prev = s
}
func (l *reviewLab) clock() time.Time { return l.now }
func (l *reviewLab) board(t *testing.T) ReviewBoard {
	b, e := Protect(l.root, l.clock, nil)
	mustOK(t, e)
	if len(b.Items) != 2 {
		t.Fatalf("expected two independent proposals: %+v", b)
	}
	return b
}
func (l *reviewLab) ticket(t *testing.T, i int, action string) *ReviewRequest {
	r := l.board(t).Items[i]
	var g Gate
	v, e := g.Prepare(l.now, "Protect", r.Row(), action, "investigating now")
	mustOK(t, e)
	v, id, e := g.Take(v.ID, l.now)
	mustOK(t, e)
	return &ReviewRequest{ID: r.ID, Identity: id, Operator: "operator", Preview: v}
}
func TestConcurrentProposalApproval(t *testing.T) {
	l := labReview(t)
	a := l.ticket(t, 0, "Approve simulation")
	b := l.ticket(t, 0, "Approve simulation")
	b.Operator = "second operator"
	var wg sync.WaitGroup
	var successes atomic.Int32
	for _, r := range []*ReviewRequest{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, e := Protect(l.root, l.clock, r); e == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	board := l.board(t)
	if successes.Load() != 1 || len(board.History) != 1 || board.Items[0].Status != "Simulated" || board.Items[1].Status != "Pending" {
		t.Fatal(board)
	}
	if _, e := Protect(l.root, l.clock, a); e == nil {
		t.Fatal("approval reused")
	}
}
func TestDeferredAndDeclined(t *testing.T) {
	l := labReview(t)
	r := l.ticket(t, 1, "Defer 5 minutes")
	_, e := Protect(l.root, l.clock, r)
	mustOK(t, e)
	if l.board(t).Items[1].Status != "Deferred" {
		t.Fatal("not deferred")
	}
	for range 5 {
		l.now = l.now.Add(time.Minute)
		l.sample(t, "changed", true)
	}
	b := l.board(t)
	if b.Items[1].Status != "Pending" || len(b.Items[1].Actions) != 2 || !b.Items[1].Expires.Equal(l.now.Add(10*time.Minute)) {
		t.Fatal(b)
	}
	stale := l.ticket(t, 1, "Approve simulation")
	_, e = Protect(l.root, l.clock, l.ticket(t, 1, "Decline proposal"))
	mustOK(t, e)
	if _, e = Protect(l.root, l.clock, stale); e == nil {
		t.Fatal("approved declined proposal")
	}
	if l.board(t).Items[1].Status != "Declined" {
		t.Fatal("missing decline")
	}
}
func TestInvalidatedProposals(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		idx          int
		update       func(*reviewLab)
	}{
		{"expiry", "Expired", 0, func(l *reviewLab) { l.now = l.now.Add(reviewLifetime) }},
		{"clock", "Stale", 0, func(l *reviewLab) { l.now = l.now.Add(-time.Minute) }},
		{"stale", "Stale", 1, func(l *reviewLab) { l.now = l.now.Add(3 * time.Minute) }},
		{"policy", "Superseded", 0, func(l *reviewLab) { l.p.Revision++; l.policy(t) }},
		{"fingerprint", "Superseded", 0, func(l *reviewLab) { l.now = l.now.Add(time.Minute); l.sample(t, "different", true) }},
		{"coverage", "Superseded", 1, func(l *reviewLab) { l.now = l.now.Add(time.Minute); l.sample(t, "changed", false) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := labReview(t)
			r := l.ticket(t, tc.idx, "Approve simulation")
			tc.update(l)
			if _, err := Protect(l.root, l.clock, r); err == nil {
				t.Fatal("approval accepted")
			}
			b := l.board(t)
			if len(b.History) != 0 || b.Items[tc.idx].Status != tc.status {
				t.Fatal(b)
			}
		})
	}
}
func TestProtectIntegrity(t *testing.T) {
	l := labReview(t)
	r := l.ticket(t, 0, "Approve simulation")
	if _, err := l.db.Exec("UPDATE samples SET digest=zeroblob(32)"); err != nil {
		t.Fatal(err)
	}
	if _, err := Protect(l.root, l.clock, r); err == nil {
		t.Fatal("accepted damaged sample")
	}
}

func TestProtectCancellation(t *testing.T) {
	l := labReview(t)
	row := l.board(t).Items[0].Row()
	var g Gate
	a, e := g.Prepare(l.now, "Protect", row, "Approve simulation", "new request")
	mustOK(t, e)
	b, e := g.Prepare(l.now, "Protect", row, "Approve simulation", "second request")
	mustOK(t, e)
	if g.CancelProposal(a.ID) || !g.CancelProposal(b.ID) {
		t.Fatal("cancel affected the wrong proposal")
	}
	if _, _, err := g.Take(b.ID, l.now); err == nil {
		t.Fatal("cancelled ticket accepted")
	}
}
