package operations

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"winlock/internal/evidence"
)

func (l *reviewLab) peer(t *testing.T, extra ...evidence.Connection) {
	t.Helper()
	l.now = l.now.Add(time.Minute)
	s := evidence.Sample{Host: "lab", At: l.now, FeedSource: "Offline file", Files: l.prev.Files, SecurityRead: "Available",
		Processes: []evidence.Process{{PID: 6, Name: "new.exe"}, {PID: 7, Name: "mail.exe"}},
		Started:   map[uint32]time.Time{6: l.now.Truncate(time.Hour)},
		Images:    map[uint32]evidence.Image{6: {Path: "C:/new.exe", Digest: strings.Repeat("a", 64)}},
		Network:   append([]evidence.Connection{{Local: "192.0.2.1:5001", Remote: "203.0.113.8:443", PID: 6, State: "ESTABLISHED"}}, extra...)}
	feed := evidence.MatchForSample([]evidence.Indicator{{IP: "203.0.113.8", Confidence: 90, TTL: 30}}, s.At, s.At, &s)
	evidence.Analyze(l.prev, &s, feed)
	evidence.ApplyDecisions(filepath.Join(l.root, "secrets", "decisions.json"), l.prev, &s)
	mustOK(t, evidence.Save(l.db, s))
	l.prev = s
}
func peerLab(t *testing.T, extra ...evidence.Connection) (*reviewLab, Proposal) {
	t.Helper()
	l := labReview(t)
	l.prev.Baseline = evidence.Baseline{Samples: 4, Images: []string{"mail.exe"}}
	l.peer(t)
	l.board(t)
	l.peer(t, extra...)
	b, e := Protect(l.root, l.clock, nil)
	mustOK(t, e)
	if len(b.Items) == 0 || len(b.Items[0].Scopes) != 4 {
		t.Fatal(b.Items)
	}
	return l, b.Items[0]
}
func TestScopeSimulation(t *testing.T) {
	for _, action := range []string{observe, scalpel, shield, hammer} {
		t.Run(action, func(t *testing.T) {
			l, p := peerLab(t)
			var gate Gate
			v, e := gate.Prepare(l.now, "Protect", p.Row(), action, "Verify this scope")
			mustOK(t, e)
			v, id, e := gate.Take(v.ID, l.now)
			mustOK(t, e)
			req := &ReviewRequest{p.ID, "tester", id, v}
			_, e = Protect(l.root, l.clock, req)
			mustOK(t, e)
			l.peer(t)
			b, e := Protect(l.root, l.clock, nil)
			mustOK(t, e)
			if len(b.History) != 1 || b.History[0].Action != action || !strings.Contains(b.History[0].Result, "PID 6") || b.Items[0].Status != "Simulated" {
				t.Fatal(b)
			}
			if _, e = Protect(l.root, l.clock, req); e == nil {
				t.Fatal("duplicate")
			}
		})
	}
}
func TestScopeRefusals(t *testing.T) {
	extra := evidence.Connection{PID: 7, Local: "192.0.2.1:5002", Remote: "203.0.113.8:443", State: "ESTABLISHED"}
	_, shared := peerLab(t, extra)
	if slices.Contains(shared.Actions, shield) || !slices.Contains(shared.Actions, scalpel) || !strings.Contains(shared.Impact, "mail.exe") {
		t.Fatal(shared)
	}
	extra.Local = "192.0.2.1:3389"
	_, protected := peerLab(t, extra)
	if !slices.Equal(protected.Actions, []string{observe, "Decline proposal"}) {
		t.Fatal(protected)
	}
	for _, mode := range []string{"expiry", "pause", "changed", "policy"} {
		t.Run(mode, func(t *testing.T) {
			l, p := peerLab(t)
			var gate Gate
			v, e := gate.Prepare(l.now, "Protect", p.Row(), scalpel, "Check target")
			mustOK(t, e)
			switch mode {
			case "expiry":
				l.now = l.now.Add(30 * time.Second)
			case "pause":
				_, e = Recovery(l.root, l.now, "Pause", "operator", 0)
				mustOK(t, e)
			case "changed":
				l.peer(t, extra)
			case "policy":
				l.p.Enabled = false
				l.policy(t)
			}
			if _, e = Protect(l.root, l.clock, &ReviewRequest{p.ID, "operator", p.Revision, v}); e == nil {
				t.Fatal("stale approval")
			}
		})
	}
}

func TestScopeLocksAtApproval(t *testing.T) {
	_, p := peerLab(t, evidence.Connection{PID: 7, Local: "192.0.2.1:3389", Remote: "203.0.113.8:443", State: "ESTABLISHED"})
	for _, action := range []string{scalpel, shield, hammer, "Approve simulation"} {
		var gate Gate
		if _, e := gate.Prepare(time.Now(), "Protect", p.Row(), action, "test refusal"); e == nil {
			t.Fatalf("locked %s issued a ticket", action)
		}
	}
	l, p := peerLab(t)
	_, e := Recovery(l.root, l.now, "Pause", "operator", 0)
	mustOK(t, e)
	b, e := Protect(l.root, l.clock, nil)
	mustOK(t, e)
	row, e := b.Find(p.ID)
	mustOK(t, e)
	if !slices.Equal(row.Actions, []string{"Decline proposal"}) {
		t.Fatal(row.Actions)
	}
}
