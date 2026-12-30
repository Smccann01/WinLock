package main

import (
	"strings"
	"testing"
	"time"
	"winlock/internal/inbox"
	"winlock/internal/operations"
)

func TestIncidentResponseBinding(t *testing.T) {
	now := time.Now().UTC()
	hash := strings.Repeat("d", 64)
	r := operations.ResponseReview{Ticket: "key", Sequence: 15, Observed: now, Expires: now.Add(time.Minute), Application: "C:/Lab/test.exe", Digest: hash, Scope: "Scalpel"}
	ticket := responseTicket{review: r, incident: "open", revision: 3, plan: "hash"}
	board := func() inbox.Board {
		return inbox.Board{Cursor: 15, Items: []inbox.Item{{ID: "open", Revision: 3, Rule: "FIM-01", Status: "Open", Target: r.Application, Last: now, Timeline: []inbox.Occurrence{{Sequence: 14, At: now, After: hash}}}}}
	}
	if e := ticket.match(board()); e != nil {
		t.Fatal(e)
	}
	for name, mutate := range map[string]func(*inbox.Board){
		"gap":           func(b *inbox.Board) { b.Gap = "missing range" },
		"old queue":     func(b *inbox.Board) { b.Cursor-- },
		"new sample":    func(b *inbox.Board) { b.Cursor++ },
		"missing":       func(b *inbox.Board) { b.Items = nil },
		"revision":      func(b *inbox.Board) { b.Items[0].Revision++ },
		"resolved":      func(b *inbox.Board) { b.Items[0].Status = "Resolved" },
		"partial":       func(b *inbox.Board) { b.Items[0].Partial = true },
		"no events":     func(b *inbox.Board) { b.Items[0].Timeline = nil },
		"hash":          func(b *inbox.Board) { b.Items[0].Timeline[0].After = strings.Repeat("f", 64) },
		"same filename": func(b *inbox.Board) { b.Items[0].Target = "C:/Other/test.exe" },
		"newer file":    func(b *inbox.Board) { b.Items[0].Timeline[0].Sequence = 16 },
	} {
		t.Run(name, func(t *testing.T) {
			b := board()
			mutate(&b)
			if ticket.match(b) == nil {
				t.Fatal("unrelated incident accepted")
			}
		})
	}
	if !strings.Contains(ticket.prompt("test reason"), "ALL ports") {
		t.Fatal("scope omitted")
	}
	ticket.review.Scope = "Shield"
	if !strings.Contains(ticket.prompt("test reason"), "ALL applications") {
		t.Fatal("scope omitted")
	}
	for _, tc := range []struct {
		key, note string
		when      time.Time
		ok        bool
	}{
		{"key", "local review", now, true}, {"wrong", "local review", now, false}, {"key", "local review", r.Expires, false}, {"key", "local review", now.Add(-time.Second), false}, {"key", "x", now, false}, {"key", "a\rb cde", now, false},
	} {
		current := ticket
		if _, e := current.take(tc.key, tc.note, tc.when); (e == nil) != tc.ok {
			t.Fatal(tc, e)
		}
		if _, e := current.take("key", "local review", now); e == nil {
			t.Fatal("replayed ticket")
		}
	}
}

func TestArmReviewSingleUse(t *testing.T) {
	now := time.Now()
	v := operations.ArmReview{Ticket: "local", ReviewExpires: now.Add(time.Minute), PolicyExpires: now.Add(time.Hour)}
	for _, tc := range []struct {
		k, reason string
		at        time.Time
		ok        bool
	}{
		{"local", "trial", now, true}, {"other", "trial", now, false}, {"local", "  ", now, false}, {"local", "trial\n!", now, false}, {"local", "trial", v.ReviewExpires, false},
	} {
		p := v
		if _, e := takeArm(&p, tc.k, tc.reason, tc.at); (e == nil) != tc.ok {
			t.Fatal(tc, e)
		}
		if _, e := takeArm(&p, "local", "trial", now); e == nil {
			t.Fatal("replayed review")
		}
	}
}
