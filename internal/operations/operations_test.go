package operations

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGate(t *testing.T) {
	now := time.Now()
	r := Row{Name: "Lab", Identity: "original", Actions: []string{"Restart"}}
	var g Gate
	prep := func() Preview {
		p, e := g.Prepare(now, "Services", r, "Restart", "maintenance")
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	p := prep()
	if _, _, e := g.Take(p.ID, now.Add(2*time.Minute)); e == nil {
		t.Fatal("expired")
	}
	p = prep()
	var n atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, e := g.Take(p.ID, now); e == nil {
				n.Add(1)
			}
		}()
	}
	wg.Wait()
	if n.Load() != 1 {
		t.Fatal("reused")
	}
	if Check(p, r.Identity, r, now) != nil {
		t.Fatal("valid")
	}
	for _, f := range []Row{{Name: "Lab", Identity: "replacement", Actions: r.Actions}, {Name: "Lab", Identity: r.Identity}, {Name: "Lab", Identity: r.Identity, Actions: r.Actions, Refusal: "protected"}} {
		if Check(p, r.Identity, f, now) == nil {
			t.Fatal(f)
		}
	}
	if Check(p, r.Identity, r, p.Expires) == nil {
		t.Fatal("late confirmation")
	}
	for _, s := range []string{"", "a", "notes\nwith controls", strings.Repeat("x", 257)} {
		if _, e := g.Prepare(now, "Services", r, "Restart", s); e == nil {
			t.Fatal("reason")
		}
	}
	if _, e := g.Prepare(now, "Services", r, "Stop", "testing"); e == nil {
		t.Fatal("unexpected action")
	}
}
func TestRestart(t *testing.T) {
	var steps string
	e := Drive("Restart", func(action string) error {
		steps += action
		if action == "Start" {
			return errors.New("failed")
		}
		return nil
	})
	if e == nil || !strings.Contains(e.Error(), "stop succeeded") || steps != "StopStart" {
		t.Fatal(e, steps)
	}
	steps = ""
	e = Drive("Restart", func(a string) error { steps += a; return errors.New("fail") })
	if e == nil || steps != "Stop" {
		t.Fatal(e, steps)
	}
}
