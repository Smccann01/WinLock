// Package operations models one-shot local administrator approvals.
// Inventory can describe a target, but only a fresh adapter read can authorize it.
package operations

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"
)

type Row struct {
	Name, Label, State, Detail, Refusal, Identity string
	Actions                                       []string
}
type Inventory struct {
	Rows    []Row
	Warning string
}
type Preview struct {
	ID, Group, Target, Action, Impact, Recovery, Reason string
	Expires                                             time.Time
}
type pending struct {
	Preview
	identity string
}
type Gate struct {
	mu     sync.Mutex
	ticket *pending
}

func (g *Gate) Prepare(now time.Time, group string, r Row, action, reason string) (Preview, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ticket = nil
	reason = strings.TrimSpace(reason)
	if len([]rune(reason)) < 5 || len(reason) > 256 || strings.IndexFunc(reason, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return Preview{}, errors.New("provide a printable reason, 5 characters to 256 bytes")
	}
	if r.Identity == "" || r.Name == "" || r.Refusal != "" {
		return Preview{}, errors.New("target is unavailable or protected")
	}
	allowed := false
	for _, a := range r.Actions {
		if action == a {
			allowed = true
		}
	}
	if !allowed {
		return Preview{}, errors.New("unsupported operation for current state")
	}
	var impact, recovery string
	switch action {
	case "Start":
		impact = "Start the stopped service."
		recovery = "Verify Running. Stop only after a new approval."
	case "Stop":
		impact = "Interrupt service availability until started again."
		recovery = "Use Start and verify Running."
	case "Restart":
		impact = "Stop then start the service. Startup could fail."
		recovery = "If stopped, resolve startup errors and request Start."
	case "Open":
		impact = "Open a Windows management tool. Any changes there are outside WinLock."
		recovery = "Review changes and recovery options in Windows. Reload inventory afterward."
	case "Watch file":
		impact = "Read this file once per sample and retain its path and hash locally. Reports may include them."
		recovery = "Remove the watch to stop future checks. Prior evidence remains."
	case "Remove watch":
		impact = "Stop future checks for this additional path. The file and existing evidence remain intact."
		recovery = "Use Choose file to add this watch again."
	case observe, scalpel, shield, hammer:
		impact = map[string]string{observe: "Observe only.", scalpel: "One executable and one peer.", shield: "All applications using this peer.", hammer: "Whole device. Remote access could be lost."}[action] + " Simulation only. No network changes."
		recovery = "Release the simulation or wait 60 seconds. The receipt stays local."
	case "Approve simulation":
		impact = "Record a simulated response for this proposal. No file, account or network changes."
		recovery = "No rollback needed. The reviewed proposal closes and its receipt remains local."
	case "Decline proposal":
		impact = "Close this proposal without simulating a response. Monitoring continues."
		recovery = "A new qualifying observation can create another proposal."
	case "Defer 5 minutes":
		impact = "Hide this proposal from pending review for five minutes. The original expiry stays in effect."
		recovery = "Reload Protect after the hold. An expired or superseded proposal cannot be approved."
	case "Save decisions":
		impact = "Replace the local review policy and restart its counters on the next service sample. No automatic restrictions."
		recovery = "Pause decision recording in Admin → Decisions. Existing incident capture continues."
	case "Save rules":
		impact = "Replace the local alert policy on the next sample. No enforcement."
		recovery = "Disable automatic alerts to pause new alerts."
	default:
		return Preview{}, errors.New("unknown operation")
	}
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		return Preview{}, err
	}
	p := Preview{hex.EncodeToString(key[:]), group, r.Name, action, impact, recovery, reason, now.Add(2 * time.Minute)}
	g.ticket = &pending{p, r.Identity}
	return p, nil
}

// Take consumes the ticket even on a failed confirmation. Only the opaque ID returns from the UI.
func (g *Gate) Take(id string, now time.Time) (Preview, string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	t := g.ticket
	g.ticket = nil
	if t == nil || id != t.ID || !now.Before(t.Expires) || now.Before(t.Expires.Add(-2*time.Minute)) {
		return Preview{}, "", errors.New("preview expired or replaced")
	}
	return t.Preview, t.identity, nil
}
func Check(p Preview, identity string, fresh Row, now time.Time) error {
	if now.Before(p.Expires.Add(-2*time.Minute)) || !now.Before(p.Expires) {
		return errors.New("approval expired")
	}
	if fresh.Name == p.Target && fresh.Refusal == "" && identity != "" && fresh.Identity == identity {
		for _, a := range fresh.Actions {
			if a == p.Action {
				return nil
			}
		}
	}
	return fmt.Errorf("%s changed since preview. Reload and review again", p.Target)
}

// Drive performs at most one stop and one start, with no implicit retries.
func Drive(action string, step func(string) error) error {
	switch action {
	case "Start", "Stop":
		return step(action)
	case "Restart":
		if err := step("Stop"); err != nil {
			return err
		}
		if err := step("Start"); err != nil {
			return fmt.Errorf("stop succeeded but start failed. Check state and restore service manually: %w", err)
		}
		return nil
	default:
		return errors.New("invalid service operation")
	}
}

// CancelProposal never consumes a newer preview that replaced the abandoned one.
func (g *Gate) CancelProposal(id string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ticket == nil || g.ticket.Group != "Protect" || g.ticket.ID != id {
		return false
	}
	g.ticket = nil
	return true
}
