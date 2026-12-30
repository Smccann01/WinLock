package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"time"
	"winlock/internal/inbox"
	"winlock/internal/operations"
)

func approveNetwork(prompt string) error {
	title, _ := windows.UTF16PtrFromString("WinLock · LIVE network defense")
	body, e := windows.UTF16PtrFromString(prompt)
	if e != nil {
		return e
	}
	result, e := windows.MessageBox(0, body, title, windows.MB_YESNO|windows.MB_DEFBUTTON2|windows.MB_ICONWARNING|windows.MB_SETFOREGROUND)
	if e != nil || result != 6 {
		return errors.New("live action cancelled")
	}
	return nil
}

// Pause and release must remain available while approval or a worker is active.
func (a *Admin) Live(action, expected string) (string, error) {
	root, e := managedRoot()
	if e != nil {
		return "", e
	}
	switch action {
	case "status", "pause", "release":
		return a.controller(root, "live", action)
	case "resume":
	default:
		return "", errors.New("unknown live action")
	}
	if !a.busy.TryLock() {
		return "", errors.New("finish the current action first")
	}
	defer a.busy.Unlock()
	if a.reconciliation != "" || recovery(root) == "Check required" {
		return "", errors.New("resolve recovery first")
	}
	if e = approveNetwork("Resume live eligibility? This will not arm a response."); e != nil {
		return "", e
	}
	return a.controller(root, "live", "resume")
}

func (a *Admin) reviewCurrent(root string, id string, revision int) (responseTicket, error) {
	var t responseTicket
	if a.reconciliation != "" || recovery(root) == "Check required" {
		return t, errors.New("resolve recovery first")
	}
	if state, e := serviceAction(root, "status"); e != nil || state != "Running" {
		return t, errors.New("monitoring service unavailable")
	}
	raw, e := a.controller(root, "live", "review")
	if e != nil {
		return t, e
	}
	r := &t.review
	if json.Unmarshal([]byte(raw), r) != nil || len(r.Ticket) != 64 || r.Sequence < 2 || r.Observed.IsZero() || !time.Now().Before(r.Expires) || (r.Scope != "Scalpel" && r.Scope != "Shield") {
		return t, errors.New("invalid or expired controller plan")
	}
	t.plan = r.Ticket
	r.Ticket = rand.Text()
	t.incident = id
	t.revision = revision
	if id != "" || revision != 0 {
		db, e := installedQueue()
		if e != nil {
			return t, e
		}
		defer db.Close()
		b, e := inbox.List(db)
		if e != nil {
			return t, e
		}
		if e = t.match(b); e != nil {
			return t, e
		}
	}
	return t, nil
}
func (a *Admin) PreviewResponse(id string, revision int) (operations.ResponseReview, error) {
	var empty operations.ResponseReview
	if !a.busy.TryLock() {
		return empty, errors.New("finish the current action first")
	}
	defer a.busy.Unlock()
	a.responseTicket = responseTicket{}
	root, e := managedRoot()
	if e != nil {
		return empty, e
	}
	t, e := a.reviewCurrent(root, id, revision)
	if e != nil {
		return empty, e
	}
	a.responseTicket = t
	return t.review, nil
}
func (a *Admin) DiscardResponse(key string) {
	if !a.busy.TryLock() {
		return
	}
	defer a.busy.Unlock()
	if a.responseTicket.review.Ticket == key {
		a.responseTicket = responseTicket{}
	}
}
func (a *Admin) ConfirmResponse(key, reason string) (result string, err error) {
	if !a.busy.TryLock() {
		return "", errors.New("finish the current action first")
	}
	defer a.busy.Unlock()
	t, e := a.responseTicket.take(key, reason, time.Now())
	if e != nil {
		return "", e
	}
	root, e := managedRoot()
	if e != nil {
		return "", e
	}
	recheck := func() error {
		current, e := a.reviewCurrent(root, t.incident, t.revision)
		if e != nil {
			return e
		}
		if current.plan != t.plan {
			return errors.New("live evidence or policy changed. Review again")
		}
		return nil
	}
	if e = recheck(); e != nil {
		return "", e
	}
	log, e := os.OpenFile(filepath.Join(root, "secrets", "admin.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return "", e
	}
	defer log.Close()
	record := func(state string) error {
		r := t.review
		if e := json.NewEncoder(log).Encode(map[string]any{"at": time.Now().UTC(), "operator": r.Operator, "action": "Live " + r.Scope, "target": r.Endpoint, "note": reason, "incident": t.incident, "revision": t.revision, "decision": r.Decision, "sample": r.Sequence, "state": state}); e != nil {
			return e
		}
		return log.Sync()
	}
	if e = record("requested"); e != nil {
		return "", e
	}
	defer func() {
		state := "completed"
		if err != nil {
			state = "declined or incomplete"
		}
		if e := record(state); e != nil {
			err = errors.Join(err, fmt.Errorf("check response history: %w", e))
		}
	}()
	if e = approveNetwork(t.prompt(reason)); e != nil {
		return "", e
	}
	if e = recheck(); e != nil {
		return "", e
	}
	if e = record("approved"); e != nil {
		return "", e
	}
	return a.controller(root, "live", "apply", t.plan, "--pipe")
}
