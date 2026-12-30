package main

import (
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"regexp"
	"time"
	"winlock/internal/shadow"
)

// Dedicated observer. It has no path to supervise, apply, or reserve a decision.
func desktopShadow(dir string, args []string) (err error) {
	if len(args) != 3 || !regexp.MustCompile("^[A-Z2-7]{26}$").MatchString(args[1]) {
		return errors.New("invalid session")
	}
	duration := map[string]time.Duration{"15": 15 * time.Minute, "60": time.Hour, "120": 2 * time.Hour}[args[2]]
	if duration == 0 {
		return errors.New("invalid duration")
	}
	lock, e := exclusive(dir)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = enabled(dir); e != nil {
		return e
	}
	if e = clearPrior(dir); e != nil {
		return e
	}
	state := readWatchState(dir, time.Now())
	if state.Uncertain || len(state.Sessions) > 0 {
		return errors.New("verify previous controller exit first")
	}
	p, e := readLive(dir)
	if e != nil {
		return e
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	db, e := shadow.Open(dir)
	if e != nil {
		return e
	}
	defer db.Close()
	start := time.Now()
	deadline := start.Add(duration)
	if p.Expires.Before(deadline) {
		deadline = p.Expires
	}
	session := newWatch("shadow", user.User.Sid.String(), deadline)
	session.ID = args[1]
	if e = session.publish(dir, start); e != nil {
		return e
	}
	defer os.Remove(session.path(dir))
	if e = shadow.Begin(db, shadow.Session{ID: session.ID, Owner: session.Owner, Start: start.UnixMilli(), Deadline: deadline.UnixMilli(), Application: p.Application, Destination: p.Destination.String(), Scope: p.Scope}); e != nil {
		return e
	}
	lock.Close()
	final := "Expired"
	defer func() {
		detail := ""
		if err != nil {
			final = "Interrupted"
			detail = err.Error()
		}
		err = errors.Join(err, shadow.Finish(db, session.ID, final, detail))
	}()
	for time.Now().Before(deadline) {
		if e = session.publish(dir, time.Now()); e != nil {
			return e
		}
		if e = enabled(dir); e != nil {
			return e
		}
		current, e := readLive(dir)
		if e != nil || current != p {
			return errors.New("policy changed or expired")
		}
		plan, problem := currentPlan(dir)
		var reason string
		if problem != nil {
			reason = problem.Error()
		} else {
			d := plan.Decision
			if d.Policy != p {
				return errors.New("policy changed")
			}
			reason = fmt.Sprintf("Samples %d and %d · PID %d · %s · %s", d.Sequence-1, d.Sequence, d.Owner.PID, d.ReviewID, d.Impact)
		}
		if !time.Now().Before(deadline) {
			break
		}
		running, e := shadow.Observe(db, session.ID, time.Now().UnixMilli(), problem == nil, reason)
		if e != nil {
			return e
		}
		if !running {
			final = "Stopped"
			return nil
		}
		time.Sleep(min(time.Until(deadline), 5*time.Second))
	}
	return nil
}
