package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"winlock/internal/evidence"
	"winlock/internal/operations"
	"winlock/internal/response"
)

func reviewArm(dir string) (v operations.ArmReview, err error) {
	if err = enabled(dir); err != nil {
		return
	}
	if err = clearPrior(dir); err != nil {
		return
	}
	state := readWatchState(dir, time.Now())
	if state.Uncertain || len(state.Sessions) > 0 {
		return v, errors.New("verify prior controller exit before arming")
	}
	key, e := armIdentity(dir)
	if e != nil {
		return v, e
	}
	if e = availableArm(dir, key, time.Now()); e != nil {
		return v, e
	}
	p, e := readLive(dir)
	if e != nil {
		return v, e
	}
	safe, e := loadSafety(dir)
	if e != nil {
		return v, e
	}
	settings, e := evidence.ReadDecisions(secret(dir, "decisions.json"))
	if e != nil {
		return v, e
	}
	epoch, e := releaseEpoch(dir)
	if e != nil {
		return v, e
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return v, e
	}
	sid := user.User.Sid.String()
	if !settings.Enabled || settings.Validate() != nil || !p.AllowOnce || p.Scope != "Scalpel" || hashPlan([]any{p, safe, settings, sid, version, epoch}) != key {
		return v, errors.New("pilot configuration changed")
	}
	if !filepath.IsAbs(p.Application) || filepath.Clean(p.Application) != p.Application || !strings.EqualFold(filepath.Ext(p.Application), ".exe") {
		return v, errors.New("invalid executable path")
	}
	digest, e := evidence.LocalFingerprint(p.Application)
	if e != nil || digest != p.SHA256 {
		return v, errors.New("pinned executable unavailable or changed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if e = checkCurrent(ctx, dir, p.Destination.Addr(), safe, func([]evidence.Connection, []netip.Addr) error { return nil }); e != nil {
		return v, e
	}
	if e = response.Probe(ctx, safe.Recovery); e != nil {
		return v, e
	}
	if time.Until(p.Expires) < 10*time.Minute {
		return v, errors.New("Scalpel policy needs at least ten minutes remaining")
	}
	return operations.ArmReview{Fingerprint: key, Operator: sid, Machine: p.Machine, Application: p.Application, Digest: p.SHA256, Endpoint: p.Destination.String(), Recovery: safe.Recovery.String(), Limit: safe.limit(), PolicyExpires: p.Expires}, nil
}
func armCommand(dir string, args []string) error {
	if args[0] == "arm-review" && len(args) == 1 {
		v, e := reviewArm(dir)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(v)
	}
	if args[0] != "cancel-arm" || len(args) != 2 {
		return errors.New("invalid one-shot request")
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	if e = advanceArm(dir, args[1], "Cancel requested", ""); e != nil {
		return e
	}
	return audit(dir, "one-shot cancellation requested "+args[1]+" by "+user.User.Sid.String())
}
func advanceArm(dir, id, state, decision string) error {
	lock, e := exclusive(dir)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = moveArm(dir, id, state, decision, time.Now()); e != nil {
		return e
	}
	return audit(dir, "one-shot "+id+" "+state+" "+decision)
}

func startArm(dir string, args []string, key string) (s watchSession, err error) {
	if (len(args) != 2 && len(args) != 4) || args[1] != key {
		return s, errors.New("policy approval mismatch")
	}
	lock, e := exclusive(dir)
	if e != nil {
		return s, e
	}
	defer lock.Close()
	if e = clearPrior(dir); e != nil {
		return s, e
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return s, e
	}
	if len(args) == 4 {
		v, e := reviewArm(dir)
		expiry, parse := time.Parse(time.RFC3339Nano, args[3])
		if e != nil {
			return s, e
		}
		if parse != nil || !time.Now().Before(expiry) || time.Until(expiry) > 2*time.Minute || v.Fingerprint != key || !regexp.MustCompile("^[A-Z2-7]{26}$").MatchString(args[2]) {
			return s, errors.New("desktop approval expired or changed")
		}
	}
	current, e := armIdentity(dir)
	if e != nil || current != key || enabled(dir) != nil {
		return s, errors.New("policy changed or paused")
	}
	now := time.Now().UTC()
	s = newWatch("arm-once", user.User.Sid.String(), now.Add(10*time.Minute))
	if len(args) == 4 {
		s.ID = args[2]
	}
	if e = reserveSession(dir, armRecord{ID: s.ID, Owner: s.Owner, Key: key, At: now, State: "Waiting"}); e != nil {
		return s, e
	}
	if e = audit(dir, "armed once "+s.ID+" "+s.Owner+" "+key); e == nil {
		e = s.publish(dir, time.Now())
	}
	if e != nil {
		_ = moveArm(dir, s.ID, "Interrupted", "", time.Now())
	}
	return s, e
}
