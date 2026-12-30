package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
	"unsafe"
	"winlock/internal/layout"

	"golang.org/x/sys/windows"
	"winlock/internal/evidence"
	"winlock/internal/operations"
	"winlock/internal/response"
)

type livePlan struct {
	Decision                               operations.LiveDecision
	Protection                             safeguards
	Operator, Infrastructure, Build, Epoch string
	Decisions                              evidence.DecisionPolicy
}

func hashPlan(v any) string          { b, _ := json.Marshal(v); return fmt.Sprintf("%x", sha256.Sum256(b)) }
func secret(dir, name string) string { return filepath.Join(dir, "secrets", name) }
func readLive(dir string) (p operations.LivePolicy, err error) {
	safe, e := loadSafety(dir)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return p, e
	}
	saved, e := savedPolicy(dir, safe)
	if e != nil {
		return p, e
	}
	p = *saved
	host, err := os.Hostname()
	if err != nil {
		return p, err
	}
	return p, p.Validate(host, time.Now())
}
func enabled(dir string) error {
	if _, e := os.Stat(secret(dir, "live.paused")); !os.IsNotExist(e) {
		return errors.New("live response paused or inaccessible")
	}
	return nil
}
func currentPlan(dir string) (out livePlan, err error) {
	if err = enabled(dir); err != nil {
		return
	}
	if out.Build, err = operations.Installed(dir); err != nil {
		return
	}
	if out.Build != version {
		return out, errors.New("installed version changed")
	}
	if out.Epoch, err = releaseEpoch(dir); err != nil {
		return
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return out, e
	}
	out.Operator = user.User.Sid.String()
	p, e := readLive(dir)
	if e != nil {
		return out, e
	}
	if !filepath.IsAbs(p.Application) || !strings.EqualFold(filepath.Ext(p.Application), ".exe") || filepath.Clean(p.Application) != p.Application {
		return out, errors.New("exact local executable path required")
	}
	if out.Protection, err = loadSafety(dir); err != nil {
		return
	}
	policy, e := evidence.ReadDecisions(secret(dir, "decisions.json"))
	if e != nil {
		return out, e
	}
	out.Decisions = policy
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	path := filepath.Join(dir, "data", "observe.db")
	if _, err = os.Stat(path); err != nil {
		return
	}
	db, e := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if e != nil {
		return out, e
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err = db.ExecContext(ctx, "PRAGMA query_only=1"); err != nil {
		return
	}
	samples, e := evidence.RecentSamples(ctx, db)
	if e != nil {
		return out, e
	}
	if out.Decision, err = operations.SelectLive(samples, policy, p, p.Machine, time.Now()); err != nil {
		return
	}
	for _, s := range samples[len(samples)-2:] {
		if err = out.Protection.check(p.Destination.Addr(), s.Network, nil); err != nil {
			return
		}
	}
	out.Infrastructure, err = checkLive(ctx, dir, out)
	return
}
func checkLive(ctx context.Context, dir string, plan livePlan) (string, error) {
	p := plan.Decision.Policy
	owner := plan.Decision.Owner
	var snapshot string
	err := checkCurrent(ctx, dir, p.Destination.Addr(), plan.Protection, func(rows []evidence.Connection, infra []netip.Addr) error {
		found := false
		for _, c := range rows {
			remote, e := netip.ParseAddrPort(c.Remote)
			if e != nil {
				return e
			}
			if remote.Addr().Unmap() != p.Destination.Addr() || c.State != "ESTABLISHED" {
				continue
			}
			if c.PID == 0 || p.Scope == "Shield" && c.PID != owner.PID {
				return errors.New("destination ownership changed")
			}
			if c.PID == owner.PID && remote == p.Destination {
				found = true
			}
		}
		if !found {
			return errors.New("exact connection gone")
		}
		img, ok := evidence.PeerImage(owner.PID, owner.Started)
		if !ok || img != owner.Image {
			return errors.New("process identity changed")
		}
		slices.SortFunc(infra, netip.Addr.Compare)
		snapshot = hashPlan(infra)
		return nil
	})
	return snapshot, err
}
func live(dir string, args []string) error {
	base, e := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	expected := filepath.Join(base, "WinLock")
	if layout.Store {
		expected, e = layout.State(layout.Binaries(dir))
	}
	if e != nil || !strings.EqualFold(dir, expected) || !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("run installed control.exe as administrator")
	}
	if len(args) == 0 {
		return errors.New("live preview, apply TOKEN, arm-once POLICY_TOKEN, shadow, pause, resume, release or status")
	}
	switch args[0] {
	case "arm-review", "cancel-arm":
		return armCommand(dir, args)
	case "shadow-desktop":
		return desktopShadow(dir, args)
	case "editor-read", "editor-preview", "editor-save":
		if len(args) != 1 {
			return errors.New("unexpected editor arguments")
		}
		return editPolicy(dir, args[0])
	case "pause", "release":
		name := "live.release"
		if args[0] == "pause" {
			name = "live.paused"
		}
		if args[0] == "pause" {
			if e := os.WriteFile(secret(dir, "live.release"), []byte(time.Now().UTC().Format(time.RFC3339Nano)), 0600); e != nil {
				return e
			}
		}
		if err := os.WriteFile(secret(dir, name), []byte(time.Now().UTC().Format(time.RFC3339Nano)), 0600); err != nil {
			return err
		}
		return audit(dir, "live "+args[0]+" requested")
	case "resume":
		lock, e := exclusive(dir)
		if e != nil {
			return e
		}
		defer lock.Close()
		if e = clearPrior(dir); e != nil {
			return e
		}
		if e = os.Remove(secret(dir, "live.paused")); e != nil {
			return e
		}
		return audit(dir, "live resumed, no authority granted")
	case "status":
		last, e := previous(dir)
		if os.IsNotExist(e) {
			e = nil
		}
		now := time.Now().UTC()
		policy, err := readLive(dir)
		scope := policy.Scope
		if os.IsNotExist(err) {
			scope = "Unconfigured"
		} else if err != nil {
			scope = "Invalid or expired"
		}
		_, pauseErr := os.Stat(secret(dir, "live.paused"))
		state := readWatchState(dir, now)
		if pauseErr != nil && !os.IsNotExist(pauseErr) {
			state.Uncertain = true
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			watchState
			Schema                           int
			Captured                         time.Time
			Policy                           string
			AllowOnce, Paused, CheckRequired bool
			Receipt                          receipt
		}{state, 1, now, scope, err == nil && scope == "Scalpel" && policy.AllowOnce && policy.Expires.Sub(now) >= 10*time.Minute, pauseErr == nil, e != nil || last.ID != "" && !last.Verified, last})
	case "isolation-review":
		if len(args) != 2 {
			return errors.New("specify a second protected recovery IP:port")
		}
		secondary, e := netip.ParseAddrPort(args[1])
		if e != nil {
			return e
		}
		safe, e := loadSafety(dir)
		if e != nil {
			return e
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var impact operations.IsolationReview
		e = checkCurrent(ctx, dir, netip.Addr{}, safe, func(rows []evidence.Connection, infra []netip.Addr) error {
			var err error
			impact, err = operations.IsolationImpact(safe.Protected, infra, safe.Recovery, secondary, rows)
			return err
		})
		if e != nil {
			return e
		}
		for _, addr := range []netip.AddrPort{safe.Recovery, secondary} {
			if e = response.Probe(ctx, addr); e != nil {
				return e
			}
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"Mode": "Review only", "Impact": impact, "RecoveryTCP": "both reachable", "IsolationEnabled": false, "Console": "independent verification required"})
	case "worker":
		return worker(dir)
	case "arm-once", "shadow", "policy":
		return watchLive(dir, args)
	case "review", "preview", "apply":
		plan, e := currentPlan(dir)
		if e != nil {
			return e
		}
		if args[0] == "review" {
			if len(args) != 1 {
				return errors.New("unexpected review arguments")
			}
			if e = clearPrior(dir); e != nil {
				return e
			}
			state := readWatchState(dir, time.Now())
			if state.Uncertain || slices.ContainsFunc(state.Sessions, func(w watchSession) bool { return w.Mode == "arm-once" }) {
				return errors.New("verify the one-shot controller has stopped before manual approval")
			}
			d := plan.Decision
			if _, err := os.Stat(secret(dir, "used-"+d.ReviewID)); !os.IsNotExist(err) {
				return errors.New("decision already consumed or ledger unavailable")
			}
			p := d.Policy
			return json.NewEncoder(os.Stdout).Encode(operations.ResponseReview{
				Ticket: hashPlan(plan), Machine: p.Machine, Scope: p.Scope, Application: p.Application, Digest: p.SHA256,
				Endpoint: p.Destination.String(), Address: p.Destination.Addr().String(), Recovery: plan.Protection.Recovery.String(),
				Impact: d.Impact, Operator: plan.Operator, Decision: d.ReviewID, PID: d.Owner.PID, Sequence: d.Sequence, Started: d.Owner.Started,
				Observed: d.Observed, Expires: d.Expires, Limit: plan.Protection.limit(),
			})
		}
		if args[0] == "preview" {
			if e = clearPrior(dir); e != nil {
				return e
			}
			fmt.Printf("%s\nLIVE %s · outbound TCP to %s on all ports · %s · PID %d · SHA-256 %s · up to %d seconds · recovery %s · sample %d · approval expires %s\n", hashPlan(plan), plan.Decision.Policy.Scope, plan.Decision.Policy.Destination.Addr(), applicationLabel(plan), plan.Decision.Owner.PID, plan.Decision.Owner.Image.Digest, plan.Protection.limit(), plan.Protection.Recovery, plan.Decision.Sequence, plan.Decision.Expires.UTC().Format(time.RFC3339))
			return nil
		}
		if len(args) < 2 || len(args) > 3 || args[1] != hashPlan(plan) || len(args) == 3 && args[2] != "--pipe" {
			return errors.New("approval missing or preview changed")
		}
		return supervise(dir, plan, len(args) == 3, "")
	}
	return errors.New("unknown live operation")
}
func applicationLabel(p livePlan) string {
	if p.Decision.Policy.Scope == "Shield" {
		return "ALL applications"
	}
	return p.Decision.Policy.Application
}
func clearPrior(dir string) error {
	last, err := previous(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !last.Verified {
		return errors.New("unresolved response, verify rollback first")
	}
	return nil
}

// Give only our own child a kill-on-close job. No target process is ever stopped.
type workerApproval struct{ Token, ArmID string }

func supervise(dir string, plan livePlan, pipe bool, armID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 59*time.Second)
	defer cancel()
	release := make(chan struct{})
	if pipe {
		go func() { var b [1]byte; os.Stdin.Read(b[:]); close(release) }()
	}
	job, e := watchdogJob()
	if e != nil {
		return e
	}
	defer windows.CloseHandle(job)
	cmd := exec.CommandContext(ctx, filepath.Join(layout.Binaries(dir), "control.exe"), "live", "worker")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	in, e := cmd.StdinPipe()
	if e != nil {
		return e
	}
	defer in.Close()
	if e = cmd.Start(); e != nil {
		return e
	}
	e = attachWorker(job, cmd)
	if e == nil {
		e = json.NewEncoder(in).Encode(workerApproval{hashPlan(plan), armID})
	}
	if e != nil {
		cancel()
		cmd.Wait()
		return e
	}
	// Parent deadline survives a blocked native API. Closing input requests orderly release.
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.NewTimer(min(time.Until(plan.Decision.Expires), 50*time.Second))
	defer deadline.Stop()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	var why error
wait:
	for {
		select {
		case e = <-done:
			return e
		case <-release:
			break wait
		case <-deadline.C:
			break wait
		case <-tick.C:
			epoch, err := releaseEpoch(dir)
			if err != nil || epoch != plan.Epoch || enabled(dir) != nil {
				break wait
			}
			if time.Now().After(plan.Decision.Expires) {
				why = errors.New("authorization expired")
				break wait
			}
		}
	}
	in.Close()
	select {
	case e = <-done:
		e = errors.Join(why, e)
	case <-time.After(5 * time.Second):
		cancel()
		<-done
		return errors.New("worker unresponsive, verify rollback")
	}
	if ctx.Err() != nil {
		return errors.New("worker stopped at watchdog deadline, verify rollback")
	}
	return e
}

func worker(dir string) error {
	var token workerApproval
	if e := json.NewDecoder(io.LimitReader(os.Stdin, 256)).Decode(&token); e != nil {
		return e
	}
	if err := checkJob(); err != nil {
		return err
	}
	lock, e := exclusive(dir)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = clearPrior(dir); e != nil {
		return e
	}
	plan, e := currentPlan(dir)
	if e != nil {
		return e
	}
	if token.Token != hashPlan(plan) {
		return errors.New("live evidence or safety settings changed")
	}
	d := plan.Decision
	last, e := previous(dir)
	if e == nil && last.Decision == d.ReviewID {
		return errors.New("decision already consumed")
	}
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	id, e := windows.GenerateGUID()
	if e != nil {
		return e
	}
	rule := &dynamicRule{id: id, ip: d.Policy.Destination.Addr(), tcpOnly: true}
	if d.Policy.Scope == "Scalpel" {
		rule.app = d.Policy.Application
	}
	start := time.Now()
	until := start.Add(time.Duration(plan.Protection.limit()) * time.Second)
	if d.Expires.Before(until) {
		until = d.Expires
	}
	if until.Sub(start) < 5*time.Second {
		return errors.New("insufficient lease time")
	}
	current := receipt{ArmID: token.ArmID, ID: id.String(), Target: rule.ip, Recovery: plan.Protection.Recovery, At: start.UTC(), Deadline: until.UTC(), Scope: d.Policy.Scope, Operator: plan.Operator, Decision: d.ReviewID, Application: d.Policy.Application, Effect: "unverified"}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() { var b [1]byte; os.Stdin.Read(b[:]); stop() }()
	go func() {
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if epoch, err := releaseEpoch(dir); err != nil || epoch != plan.Epoch || enabled(dir) != nil {
					stop()
					return
				}
			}
		}
	}()
	health := func(c context.Context) error { return response.Probe(c, current.Recovery) }
	record := func(stage string) error {
		switch stage {
		case "approved":
			if token.ArmID != "" {
				r, e := readArm(dir)
				if e != nil || !r.permits(token.ArmID, d.ReviewID, plan.Operator, hashPlan([]any{d.Policy, plan.Protection, plan.Decisions, plan.Operator, version, plan.Epoch}), time.Now()) {
					return errors.New("one-shot approval expired or changed")
				}
			}
			if e := reserveDecision(dir, d.ReviewID); e != nil {
				return e
			}
			if epoch, err := releaseEpoch(dir); err != nil || epoch != plan.Epoch {
				return errors.New("release requested")
			}
			if !time.Now().Before(until) || enabled(dir) != nil {
				return errors.New("approval expired or paused")
			}
			if e := persist(dir, current); e != nil {
				return e
			}
		case "installed":
			current.Effect = "filter installed, traffic effect unverified"
			if e := persist(dir, current); e != nil {
				return e
			}
		case "rollback verified":
			current.Verified = true
			if e := persist(dir, current); e != nil {
				return e
			}
		}
		return audit(dir, fmt.Sprintf("%s %s %s %s %s %s", id.String(), current.Operator, token, current.Scope, current.Target, stage))
	}
	liveCtx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	go func() {
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-liveCtx.Done():
				return
			case <-t.C:
				p, e := readLive(dir)
				s, f := loadSafety(dir)
				decisions, g := evidence.ReadDecisions(secret(dir, "decisions.json"))
				if g != nil || !reflect.DeepEqual(decisions, plan.Decisions) || e != nil || f != nil || !reflect.DeepEqual(p, d.Policy) || !reflect.DeepEqual(s, plan.Protection) {
					stop()
					return
				}
				infra, e := checkLive(liveCtx, dir, plan)
				if e != nil || infra != plan.Infrastructure {
					stop()
					return
				}
			}
		}
	}()
	e = response.Run(liveCtx, rule, health, record, time.Until(until), 5*time.Second)
	if e == nil {
		fmt.Println(current.Effect + " · cleanup verified")
	}
	return e
}

// This foreground process can outlive the desktop but never autostarts.
// One arm is tied to the policy, operator, safeguards, and decision settings.
func armIdentity(dir string) (string, error) {
	p, e := readLive(dir)
	if e != nil {
		return "", e
	}
	if !p.AllowOnce || p.Scope != "Scalpel" {
		return "", errors.New("policy does not authorize one Scalpel response")
	}
	s, e := loadSafety(dir)
	if e != nil {
		return "", e
	}
	d, e := evidence.ReadDecisions(secret(dir, "decisions.json"))
	if e != nil || !d.Enabled {
		return "", errors.New("enable review decisions first")
	}
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return "", e
	}
	epoch, e := releaseEpoch(dir)
	if e != nil {
		return "", e
	}
	return hashPlan([]any{p, s, d, u.User.Sid.String(), version, epoch}), nil
}
func watchLive(dir string, args []string) (result error) {
	var session watchSession
	var deadline time.Time
	arm := args[0] == "arm-once"
	if e := enabled(dir); e != nil {
		return e
	}
	var key string
	if arm || args[0] == "policy" {
		var e error
		key, e = armIdentity(dir)
		if e != nil {
			return e
		}
		if !arm {
			fmt.Println(key)
			return nil
		}
		session, e = startArm(dir, args, key)
		if e != nil {
			return e
		}
		deadline = session.Deadline
		defer func() {
			if result != nil {
				_ = advanceArm(dir, session.ID, "Interrupted", "")
			}
		}()
	} else {
		deadline = time.Now().Add(24 * time.Hour)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if !arm {
		session = newWatch(args[0], user.User.Sid.String(), deadline)
	}
	defer os.Remove(session.path(dir))
	var prior string
	for time.Now().Before(deadline) {
		if err := session.publish(dir, time.Now()); err != nil {
			return fmt.Errorf("record controller session: %w", err)
		}
		if e := enabled(dir); e != nil {
			return e
		}
		if arm {
			r, err := readArm(dir)
			if err != nil || r.ID != session.ID {
				return errors.New("reservation changed")
			}
			if r.State == "Cancel requested" {
				return advanceArm(dir, session.ID, "Canceled", "")
			}
			if r.State != "Waiting" {
				return errors.New("inactive reservation")
			}
			k, e := armIdentity(dir)
			if e != nil || k != key {
				return errors.New("arming policy changed")
			}
		}
		plan, e := currentPlan(dir)
		outcome := "abstain"
		if e == nil {
			outcome = "eligible " + hashPlan(plan)
		} else {
			outcome += " " + e.Error()
		}
		if outcome != prior {
			fmt.Println(time.Now().UTC().Format(time.RFC3339), outcome)
			mode := "shadow"
			if arm {
				mode = "arm-once " + session.ID
			}
			if e := audit(dir, mode+" "+outcome); e != nil {
				return e
			}
			prior = outcome
		}
		if arm && e == nil {
			if hashPlan([]any{plan.Decision.Policy, plan.Protection, plan.Decisions, plan.Operator, version, plan.Epoch}) != key {
				return errors.New("arm snapshot changed")
			}
			k, err := armIdentity(dir)
			if err != nil || k != key || plan.Decision.Policy.Scope != "Scalpel" || !plan.Decision.Policy.AllowOnce {
				return errors.New("policy changed")
			}
			if ctx.Err() != nil || !time.Now().Before(deadline) {
				return errors.New("arm ended")
			}
			if err := advanceArm(dir, session.ID, "Dispatched", plan.Decision.ReviewID); err != nil {
				if r, e := readArm(dir); e == nil && r.ID == session.ID && r.State == "Cancel requested" {
					return advanceArm(dir, session.ID, "Canceled", "")
				}
				return err
			}
			if err := os.Remove(session.path(dir)); err != nil {
				return err
			}
			if err := supervise(dir, plan, false, session.ID); err != nil {
				return err
			}
			return advanceArm(dir, session.ID, "Completed", "")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(min(time.Until(deadline), 5*time.Second)):
		}
	}
	if arm {
		return advanceArm(dir, session.ID, "Expired", "")
	}
	return nil
}

func watchdogJob() (windows.Handle, error) {
	job, e := windows.CreateJobObject(nil, nil)
	if e != nil {
		return 0, e
	}

	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, e = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); e != nil {
		windows.CloseHandle(job)
		return 0, e
	}
	return job, nil
}
func attachWorker(job windows.Handle, cmd *exec.Cmd) error {
	proc, e := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if e == nil {
		e = windows.AssignProcessToJobObject(job, proc)
		windows.CloseHandle(proc)
	}
	return e
}
func checkJob() error {
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	if e := windows.QueryInformationJobObject(0, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil); e != nil || info.BasicLimitInformation.LimitFlags&windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE == 0 {
		return errors.New("watchdog job required")
	}
	return nil
}
