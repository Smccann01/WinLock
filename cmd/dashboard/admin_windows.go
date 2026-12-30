package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"winlock/internal/layout"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"winlock/internal/evidence"
	"winlock/internal/operations"
)

type Admin struct {
	responseTicket responseTicket
	armPreview     operations.ArmReview
	selection      evidence.Image
	policyEdit     operations.PolicyEdit
	reconciliation string
	ctx            context.Context
	gate           operations.Gate
	request        Request
	busy           sync.Mutex
	mu             sync.Mutex
	pipe           io.WriteCloser
}
type AdminStatus struct {
	Version, IntegrityError            string
	LastFailure                        string
	Service, Policy, Recovery, History string
	Configured, Releasable             bool
}

func adminRoot() (string, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return "", errors.New("open the installed dashboard as administrator")
	}
	if layout.Store {
		p, err := layout.Package()
		if err != nil {
			return "", err
		}
		return layout.State(p)
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if err != nil {
		return "", err
	}
	root := filepath.Join(base, "WinLock")
	exe, err := os.Executable()
	if err != nil || !strings.EqualFold(exe, filepath.Join(root, "dashboard.exe")) {
		return "", errors.New("open the installed dashboard in Program Files")
	}
	return root, nil
}

func serviceAction(root, op string) (string, error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "", err
	}
	m := &mgr.Mgr{Handle: h}
	defer m.Disconnect()
	var access uint32
	switch op {
	case "status":
	case "start":
		access = windows.SERVICE_START
	case "stop":
		access = windows.SERVICE_STOP
	case "restart":
		access = windows.SERVICE_START | windows.SERVICE_STOP
	default:
		return "", errors.New("unknown service operation")
	}
	s, err := openService(m, layout.Service, access)
	if err != nil {
		return "", err
	}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return "", err
	}
	agent := filepath.Join(layout.Binaries(root), "agent.exe")
	validPath := strings.EqualFold(cfg.BinaryPathName, `"`+agent+`"`) || (layout.Store && strings.EqualFold(cfg.BinaryPathName, agent))
	expectedType := uint32(windows.SERVICE_WIN32_OWN_PROCESS)
	if layout.Store {
		expectedType |= 0x200 // SERVICE_WIN32_PACKAGED_PROCESS flag reported by SCM.
	}
	if (layout.Store && cfg.StartType != mgr.StartManual) || !validPath || !strings.EqualFold(cfg.ServiceStartName, `NT AUTHORITY\LocalService`) || cfg.ServiceType != expectedType {
		return "", errors.New("unexpected WinLock service configuration")
	}
	st, err := s.Query()
	if err != nil {
		return "", err
	}
	if op == "status" {
		switch st.State {
		case svc.Running:
			return "Running", nil
		case svc.Stopped:
			return "Stopped", nil
		default:
			return "Transitioning", nil
		}
	}
	wait := func(want svc.State) error {
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			got, e := s.Query()
			if e != nil {
				return e
			}
			if got.State == want {
				return nil
			}
			if want == svc.Running && got.State == svc.Stopped {
				return fmt.Errorf("startup failed, service exit code %d", got.Win32ExitCode)
			}
			time.Sleep(300 * time.Millisecond)
		}
		return errors.New("service transition timed out, refresh status")
	}
	if op == "stop" || op == "restart" {
		if st.State != svc.Running {
			return "", errors.New("service is no longer running")
		}
		if _, err = s.Control(svc.Stop); err != nil {
			return "", err
		}
		if err = wait(svc.Stopped); err != nil {
			return "", err
		}
		if op == "stop" {
			return "Monitoring stopped", nil
		}
	} else if op != "start" || st.State != svc.Stopped {
		return "", errors.New("expected stopped service")
	}
	if err = s.Start(); err != nil {
		return "", err
	}
	return "Monitoring started", wait(svc.Running)
}

func recovery(root string) string {
	raw, err := os.ReadFile(filepath.Join(root, "secrets", "last-response.json"))
	if os.IsNotExist(err) {
		return "No receipt"
	}
	var r struct{ Verified bool }
	if err != nil || json.Unmarshal(raw, &r) != nil || !r.Verified {
		return "Check required"
	}
	return "Verified"
}
func (a *Admin) Status() (AdminStatus, error) {
	var v AdminStatus
	root, err := adminRoot()
	if err != nil {
		return v, err
	}
	v.Version, err = guard(root)
	if err != nil {
		v.IntegrityError = err.Error()
	}
	v.Service, err = serviceAction(root, "status")
	if err != nil {
		v.Service = "Unavailable · " + err.Error()
	}
	data, err := os.ReadFile(filepath.Join(root, "policy.json"))
	v.Policy = "Needs repair"
	if err == nil && evidence.ValidatePolicy(data) == nil {
		v.Policy = "OBSERVE"
	}
	v.Recovery = recovery(root)
	v.LastFailure = lastFailure(root)
	_, err = os.Stat(filepath.Join(root, "secrets", "response.json"))
	v.Configured = err == nil
	v.Releasable = a.CanRelease()
	if f, e := os.Open(filepath.Join(root, "secrets", "admin.jsonl")); e == nil {
		defer f.Close()
		if info, e := f.Stat(); e == nil && info.Size() > 16384 {
			f.Seek(-16384, io.SeekEnd)
		}
		b, _ := io.ReadAll(io.LimitReader(f, 16384))
		v.History = string(b)
	}
	return v, nil
}

func (a *Admin) CanRelease() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pipe != nil
}

func (a *Admin) Release() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pipe == nil {
		return errors.New("no active dashboard restriction")
	}
	return a.pipe.Close()
}

func (a *Admin) controller(root string, args ...string) (string, error) {
	ctx := context.Background()
	live := len(args) == 3 && args[2] == "--approve-pipe" || len(args) == 4 && args[0] == "live" && args[3] == "--pipe"
	if !live {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, filepath.Join(layout.Binaries(root), "control.exe"), args...)
	cmd.Dir = root
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if live {
		pipe, err := cmd.StdinPipe()
		if err != nil {
			return "", err
		}
		a.mu.Lock()
		a.pipe = pipe
		a.mu.Unlock()
		defer func() { a.mu.Lock(); a.pipe = nil; a.mu.Unlock(); pipe.Close() }()
	}
	b, err := cmd.CombinedOutput()
	msg := strings.TrimSpace(string(b))
	if err != nil {
		return "", fmt.Errorf("%w · %s", err, msg)
	}
	return msg, nil
}

func (a *Admin) Execute(action, target, note string) (result string, err error) {
	if !a.busy.TryLock() {
		return "", errors.New("another action is in progress")
	}
	defer a.busy.Unlock()
	if err = validateRequest(action, target, note); err != nil {
		return "", err
	}
	root, err := adminRoot()
	if err != nil {
		return "", err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	log, err := os.OpenFile(filepath.Join(root, "secrets", "admin.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	defer log.Close()
	record := func(state string) error {
		if e := json.NewEncoder(log).Encode(map[string]string{"at": time.Now().UTC().Format(time.RFC3339), "operator": user.User.Sid.String(), "action": action, "target": target, "note": note, "state": state}); e != nil {
			return e
		}
		return log.Sync()
	}
	if err = record("requested"); err != nil {
		return "", err
	}
	defer func() {
		state := "completed"
		if err != nil {
			state = "failed or declined"
		}
		if e := record(state); e != nil {
			err = errors.Join(err, fmt.Errorf("check outcome, log failed: %w", e))
		}
	}()
	if _, err = guard(root); err != nil {
		return "", err
	}
	if action == "preview" {
		msg, e := a.controller(root, "restrict", target)
		return strings.ReplaceAll(msg, "Ctrl+C releases early.", "Use Release early in the dashboard."), e
	}
	if action == "verify" {
		return a.controller(root, "verify-rollback")
	}
	if action == "audit" {
		return a.controller(root, "audit")
	}
	prompt := changes[action]
	if action == "restrict" {
		preview, e := a.controller(root, "restrict", target)
		if e != nil {
			return "", e
		}
		prompt += "\n\n" + strings.ReplaceAll(preview, "Ctrl+C releases early.", "Use Release early in the dashboard.")
	}
	start := time.Now()
	text, e := windows.UTF16PtrFromString(prompt + "\n\nReason: " + note + "\n\nApprove this local action?")
	if e != nil {
		return "", e
	}
	title, _ := windows.UTF16PtrFromString("WinLock · Administrator approval")
	answer, e := windows.MessageBox(0, text, title, windows.MB_YESNO|windows.MB_ICONWARNING|windows.MB_DEFBUTTON2|windows.MB_SETFOREGROUND)
	if e != nil || answer != 6 || time.Since(start) > 2*time.Minute {
		return "", errors.New("approval declined or expired")
	}
	if _, err = guard(root); err != nil {
		return "", err
	}
	if err = record("approved"); err != nil {
		return "", err
	}
	if action == "restrict" {
		return a.controller(root, "restrict", target, "--approve-pipe")
	}
	lock, err := os.OpenFile(filepath.Join(root, "secrets", "response.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if windows.LockFileEx(windows.Handle(lock.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{}) != nil || recovery(root) == "Check required" {
		return "", errors.New("finish setup or verify rollback first")
	}
	if action == "repair" {
		return a.controller(root, "repair-policy", "--approve")
	}
	return serviceAction(root, action)
}
