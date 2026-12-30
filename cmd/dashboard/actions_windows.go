package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"winlock/internal/evidence"
	"winlock/internal/operations"
)

// Only OS tools with fixed filenames. No free-form command line, target path or shell.
var consoles = map[string]string{
	"Windows Services": "services.msc", "Task Manager": "Taskmgr.exe", "Task Scheduler": "taskschd.msc",
	"Local Users and Groups": "lusrmgr.msc", "Windows Firewall": "wf.msc", "Event Viewer": "eventvwr.msc",
}

func consoleRow(name string) row {
	file := consoles[name]
	if file == "" {
		return row{}
	}
	return row{Name: name, State: "Windows", Detail: "Open " + file + " in a separate administrator window. Windows edition and policy apply.", Identity: fingerprint(file), Actions: []string{"Open"}}
}
func launch(name string) error {
	file := consoles[name]
	if file == "" {
		return errors.New("unsupported console")
	}
	sys, e := windows.GetSystemDirectory()
	if e != nil {
		return e
	}
	target := filepath.Join(sys, file)
	if _, err := os.Stat(target); err != nil {
		return err
	}
	cmd := exec.Command(target)
	if filepath.Ext(file) == ".msc" {
		cmd = exec.Command(filepath.Join(sys, "mmc.exe"), target)
	}
	cmd.Dir = sys
	if e = cmd.Start(); e != nil {
		return e
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

type Request struct {
	Decisions                               evidence.DecisionPolicy
	Group, Target, Action, Reason, Revision string
	Policy                                  evidence.AlertPolicy
}

func resolve(root string, q Request) (row, error) {
	switch q.Group {
	case "Protect":
		b, e := operations.Protect(root, time.Now, nil)
		if e != nil {
			return row{}, e
		}
		item, e := b.Find(q.Target)
		if e != nil {
			return row{}, e
		}
		if item.Revision != q.Revision {
			return row{}, errors.New("proposal changed. Reload Protect")
		}
		return item.Row(), nil
	case "Decisions":
		return decisionRow(root, q)
	case "Files":
		r, _, err := fileChange(root, q)
		return r, err
	case "Services":
		if q.Target != "WinLockLab" {
			return row{}, errors.New("use Windows Services for this target")
		}
		m, e := mgr.Connect()
		if e != nil {
			return row{}, e
		}
		defer m.Disconnect()
		return serviceRow(m, root, q.Target)
	case "Tools":
		if consoles[q.Target] == "" {
			return row{}, errors.New("unsupported tool")
		}
		return consoleRow(q.Target), nil
	case "Alerts":
		if e := q.Policy.Validate(); e != nil {
			return row{}, e
		}
		old, e := evidence.ReadAlerts(filepath.Join(root, "secrets", "alerts.json"))
		if e != nil {
			return row{}, e
		}
		if q.Revision != fingerprint(old) {
			return row{}, errors.New("settings changed. Reload before editing")
		}
		if fingerprint(old) == fingerprint(q.Policy) {
			return row{}, errors.New("no policy changes")
		}
		state := "Paused"
		if q.Policy.Enabled {
			state = "Enabled"
		}
		return row{Name: fmt.Sprintf("%s · %s · %d min cooldown", state, strings.Join(q.Policy.Rules, ", "), q.Policy.Cooldown), Identity: fingerprint([]any{old, q.Policy}), Actions: []string{"Save rules"}}, nil
	}
	return row{}, errors.New("unsupported action group")
}
func (a *Admin) Prepare(q Request) (operations.Preview, error) {
	var zero operations.Preview
	if !a.busy.TryLock() {
		return zero, errors.New("finish the current action first")
	}
	defer a.busy.Unlock()
	root, e := managedRoot()
	if e != nil {
		return zero, e
	}
	if recovery(root) == "Check required" {
		return zero, errors.New("verify rollback first")
	}
	if q.Group == "Files" && q.Action != "Remove watch" {
		return zero, errors.New("use the native file picker")
	}
	if q.Group == "Protect" && operations.IsSimulation(q.Action) && a.reconciliation != "" {
		return zero, errors.New("startup recovery failed. Restart after checking Protect storage")
	}
	if q.Group == "Decisions" {
		user, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return zero, err
		}
		q.Decisions.Owner = user.User.Sid.String()
	}
	r, e := resolve(root, q)
	if e != nil {
		return zero, e
	}
	p, e := a.gate.Prepare(time.Now(), q.Group, r, q.Action, q.Reason)
	if e == nil {
		a.request = q
	}
	return p, e
}

func (a *Admin) Confirm(id string) (result string, err error) {
	if !a.busy.TryLock() {
		return "", errors.New("finish the current action first")
	}
	defer a.busy.Unlock()
	p, identity, e := a.gate.Take(id, time.Now())
	if e != nil {
		return "", e
	}
	q := a.request
	a.request = Request{}
	root, e := managedRoot()
	if e != nil {
		return "", e
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return "", e
	}
	log, e := os.OpenFile(filepath.Join(root, "secrets", "admin.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return "", e
	}
	defer log.Close()
	record := func(state string) error {
		v := map[string]string{"at": time.Now().UTC().Format(time.RFC3339), "operator": user.User.Sid.String(), "action": p.Action, "target": p.Target, "note": p.Reason, "state": state, "id": p.ID, "group": p.Group, "identity": identity}
		if err := json.NewEncoder(log).Encode(v); err != nil {
			return err
		}
		return log.Sync()
	}
	if e = record("requested"); e != nil {
		return "", e
	}
	defer func() {
		state := result
		if err != nil {
			state = "Incomplete: " + err.Error()
		}
		if e := record(state); e != nil {
			err = errors.Join(err, fmt.Errorf("check outcome, journal failed: %w", e))
		}
	}()
	title, _ := windows.UTF16PtrFromString("WinLock · Administrator approval")
	msg, e := windows.UTF16PtrFromString(p.Action + " · " + p.Target + "\n\n" + p.Impact + "\n" + p.Recovery + "\n\nReason: " + p.Reason + "\n\nApprove this action?")
	if e != nil {
		return "", e
	}
	answer, e := windows.MessageBox(0, msg, title, windows.MB_YESNO|windows.MB_ICONWARNING|windows.MB_DEFBUTTON2|windows.MB_SETFOREGROUND)
	if e != nil || answer != 6 {
		return "", errors.New("approval declined")
	}
	lock, e := os.OpenFile(filepath.Join(root, "secrets", "response.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return "", e
	}
	defer lock.Close()
	if windows.LockFileEx(windows.Handle(lock.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{}) != nil || recovery(root) == "Check required" {
		return "", errors.New("finish setup or verify rollback first")
	}
	if _, e = guard(root); e != nil {
		return "", e
	}
	fresh, e := resolve(root, q)
	if e != nil {
		return "", e
	}
	if e = operations.Check(p, identity, fresh, time.Now()); e != nil {
		return "", e
	}
	if e = record("approved"); e != nil {
		return "", e
	}
	switch p.Group {
	case "Protect":
		_, e = operations.Protect(root, time.Now, &operations.ReviewRequest{ID: q.Target, Operator: user.User.Sid.String(), Identity: identity, Preview: p})
		if e != nil {
			return "", e
		}
		return "Simulation receipt saved locally. No endpoint changes.", nil
	case "Decisions":
		return saveDecisions(root, q.Decisions)
	case "Files":
		return commitFiles(root, q, identity)
	case "Tools":
		return "Launch requested. Review results in Windows.", launch(p.Target)
	case "Alerts":
		return "Alert settings verified on disk. The service applies them on its next sample.", writeAlerts(root, q.Policy)
	case "Services":
		return operateService(root, p, identity)
	}
	return "", errors.New("unknown request")
}
func writeAlerts(root string, p evidence.AlertPolicy) error {
	if e := p.Validate(); e != nil {
		return e
	}
	if e := writeSetting(root, "alerts.json", p); e != nil {
		return e
	}
	path := filepath.Join(root, "secrets", "alerts.json")
	got, e := evidence.ReadAlerts(path)
	if e != nil || got.Enabled != p.Enabled || got.Cooldown != p.Cooldown || !slices.Equal(got.Rules, p.Rules) {
		return errors.New("could not verify saved settings")
	}
	return nil
}
func writeSetting(root, name string, data any) error {
	dir := filepath.Join(root, "secrets")
	f, e := os.CreateTemp(dir, "alerts-*.tmp")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(data)
	if e = errors.Join(e, f.Sync(), f.Close()); e != nil {
		return e
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}
func operateService(root string, p operations.Preview, identity string) (string, error) {
	if p.Target != "WinLockLab" {
		return "", errors.New("protected service")
	}
	m, e := mgr.Connect()
	if e != nil {
		return "", e
	}
	defer m.Disconnect()
	s, e := openService(m, p.Target, windows.SERVICE_START|windows.SERVICE_STOP|windows.SERVICE_ENUMERATE_DEPENDENTS)
	if e != nil {
		return "", e
	}
	defer s.Close()
	r, e := describeService(s, root)
	if e != nil {
		return "", e
	}
	if e = operations.Check(p, identity, r, time.Now()); e != nil {
		return "", e
	}
	var final string
	e = operations.Drive(p.Action, func(action string) error {
		now, e := describeService(s, root)
		if e != nil {
			return e
		}
		if !slices.Contains(now.Actions, action) {
			return errors.New("service state or configuration changed")
		}
		deps, e := s.ListDependentServices(svc.AnyActivity)
		if e != nil || len(deps) > 0 {
			return errors.New("cannot rule out dependent services")
		}
		want := svc.Running
		final = "Running"
		if action == "Stop" {
			_, e = s.Control(svc.Stop)
			want = svc.Stopped
			final = "Stopped"
		} else {
			e = s.Start()
		}
		if e != nil {
			return e
		}
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			st, err := s.Query()
			if err != nil {
				return err
			}
			if st.State == want {
				return nil
			}
			time.Sleep(250 * time.Millisecond)
		}
		return errors.New("transition timed out. Check Windows Services before retrying")
	})
	if e != nil {
		return "", e
	}
	return "Verified " + p.Target + " · " + final, nil
}

func (*Admin) Proposals() (operations.ReviewBoard, error) {
	root, e := managedRoot()
	if e != nil {
		return operations.ReviewBoard{}, e
	}
	return operations.Protect(root, time.Now, nil)
}

func (a *Admin) CancelProposal(id string) {
	a.busy.Lock()
	defer a.busy.Unlock()
	if a.gate.CancelProposal(id) {
		a.request = Request{}
	}
}
