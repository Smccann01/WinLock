package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"winlock/internal/evidence"
	"winlock/internal/operations"
	"winlock/internal/watch"
)

type row = operations.Row
type inventory = operations.Inventory

func managedRoot() (string, error) {
	root, e := adminRoot()
	if e == nil {
		_, e = guard(root)
	}
	return root, e
}
func fingerprint(v any) string { b, _ := json.Marshal(v); return watch.Digest(b) }

func (*Admin) Inventory(group string) (inventory, error) {
	root, e := managedRoot()
	if e != nil {
		return inventory{}, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	var list inventory
	switch group {
	case "Services":
		m, err := mgr.Connect()
		if err != nil {
			return list, err
		}
		defer m.Disconnect()
		names, err := m.ListServices()
		if err != nil {
			return list, err
		}
		slices.Sort(names)
		if len(names) > 2048 {
			names = names[:2048]
			list.Warning = "Showing the first 2,048 visible services."
		}
		missed := 0
		for _, name := range names {
			if ctx.Err() != nil {
				list.Warning = "Time limit reached. Partial service inventory."
				break
			}
			r, err := serviceRow(m, root, name)
			if err != nil {
				missed++
				r = row{Name: name, State: "Unavailable", Refusal: err.Error()}
			}
			list.Rows = append(list.Rows, r)
		}
		if missed > 0 {
			list.Warning += fmt.Sprintf(" %d service records unavailable.", missed)
		}
	case "Processes":
		list, e = processRows()
	case "Accounts":
		list, e = accountRows()
	case "Sessions":
		list, e = sessionRows()
	case "Tasks", "Startup", "Sign-ins", "Listeners", "Files":
		sys, err := windows.GetSystemDirectory()
		if err != nil {
			return list, err
		}
		g := watch.Group{Name: group}
		if err = collectGroup(ctx, sys, root, &g); err != nil {
			list.Warning = err.Error()
		}
		for _, r := range g.Rows {
			list.Rows = append(list.Rows, row{Name: r.Name, State: r.State, Detail: r.Value})
		}
		if group == "Files" {
			files, e := evidence.CustomFiles(root)
			if e != nil {
				return list, e
			}
			for _, path := range files {
				digest, err := evidence.LocalFingerprint(path)
				if err != nil {
					digest = err.Error()
				}
				list.Rows = append(list.Rows, row{Name: path, State: "Custom", Detail: digest, Actions: []string{"Remove watch"}})
			}
		}
	case "Tools":
		for name := range consoles {
			list.Rows = append(list.Rows, consoleRow(name))
		}
	default:
		return list, errors.New("unknown inventory")
	}
	slices.SortStableFunc(list.Rows, func(a, b row) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return list, e
}
func openService(m *mgr.Mgr, name string, access uint32) (*mgr.Service, error) {
	ptr, e := windows.UTF16PtrFromString(name)
	if e != nil {
		return nil, e
	}
	h, e := windows.OpenService(m.Handle, ptr, access|windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if e != nil {
		return nil, e
	}
	return &mgr.Service{Handle: h, Name: name}, nil
}
func serviceRow(m *mgr.Mgr, root, name string) (row, error) {
	s, e := openService(m, name, 0)
	if e != nil {
		return row{}, e
	}
	defer s.Close()
	return describeService(s, root)
}
func describeService(s *mgr.Service, root string) (row, error) {
	c, e := s.Config()
	if e != nil {
		return row{}, e
	}
	st, e := s.Query()
	if e != nil {
		return row{}, e
	}
	state := map[svc.State]string{svc.Stopped: "Stopped", svc.Running: "Running", svc.Paused: "Paused"}[st.State]
	if state == "" {
		state = "Transitioning"
	}
	mode := map[uint32]string{2: "Automatic", 3: "Manual", 4: "Disabled"}[c.StartType]
	if mode == "" {
		mode = "Other"
	}
	if c.DelayedAutoStart {
		mode += " (delayed)"
	}
	deps := strings.Join(c.Dependencies, ", ")
	if deps == "" {
		deps = "None listed"
	}
	r := row{Name: s.Name, Label: c.DisplayName, State: state, Detail: fmt.Sprintf("%s · PID %d\nAccount: %s\nDepends on: %s\n%s", mode, st.ProcessId, c.ServiceStartName, deps, c.Description)}
	r.Identity = fingerprint([]any{c, st.ProcessId, st.State})
	switch s.Name {
	case "WinLock", "WinLockStoreObserver":
		r.Refusal = "Use the WinLock panel for the monitoring service."
	case "WinLockLab":
		if !strings.EqualFold(c.BinaryPathName, "\""+filepath.Join(root, "WinLockLab.exe")+"\"") || !strings.EqualFold(c.ServiceStartName, "NT AUTHORITY\\LocalService") || c.StartType != mgr.StartManual || c.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || len(c.Dependencies) != 0 {
			r.Refusal = "Unexpected lab service configuration."
			break
		}
		if state == "Running" && st.Accepts&svc.AcceptStop != 0 {
			r.Actions = []string{"Restart", "Stop"}
		} else if state == "Stopped" {
			r.Actions = []string{"Start"}
		} else {
			r.Refusal = "Wait for a controllable service state."
		}
	default:
		r.Refusal = "Use Windows Services under Tools for operating system and third-party services."
	}
	return r, nil
}
func processRows() (inventory, error) {
	var out inventory
	snap, e := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if e != nil {
		return out, e
	}
	defer windows.CloseHandle(snap)
	var p windows.ProcessEntry32
	p.Size = uint32(unsafe.Sizeof(p))
	for e = windows.Process32First(snap, &p); e == nil; e = windows.Process32Next(snap, &p) {
		if len(out.Rows) >= 4096 {
			out.Warning = "Showing first 4,096 processes."
			return out, nil
		}
		r := row{Name: windows.UTF16ToString(p.ExeFile[:]), Label: fmt.Sprintf("PID %d", p.ProcessID), State: "Visible", Detail: fmt.Sprintf("Parent PID %d · %d threads", p.ParentProcessID, p.Threads)}
		if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p.ProcessID); err == nil {
			var created, ex, k, u windows.Filetime
			if windows.GetProcessTimes(h, &created, &ex, &k, &u) == nil {
				r.Detail += "\nStarted " + time.Unix(0, created.Nanoseconds()).UTC().Format(time.RFC3339)
			}
			buf := make([]uint16, 1024)
			n := uint32(len(buf))
			if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
				r.Detail += "\n" + windows.UTF16ToString(buf[:n])
			}
			var token windows.Token
			if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token) == nil {
				if user, err := token.GetTokenUser(); err == nil {
					r.Detail += "\nOwner " + user.User.Sid.String()
				}
				token.Close()
			}
			windows.CloseHandle(h)
		} else {
			r.State = "Limited details"
		}
		out.Rows = append(out.Rows, r)
	}
	if errors.Is(e, windows.ERROR_NO_MORE_FILES) {
		e = nil
	}
	return out, e
}
func accountRows() (inventory, error) {
	// USER_INFO_1. Never read the password field or expose account comments.
	type info struct {
		Name, Password *uint16
		Age, Privilege uint32
		Home, Comment  *uint16
		Flags          uint32
		Script         *uint16
	}
	var buf *byte
	var count, total uint32
	var out inventory
	err := windows.NetUserEnum(nil, 1, 2, &buf, 1<<20, &count, &total, nil)
	if buf != nil {
		defer windows.NetApiBufferFree(buf)
	}
	if errors.Is(err, windows.ERROR_MORE_DATA) {
		out.Warning = "Account list truncated."
	} else if err != nil {
		return out, err
	}
	for _, x := range unsafe.Slice((*info)(unsafe.Pointer(buf)), count) {
		state := "Enabled"
		if x.Flags&2 != 0 {
			state = "Disabled"
		}
		detail := "Normal user account"
		if x.Flags&16 != 0 {
			detail += " · locked out"
		}
		out.Rows = append(out.Rows, row{Name: windows.UTF16PtrToString(x.Name), State: state, Detail: detail})
	}
	return out, nil
}
func sessionRows() (inventory, error) {
	var out inventory
	var sessions *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &sessions, &n); err != nil {
		return out, err
	}
	if sessions != nil {
		defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(sessions)))
	}
	var current uint32
	err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &current)
	for _, s := range unsafe.Slice(sessions, n) {
		st := map[uint32]string{0: "Active", 1: "Connected", 2: "Connecting", 3: "Shadow", 4: "Disconnected", 5: "Idle", 6: "Listening", 7: "Reset", 8: "Down", 9: "Initializing"}[s.State]
		r := row{Name: fmt.Sprintf("Session %d", s.SessionID), Label: windows.UTF16PtrToString(s.WindowStationName), State: st}
		if err == nil && s.SessionID == current {
			r.Detail = "Current operator session"
		}
		out.Rows = append(out.Rows, r)
	}
	return out, nil
}

type policyView struct {
	Policy   evidence.AlertPolicy
	Rules    []string
	Revision string
}

func (*Admin) AlertSettings() (policyView, error) {
	root, e := managedRoot()
	if e != nil {
		return policyView{}, e
	}
	p, e := evidence.ReadAlerts(filepath.Join(root, "secrets", "alerts.json"))
	return policyView{p, evidence.RuleIDs(), fingerprint(p)}, e
}

func (a *Admin) Simulate(p evidence.AlertPolicy) (evidence.ReplayResult, error) {
	return replayHistory(a, p, evidence.ReplayAlerts)
}
func (a *Admin) ReplayDecisions(p evidence.DecisionPolicy) (evidence.DecisionReplay, error) {
	return replayHistory(a, p, evidence.ReplayDecisions)
}
func replayHistory[P, R any](a *Admin, p P, replay func(context.Context, *sql.DB, P) (R, error)) (R, error) {
	var zero R
	if !a.busy.TryLock() {
		return zero, errors.New("finish the current action first")
	}
	defer a.busy.Unlock()
	root, e := managedRoot()
	if e != nil {
		return zero, e
	}
	path := filepath.Join(root, "data", "observe.db")
	if _, e = os.Stat(path); e != nil {
		return zero, e
	}
	db, e := sql.Open("sqlite", path)
	if e != nil {
		return zero, e
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if _, e = db.ExecContext(ctx, "PRAGMA query_only=1"); e != nil {
		return zero, e
	}
	return replay(ctx, db, p)
}
