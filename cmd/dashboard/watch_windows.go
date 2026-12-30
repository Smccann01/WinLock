package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"io"
	"io/fs"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"winlock/internal/evidence"
	"winlock/internal/watch"
)

type Desk struct {
	lock   sync.Mutex
	latest *watch.Capture
}
type Review struct {
	Capture watch.Capture
	Token   string
}

func workspace() (*sql.DB, error) {
	root, err := adminRoot()
	if err != nil {
		return nil, err
	}
	if _, err = guard(root); err != nil {
		return nil, err
	}
	return watch.Open(filepath.Join(root, "releases", "investigations.db"))
}
func (*Desk) Board() (watch.Board, error) {
	db, err := workspace()
	if err != nil {
		return watch.Board{}, err
	}
	defer db.Close()
	return watch.Read(db)
}
func (*Desk) Evidence(id int) (watch.Report, error) {
	db, err := workspace()
	if err != nil {
		return watch.Report{}, err
	}
	defer db.Close()
	return watch.Evidence(db, id)
}
func (d *Desk) Update(r watch.Request) (watch.Board, error) {
	var empty watch.Board
	if !d.lock.TryLock() {
		return empty, errors.New("finish the current review first")
	}
	defer d.lock.Unlock()
	db, err := workspace()
	if err != nil {
		return empty, err
	}
	defer db.Close()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return empty, err
	}
	if r.Action == "approve" || r.Action == "policy" {
		msg := fmt.Sprintf("Apply dashboard monitoring settings?\n\nScan interval in minutes (0 = manual): %d\nFailure threshold: %d\nSign-ins: %t\nStartup checks: %t", r.Policy.Interval, r.Policy.Failures, r.Policy.Identity, r.Policy.Startup)
		if r.Action == "approve" {
			if d.latest == nil || r.Token != watch.Token(d.latest) {
				return empty, errors.New("review the latest capture first")
			}
			msg = fmt.Sprintf("Accept current values for these baselines? %s\n\nCaptured %s\n%d changes will be accepted.\nCapture SHA-256 %s", strings.Join(watch.Eligible(d.latest), ", "), d.latest.At.Format(time.RFC3339), len(d.latest.Changes), r.Token)
		}
		title, _ := windows.UTF16PtrFromString("WinLock · Review approval")
		prompt, _ := windows.UTF16PtrFromString(msg)
		answer, e := windows.MessageBox(0, prompt, title, windows.MB_YESNO|windows.MB_ICONWARNING|windows.MB_DEFBUTTON2|windows.MB_SETFOREGROUND)
		if e != nil || answer != 6 {
			return empty, errors.New("review declined")
		}
	}
	if err = watch.Apply(db, r, d.latest, user.User.Sid.String(), time.Now()); err != nil {
		return empty, err
	}
	return watch.Read(db)
}

func (d *Desk) Scan(mission string) (Review, error) {
	if !d.lock.TryLock() {
		return Review{}, errors.New("review already in progress")
	}
	defer d.lock.Unlock()
	db, err := workspace()
	if err != nil {
		return Review{}, err
	}
	defer db.Close()
	cfg, err := watch.Settings(db)
	if err != nil {
		return Review{}, err
	}
	names, err := watch.Sources(mission, cfg.Policy)
	if err != nil {
		return Review{}, err
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return Review{}, err
	}
	root, err := adminRoot()
	if err != nil {
		return Review{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	c := watch.Capture{Mission: mission, At: time.Now().UTC()}
	for _, name := range names {
		g := watch.Group{Name: name}
		if e := collectGroup(ctx, sys, root, &g); e != nil {
			g.Warning = e.Error()
		}
		slices.SortFunc(g.Rows, func(a, b watch.Row) int {
			if name == "Sign-ins" {
				return strings.Compare(b.Name, a.Name)
			}
			return strings.Compare(a.Name, b.Name)
		})
		c.Groups = append(c.Groups, g)
	}
	watch.Compare(&c, cfg)
	d.latest = &c
	return Review{c, watch.Token(&c)}, nil
}

func output(ctx context.Context, sys, exe string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, filepath.Join(sys, exe), args...)
	cmd.Dir = sys
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(pipe, (4<<20)+1))
	pipe.Close()
	wait := cmd.Wait()
	if len(b) > 4<<20 {
		return nil, errors.New("source exceeded 4 MiB")
	}
	return b, errors.Join(err, wait)
}
func collectGroup(ctx context.Context, sys, root string, g *watch.Group) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	add := func(name, value, state string) {
		g.Rows = append(g.Rows, watch.Row{Name: name, Value: value, State: state})
	}
	switch g.Name {
	case "Files":
		for _, file := range []string{filepath.Join(root, "policy.json"), filepath.Join(root, "canary.txt"), filepath.Join(sys, "drivers", "etc", "hosts")} {
			hash, e := evidence.Fingerprint(file)
			if e != nil {
				return e
			}
			add(file, hash, "")
		}
	case "Listeners":
		data, e := output(ctx, sys, "netstat.exe", "-ano")
		if e != nil {
			return e
		}
		rows, e := evidence.TCP(string(data))
		if e != nil {
			return e
		}
		seen := map[string]bool{}
		for _, r := range rows {
			addr, e := netip.ParseAddrPort(r.Remote)
			if e != nil || addr.Port() != 0 || seen[r.Local] {
				continue
			}
			if r.State != "LISTENING" {
				return errors.New("unrecognized TCP listener state")
			}
			seen[r.Local] = true
			add(r.Local, "TCP", fmt.Sprintf("PID %d", r.PID))
		}
		if len(seen) == 0 {
			return errors.New("no recognizable TCP listeners")
		}
	case "Services":
		return serviceInventory(ctx, g)
	case "Tasks":
		base := filepath.Join(sys, "Tasks")
		return filepath.WalkDir(base, func(path string, item fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if len(g.Rows) >= 2048 {
				return errors.New("task limit reached")
			}
			if item.Type()&fs.ModeSymlink != 0 {
				return errors.New("skipped linked task path")
			}
			if item.IsDir() {
				return nil
			}
			hash, e := evidence.Fingerprint(path)
			if e != nil {
				return e
			}
			name, e := filepath.Rel(base, path)
			if e != nil {
				return e
			}
			add(name, hash, "Task definition")
			return nil
		})
	case "Startup":
		for _, hive := range []struct {
			key  registry.Key
			name string
		}{{registry.LOCAL_MACHINE, "Machine"}, {registry.CURRENT_USER, "Operator"}} {
			for _, sub := range []string{"Run", "RunOnce"} {
				k, e := registry.OpenKey(hive.key, `SOFTWARE\Microsoft\Windows\CurrentVersion\`+sub, registry.QUERY_VALUE)
				if errors.Is(e, registry.ErrNotExist) {
					continue
				}
				if e != nil {
					return e
				}
				defer k.Close()
				names, e := k.ReadValueNames(-1)
				if e != nil {
					return e
				}
				for _, name := range names {
					if len(g.Rows) >= 512 {
						return errors.New("startup limit reached")
					}
					v, _, e := k.GetStringValue(name)
					if e != nil {
						return e
					}
					add(hive.name+" / "+sub+" / "+name, watch.Digest([]byte(v)), "Startup value")
				}
			}
		}
	case "Sign-ins":
		data, e := output(ctx, sys, "wevtutil.exe", "qe", "Security", "/q:*[System[(EventID=4625 or EventID=4624 or EventID=4740 or EventID=4778 or EventID=4779) and TimeCreated[timediff(@SystemTime) <= 86400000]]]", "/c:150", "/rd:true", "/f:xml", "/e:Events", "/uni:true")
		if e != nil {
			return fmt.Errorf("Security log unavailable · %w", e)
		}
		events, _, e := evidence.Security(data, "")
		if e != nil {
			return e
		}
		for _, event := range events {
			state := map[string]string{"4624": "Success", "4625": "Failed", "4740": "Lockout", "4778": "Reconnect", "4779": "Disconnect"}[strings.Fields(event.Detail)[0]]
			add(event.Time.UTC().Format(time.RFC3339), event.Detail, state)
		}
	default:
		return errors.New("unsupported source")
	}
	return nil
}
func serviceInventory(ctx context.Context, g *watch.Group) error {
	m, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer m.Disconnect()
	names, e := m.ListServices()
	if e != nil {
		return e
	}
	if len(names) == 0 || len(names) > 2048 {
		return errors.New("service inventory unavailable or over limit")
	}
	missed := 0
	for _, name := range names {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		k, e := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+name, registry.QUERY_VALUE)
		if e != nil {
			missed++
			continue
		}
		start, _, e := k.GetIntegerValue("Start")
		delayed, _, _ := k.GetIntegerValue("DelayedAutoStart")
		image, _, err := k.GetStringValue("ImagePath")
		k.Close()
		if e != nil || err != nil {
			missed++
			continue
		}
		mode := map[uint64]string{0: "Boot", 1: "System", 2: "Automatic", 3: "Manual", 4: "Disabled"}[start]
		if mode == "" {
			missed++
			continue
		}
		if start == 2 && delayed == 1 {
			mode += " (delayed)"
		}
		state := "Unknown"
		n, _ := windows.UTF16PtrFromString(name)
		h, e := windows.OpenService(m.Handle, n, windows.SERVICE_QUERY_STATUS)
		if e == nil {
			s := mgr.Service{Handle: h, Name: name}
			st, err := s.Query()
			s.Close()
			if err == nil {
				state = map[svc.State]string{svc.Running: "Running", svc.Stopped: "Stopped", svc.Paused: "Paused"}[st.State]
				if state == "" {
					state = "Transitioning"
				}
			}
		}
		g.Rows = append(g.Rows, watch.Row{Name: name, Value: mode + " · " + watch.Digest([]byte(image)), State: state})
	}
	if missed > 0 {
		return fmt.Errorf("%d service configurations unreadable", missed)
	}
	return nil
}
