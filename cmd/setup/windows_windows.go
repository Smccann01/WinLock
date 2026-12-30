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
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"winlock/internal/evidence"
)

func wide(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
func platform(b bundle, args []string) error {
	ui := len(args) == 0 || len(args) == 1 && args[0] == "interactive"
	if !windows.GetCurrentProcessToken().IsElevated() {
		if !ui {
			return errors.New("open an elevated Command Prompt")
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		return windows.ShellExecute(0, wide("runas"), wide(exe), wide("interactive"), nil, 1)
	}
	title := wide("WinLock " + b.meta.Version)
	if ui {
		choice, err := windows.MessageBox(0, wide("Install or upgrade WinLock in Program Files?\n\nClose the dashboard first. Setup will start the local monitoring service and keep existing evidence and device identity. No Exchange subscription is required."), title, windows.MB_YESNO|windows.MB_DEFBUTTON2)
		if err != nil || choice != 6 {
			return err
		}
		args = []string{"install"}
	}
	if len(args) != 1 {
		return errors.New("expected install, verify, rollback, recover, remove or verify-package")
	}
	switch args[0] {
	case "install", "verify", "rollback", "recover", "remove":
	default:
		return errors.New("unknown operation")
	}
	err := deploy(b, args[0])
	if ui {
		if err != nil {
			windows.MessageBox(0, wide(err.Error()), title, windows.MB_ICONERROR)
			return err
		}
		choice, _ := windows.MessageBox(0, wide("Installation complete. Open the WinLock dashboard now?\n\nYou can also open dashboard.exe in Program Files\\WinLock later."), title, windows.MB_YESNO|windows.MB_ICONINFORMATION)
		if choice == 6 {
			base, e := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
			if e == nil {
				root := filepath.Join(base, "WinLock")
				e = windows.ShellExecute(0, wide("open"), wide(filepath.Join(root, "dashboard.exe")), nil, wide(root), windows.SW_SHOWNORMAL)
			}
			if e != nil {
				windows.MessageBox(0, wide("Installation succeeded. Could not open the dashboard. "+e.Error()), title, windows.MB_ICONWARNING)
			}
		}
	}
	return err
}
func regularDir(path string, create bool) error {
	if create {
		if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
			return err
		}
	}
	attrs, err := windows.GetFileAttributes(wide(path))
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("unsafe installation directory %s", path)
	}
	return nil
}
func deploy(b bundle, action string) error {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if err != nil {
		return err
	}
	root := filepath.Join(base, "WinLock")
	scm, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer scm.Disconnect()
	service := &nativeService{scm: scm, exe: filepath.Join(root, "agent.exe")}
	service.handle, err = scm.OpenService("WinLock")
	if err != nil && !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return err
	}
	defer func() {
		if service.handle != nil {
			service.handle.Close()
		}
	}()
	if service.handle != nil {
		cfg, err := service.handle.Config()
		if err != nil {
			return err
		}
		if !strings.EqualFold(cfg.BinaryPathName, `"`+service.exe+`"`) || !strings.EqualFold(cfg.ServiceStartName, `NT AUTHORITY\LocalService`) || cfg.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS {
			return errors.New("refusing unrelated WinLock service")
		}
	}
	if err = regularDir(root, action == "install"); err != nil {
		return err
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	for _, item := range []struct{ name, rights string }{{"secrets", "RX"}, {"data", "M"}, {"releases", ""}} {
		path := filepath.Join(root, item.name)
		if err = regularDir(path, action == "install"); err != nil {
			return err
		}
		if action == "install" {
			acl := []string{path, "/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"}
			if item.rights != "" {
				acl = append(acl, "*S-1-5-19:(OI)(CI)"+item.rights)
			}
			if out, err := exec.Command(filepath.Join(sys, "icacls.exe"), acl...).CombinedOutput(); err != nil {
				return fmt.Errorf("directory permissions: %w %s", err, out)
			}
		}
	}
	lock, err := os.OpenFile(filepath.Join(root, "secrets", "response.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = windows.LockFileEx(windows.Handle(lock.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{}); err != nil {
		return errors.New("another setup or response operation is active")
	}
	data, err := os.ReadFile(filepath.Join(root, "secrets", "last-response.json"))
	var last struct{ Verified bool }
	if !os.IsNotExist(err) && (err != nil || json.Unmarshal(data, &last) != nil || !last.Verified) {
		return errors.New("run control.exe verify-rollback before changing the installation")
	}
	m := manager{root, service}
	entries, err := os.ReadDir(m.dir())
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if validID.MatchString(entry.Name()) {
			if err = regularDir(filepath.Join(m.dir(), entry.Name()), false); err != nil {
				return err
			}
		}
	}
	return m.run(action, b, service.handle != nil)
}

type nativeService struct {
	scm    *mgr.Mgr
	handle *mgr.Service
	exe    string
}

func (n *nativeService) mode(start uint32) error {
	return windows.ChangeServiceConfig(n.handle.Handle, windows.SERVICE_NO_CHANGE, start, windows.SERVICE_NO_CHANGE, nil, nil, nil, nil, nil, nil, nil)
}
func (n *nativeService) stop() error {
	if n.handle == nil {
		return nil
	}
	if err := n.mode(mgr.StartDisabled); err != nil {
		return err
	}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		st, err := n.handle.Query()
		if err != nil {
			return err
		}
		switch st.State {
		case svc.Stopped:
			return nil
		case svc.Running:
			if _, err = n.handle.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
				return err
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return errors.New("service stop timed out")
}
func (n *nativeService) start() error {
	if n.handle == nil {
		h, err := n.scm.CreateService("WinLock", n.exe, mgr.Config{StartType: mgr.StartManual, ServiceStartName: `NT AUTHORITY\LocalService`, DisplayName: "WinLock"})
		if err != nil {
			return err
		}
		n.handle = h
	} else if err := n.mode(mgr.StartManual); err != nil {
		return err
	}
	if err := n.handle.Start(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		st, err := n.handle.Query()
		if err != nil {
			return err
		}
		if st.State == svc.Stopped {
			return fmt.Errorf("agent stopped during startup (code %d)", st.Win32ExitCode)
		}
		if st.State == svc.Running && ready(ctx, st.ProcessId) {
			return n.mode(mgr.StartAutomatic)
		}
		time.Sleep(time.Second)
	}
	return errors.New("agent did not produce a verified sample within 75 seconds")
}
func ready(ctx context.Context, pid uint32) bool {
	c, err := winio.DialPipeAccess(ctx, evidence.Pipe, windows.GENERIC_READ)
	if err != nil {
		return false
	}
	defer c.Close()
	fd, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return false
	}
	var actual uint32
	if windows.GetNamedPipeServerProcessId(windows.Handle(fd.Fd()), &actual) != nil || actual != pid {
		return false
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var view evidence.View
	return json.NewDecoder(io.LimitReader(c, 16<<20)).Decode(&view) == nil && view.Latest.Sequence > 0 && !view.Latest.At.IsZero()
}
func (n *nativeService) remove() error {
	if n.handle == nil {
		return nil
	}
	if err := n.handle.Delete(); err != nil {
		return err
	}
	n.handle.Close()
	n.handle = nil
	for range 50 {
		h, err := n.scm.OpenService("WinLock")
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		if h != nil {
			h.Close()
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("service deletion pending, close service management windows and run recover")
}
