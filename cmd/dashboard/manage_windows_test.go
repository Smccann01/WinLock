package main

import (
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"winlock/internal/evidence"
	"winlock/internal/operations"
)

// Only present in the test executable. No production service is registered by this file.
type labWorker struct{}

func (labWorker) Execute(_ []string, in <-chan svc.ChangeRequest, out chan<- svc.Status) (bool, uint32) {
	status := svc.Status{State: svc.Running, Accepts: svc.AcceptStop}
	out <- status
	for req := range in {
		if req.Cmd == svc.Stop {
			out <- svc.Status{State: svc.StopPending}
			return false, 0
		}
		if req.Cmd == svc.Interrogate {
			out <- status
		}
	}
	return false, 0
}
func TestMain(m *testing.M) {
	if strings.EqualFold(filepath.Base(os.Args[0]), "WinLockLab.exe") {
		if service, err := svc.IsWindowsService(); err != nil || !service {
			os.Exit(2)
		}
		if err := svc.Run("WinLockLab", labWorker{}); err != nil {
			os.Exit(3)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestWindowsAdminRead(t *testing.T) {
	procs, e := processRows()
	if e != nil || len(procs.Rows) == 0 {
		t.Fatal("processes", e)
	}
	sessions, e := sessionRows()
	if e != nil || len(sessions.Rows) == 0 {
		t.Fatal("sessions", e)
	}
	users, e := accountRows()
	if e != nil || len(users.Rows) == 0 {
		t.Fatal("accounts", e)
	}
	if _, e = resolve("", Request{Group: "Services", Target: "WinLock"}); e == nil {
		t.Fatal("unapproved target")
	}
	if _, e = resolve("", Request{Group: "Tools", Target: "not a Windows tool"}); e == nil {
		t.Fatal("arbitrary tool")
	}
	root := t.TempDir()
	if e = os.Mkdir(filepath.Join(root, "secrets"), 0700); e != nil {
		t.Fatal(e)
	}
	p := evidence.DefaultAlerts()
	q := Request{Group: "Alerts", Revision: fingerprint(p), Policy: p}
	q.Policy.Enabled = true
	if _, e = resolve(root, q); e != nil {
		t.Fatal(e)
	}
	if e = writeAlerts(root, q.Policy); e != nil {
		t.Fatal(e)
	}
	if _, e = resolve(root, q); e == nil {
		t.Fatal("stale settings")
	}
}
func TestNativeManagedService(t *testing.T) {
	if os.Getenv("WINLOCK_SERVICE_DRILL") != "1" {
		t.Skip("disposable VM only")
	}
	base, e := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(base, "WinLock")
	if _, e = guard(root); e != nil {
		t.Fatal(e)
	}
	source, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	src, e := os.Open(source)
	if e != nil {
		t.Fatal(e)
	}
	defer src.Close()
	file := filepath.Join(root, "WinLockLab.exe")
	m, e := mgr.Connect()
	if e != nil {
		t.Fatal(e)
	}
	defer m.Disconnect()
	if existing, err := m.OpenService("WinLockLab"); err == nil {
		existing.Close()
		t.Fatal("test service already exists")
	} else if err != windows.ERROR_SERVICE_DOES_NOT_EXIST {
		t.Fatal(err)
	}
	dst, e := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		for i := 0; i < 40; i++ {
			if os.Remove(file) == nil {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Error("lab binary cleanup failed")
	}()
	_, e = io.Copy(dst, src)
	if err := dst.Close(); err != nil || e != nil {
		t.Fatal(e, err)
	}
	s, e := m.CreateService("WinLockLab", file, mgr.Config{StartType: mgr.StartManual, ServiceStartName: "NT AUTHORITY\\LocalService", DisplayName: "WinLock test worker"})
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if st, err := s.Query(); err == nil && st.State == svc.Running {
			s.Control(svc.Stop)
		}
		if err := s.Delete(); err != nil {
			t.Error(err)
		}
		s.Close()
	}()
	for _, action := range []string{"Start", "Restart", "Stop"} {
		r, e := serviceRow(m, root, s.Name)
		if e != nil {
			t.Fatal(e)
		}
		var gate operations.Gate
		p, e := gate.Prepare(time.Now(), "Services", r, action, "disposable lab")
		if e != nil {
			t.Fatal(e, r.Refusal)
		}
		if _, e = operateService(root, p, "stale"); e == nil {
			t.Fatal("identity drift accepted")
		}
		msg, e := operateService(root, p, r.Identity)
		if e != nil {
			t.Fatal(e)
		}
		t.Log(msg)
	}
	if got, e := serviceAction(root, "status"); e != nil || got != "Running" {
		t.Fatal(got, e)
	}
}

func TestFileWatchLifecycle(t *testing.T) {
	root := t.TempDir()
	if e := os.Mkdir(filepath.Join(root, "secrets"), 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(root, "demo.txt")
	if e := os.WriteFile(path, []byte("v1"), 0600); e != nil {
		t.Fatal(e)
	}
	q := Request{Action: "Watch file", Target: path, Group: "Files"}
	r, _, e := fileChange(root, q)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, []byte("v2"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = commitFiles(root, q, r.Identity); e == nil {
		t.Fatal("stale approval")
	}
	r, _, e = fileChange(root, q)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = commitFiles(root, q, r.Identity); e != nil {
		t.Fatal(e)
	}
	if _, _, e = fileChange(root, q); e == nil {
		t.Fatal("duplicate")
	}
	q.Action = "Remove watch"
	r, _, e = fileChange(root, q)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = commitFiles(root, q, r.Identity); e != nil {
		t.Fatal(e)
	}
	if b, e := os.ReadFile(path); e != nil || string(b) != "v2" {
		t.Fatal("source altered")
	}
	if _, e = evidence.LocalFingerprint(`\\server\sample\file`); e == nil {
		t.Fatal("UNC path")
	}
}
