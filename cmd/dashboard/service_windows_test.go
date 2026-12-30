package main

import (
	"database/sql"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"winlock/internal/evidence"

	"winlock/internal/telemetry"
)

func TestServicePipe(t *testing.T) {
	if os.Getenv("WINLOCK_SMOKE") != "1" {
		t.Skip("requires a running test service")
	}
	deadline := time.Now().Add(150 * time.Second)
	var last error
	var sequence int64
	var at time.Time
	for time.Now().Before(deadline) {
		v, err := (&Console{}).Snapshot()
		if err == nil {
			s := v.Latest
			if s.Host == "" || len(s.Processes) == 0 || s.Network == nil || len(s.Files) < 3 || len(s.Drivers) == 0 || s.Cursor == "" || s.Sequence < 1 {
				t.Fatal("missing inventory or sequence")
			}
			if sequence == 0 {
				sequence, at = s.Sequence, s.At
			}
			if s.Sequence > sequence && s.At.After(at) {
				t.Logf("successive sample sequences %d and %d, collector issue count %d", sequence, s.Sequence, len(s.Issues))
				return
			}
			err = errors.New("waiting for next sample")
		}
		last = err
		time.Sleep(time.Second)
	}
	t.Fatal(last)
}

func TestNativeDelivery(t *testing.T) {
	if os.Getenv("WINLOCK_SMOKE") != "1" {
		t.Skip("requires loopback test receiver")
	}
	db, err := sql.Open("sqlite", os.Getenv("WINLOCK_FLEET_DB"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		devices, err := telemetry.Devices(db)
		if err == nil && len(devices) == 1 && !devices[0].Fixture && devices[0].Latest != nil && devices[0].Pending == 0 && devices[0].Latest.Sequence >= 1 {
			p := devices[0].Latest.Pilot
			if p == nil || p.IntervalMS == 0 {
				time.Sleep(time.Second)
				continue
			}
			if p.WorkingBytes <= 0 || p.DiskBytes <= 0 || len(p.Build) != 64 {
				t.Fatal("invalid agent metrics")
			}
			t.Logf("Pilot sample CPU %d ms over %d ms, working set %d, database %d", p.CPUMS, p.IntervalMS, p.WorkingBytes, p.DiskBytes)
			if len(devices[0].Latest.Peers) != 0 {
				t.Fatal("unexpected peer data")
			}
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatal("no authenticated service delivery")
}

// Exercise the installed LocalService identity and leave audit policy unchanged.
func TestNativeActivity(t *testing.T) {
	if os.Getenv("WINLOCK_SMOKE") != "1" {
		t.Skip("requires an isolated installed service")
	}
	dir := filepath.Join(os.Getenv("ProgramFiles"), "WinLock")
	file, err := os.CreateTemp(dir, "workload-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(file.Name())
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(filepath.Join(sys, "whoami.exe"))
	if err = child.Run(); err != nil {
		t.Fatal(err)
	}
	proc := fmt.Sprintf("whoami.exe · PID %d", child.Process.Pid)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	conn, err := net.DialTimeout("tcp4", l.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	expected := map[string]string{"file": filepath.Base(file.Name()), "process start": "Started · " + proc, "process exit": "Exited · " + proc, "tcp": "Dest " + l.Addr().String()}
	found := map[string]time.Duration{}
	deadline := time.Now().Add(12 * time.Second)
	var security string
	for time.Now().Before(deadline) && len(found) < len(expected) {
		v, err := (&Console{}).Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		security = v.Pending.Security
		for _, batch := range []evidence.Activity{v.Latest.Activity, v.Pending} {
			for _, e := range batch.Events {
				for label, needle := range expected {
					if _, ok := found[label]; !ok && strings.Contains(strings.ToLower(e.Detail), strings.ToLower(needle)) {
						found[label] = time.Since(e.Time)
					}
				}
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Logf("Security subscription %s. Captured %d of %d workload events", security, len(found), len(expected))
	for label := range expected {
		if delay, ok := found[label]; ok {
			t.Logf("%s observed after %s", label, delay)
		} else {
			t.Logf("%s missed", label)
		}
	}
	if _, ok := found["file"]; !ok {
		t.Error("installation directory change missed")
	}
	if os.Getenv("WINLOCK_REQUIRE_AUDIT") == "1" && len(found) != len(expected) {
		t.Error("audit workload incomplete")
	}
}

// TestDesktopSnapshot also exercises degraded collectors without requiring
// access to Security events or a full Windows service installation.
func TestDesktopSnapshot(t *testing.T) {
	if os.Getenv("WINLOCK_SNAPSHOT_SMOKE") != "1" {
		t.Skip("requires a running WinLock agent with an initial sample")
	}
	v, err := (&Console{}).Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	s := v.Latest
	host, err := os.Hostname()
	if err != nil || s.Host != host || len(s.Processes) == 0 || s.Sequence < 1 || time.Since(s.At) > 2*time.Minute || s.At.After(time.Now()) {
		t.Fatal("missing, stale or mismatched local observation")
	}
	t.Logf("desktop received sequence %d with %d processes and %d issues", s.Sequence, len(s.Processes), len(s.Issues))
}

func TestSnapshotRetry(t *testing.T) {
	for _, tc := range []struct {
		first, second error
		wantCalls     int
	}{
		{nil, nil, 1},
		{os.ErrPermission, nil, 1},
		{os.ErrDeadlineExceeded, nil, 2},
		{os.ErrDeadlineExceeded, os.ErrDeadlineExceeded, 2},
		{os.ErrDeadlineExceeded, os.ErrPermission, 2},
	} {
		calls := 0
		_, err := readSnapshot(func() (*evidence.View, error) {
			calls++
			if calls == 1 {
				return nil, tc.first
			}
			return nil, tc.second
		})
		want := tc.first
		if tc.wantCalls == 2 {
			want = tc.second
		}
		if calls != tc.wantCalls || err != want {
			t.Fatalf("%+v: calls=%d error=%v", tc, calls, err)
		}
	}
}
