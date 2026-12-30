package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"winlock/internal/response"

	"golang.org/x/sys/windows"
)

// This fixture is compiled only into the Windows test executable. Never accept
// an address from the environment or relax the production target checks.
const drillTarget = "127.0.0.2"

func listenerFor(t *testing.T, host string) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp4", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).AddrPort()
}
func drillRule(t *testing.T, host string) *dynamicRule {
	t.Helper()
	id, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	return &dynamicRule{id: id, ip: netip.MustParseAddr(host)}
}
func TestWFPChild(t *testing.T) {
	if os.Getenv("WINLOCK_WFP_CHILD") != "1" {
		t.Skip("child only")
	}
	r := drillRule(t, drillTarget)
	if err := r.Install(); err != nil {
		t.Fatal(err)
	}
	defer r.Release()
	fmt.Println(r.id.String())
	time.Sleep(30 * time.Second)
}
func TestWFPRollback(t *testing.T) {
	if os.Getenv("WINLOCK_WFP_DRILL") != "1" {
		t.Skip("requires isolated elevated Windows VM")
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "secrets"), 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := exclusive(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := exclusive(dir); err == nil {
		second.Close()
		t.Fatal("concurrent response accepted")
	}
	lock.Close()
	target := listenerFor(t, drillTarget)
	recovery := listenerFor(t, "127.0.0.1")
	other := listenerFor(t, "127.0.0.3")
	reachable := func(a netip.AddrPort) {
		t.Helper()
		if err := response.Probe(t.Context(), a); err != nil {
			t.Fatal(err)
		}
	}
	blocked := func(a netip.AddrPort) {
		t.Helper()
		if err := response.Probe(t.Context(), a); !errors.Is(err, windows.WSAEACCES) {
			t.Fatalf("expected WFP access denial for %v, got %v", a, err)
		}
	}
	reachable(target)
	reachable(recovery)
	reachable(other)
	// A separately owned filter must survive all three response paths.
	sentinel := drillRule(t, "127.0.0.3")
	defer func() {
		if err := errors.Join(sentinel.Release(), sentinel.Verify()); err != nil {
			t.Error(err)
		}
		reachable(other)
	}()
	if err := sentinel.Install(); err != nil {
		t.Fatal(err)
	}
	blocked(other)
	for _, mode := range []string{"timeout", "cancel", "exit"} {
		reachable(target)
		reachable(recovery)
		if mode == "exit" {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWFPChild$")
			cmd.Env = append(os.Environ(), "WINLOCK_WFP_CHILD=1")
			pipe, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			scan := bufio.NewScanner(pipe)
			if !scan.Scan() {
				t.Fatal("no child filter ID")
			}
			id, err := windows.GUIDFromString(scan.Text())
			if err != nil {
				t.Fatal(err)
			}
			if err = persist(dir, receipt{ID: id.String(), Target: target.Addr(), Recovery: recovery, At: time.Now().UTC()}); err != nil {
				t.Fatal(err)
			}
			if _, err = previous(dir); err == nil {
				t.Fatal("live filter reported absent")
			}
			blocked(target)
			reachable(recovery)
			blocked(other)
			if err = cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err = cmd.Wait(); err == nil || ctx.Err() != nil {
				t.Fatal("unexpected child exit")
			}
			cancel()
			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, err = previous(dir); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal(err)
				}
				time.Sleep(100 * time.Millisecond)
			}
		} else {
			ctx, cancel := context.WithCancel(t.Context())
			rule := drillRule(t, drillTarget)
			duration := time.Minute
			start := time.Now()
			err := response.Run(ctx, rule, func(c context.Context) error { return response.Probe(c, recovery) }, func(stage string) error {
				if stage == "installed" {
					blocked(target)
					blocked(other)
					reachable(recovery)
					if mode == "cancel" {
						cancel()
					}
				}
				return nil
			}, duration, 5*time.Second)
			cancel()
			if err != nil {
				t.Fatal(err)
			}
			if mode == "timeout" && time.Since(start) < duration {
				t.Fatal("early timeout")
			}
			if mode == "cancel" && time.Since(start) > 10*time.Second {
				t.Fatal("slow cancellation")
			}
		}
		reachable(target)
		reachable(recovery)
		blocked(other)
		t.Logf("%s verified: target restored, recovery reachable, independent filter intact", mode)
	}
}

// Run a second image from a distinct path. Both connect only to our own fixture.
func TestScopeClient(t *testing.T) {
	port := os.Getenv("WINLOCK_FIXTURE_PORT")
	if port == "" {
		t.Skip("child only")
	}
	peer, e := netip.ParseAddrPort(drillTarget + ":" + port)
	if e != nil || peer.Addr().String() != drillTarget {
		t.Fatal("invalid fixture")
	}
	e = response.Probe(t.Context(), peer)
	if os.Getenv("WINLOCK_FIXTURE_DENY") == "yes" {
		if !errors.Is(e, windows.WSAEACCES) {
			t.Fatal("expected access denial", e)
		}
	} else if e != nil {
		t.Fatal(e)
	}
}
func TestLiveScopes(t *testing.T) {
	if os.Getenv("WINLOCK_WFP_DRILL") != "1" {
		t.Skip("isolated Windows fixture only")
	}
	target := listenerFor(t, drillTarget)
	other := listenerFor(t, "127.0.0.1")
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(exe)
	if e != nil {
		t.Fatal(e)
	}
	alt := filepath.Join(t.TempDir(), "other.exe")
	if e = os.WriteFile(alt, data, 0700); e != nil {
		t.Fatal(e)
	}
	second := func(t *testing.T, deny string) {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, alt, "-test.run=^TestScopeClient$")
		cmd.Env = append(os.Environ(), fmt.Sprintf("WINLOCK_FIXTURE_PORT=%d", target.Port()), "WINLOCK_FIXTURE_DENY="+deny)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("second application %v %s", err, b)
		}
	}
	check := func(t *testing.T, a netip.AddrPort, deny bool) {
		t.Helper()
		e := response.Probe(t.Context(), a)
		if deny && !errors.Is(e, windows.WSAEACCES) || !deny && e != nil {
			t.Fatalf("deny=%t: %v", deny, e)
		}
	}
	udp, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(drillTarget)})
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	udpCheck := func(t *testing.T) {
		c, e := net.DialUDP("udp4", nil, udp.LocalAddr().(*net.UDPAddr))
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		if _, e = c.Write([]byte("ok")); e != nil {
			t.Fatal(e)
		}
		udp.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [8]byte
		if n, _, e := udp.ReadFromUDP(b[:]); e != nil || string(b[:n]) != "ok" {
			t.Fatal("UDP collateral", e)
		}
	}
	for _, mode := range []string{"Shield", "Scalpel", "Scalpel reversed"} {
		t.Run(mode, func(t *testing.T) {
			check(t, target, false)
			second(t, "no")
			udpCheck(t)
			r := drillRule(t, drillTarget)
			r.tcpOnly = true
			if mode == "Scalpel" {
				r.app = exe
			} else if mode == "Scalpel reversed" {
				r.app = alt
			}
			func() {
				defer func() {
					if e := errors.Join(r.Release(), r.Verify()); e != nil {
						t.Fatal(e)
					}
				}()
				if e := r.Install(); e != nil {
					t.Fatal(e)
				}
				check(t, target, mode != "Scalpel reversed")
				if mode == "Scalpel" {
					second(t, "no")
				} else {
					second(t, "yes")
				}
				check(t, other, false)
				udpCheck(t)
			}()
			check(t, target, false)
			second(t, "no")
			check(t, other, false)
		})
	}
}

func TestWatchdogChild(t *testing.T) {
	if os.Getenv("WINLOCK_JOB_TEST") != "1" {
		t.Skip("child only")
	}
	var start [1]byte
	if _, e := os.Stdin.Read(start[:]); e != nil {
		t.Fatal(e)
	}
	if e := checkJob(); e != nil {
		t.Fatal(e)
	}
	r := drillRule(t, drillTarget)
	r.tcpOnly = true
	if e := r.Install(); e != nil {
		t.Fatal(e)
	}
	defer r.Release()
	fmt.Println(r.id.String())
	time.Sleep(40 * time.Second)
}
func TestWatchdogRelease(t *testing.T) {
	if os.Getenv("WINLOCK_WFP_DRILL") != "1" {
		t.Skip("isolated Windows fixture only")
	}
	target := listenerFor(t, drillTarget)
	if e := response.Probe(t.Context(), target); e != nil {
		t.Fatal(e)
	}
	job, e := watchdogJob()
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if job != 0 {
			windows.CloseHandle(job)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWatchdogChild$")
	cmd.Env = append(os.Environ(), "WINLOCK_JOB_TEST=1")
	in, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	defer in.Close()
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
	}()
	if e = attachWorker(job, cmd); e != nil {
		t.Fatal(e)
	}
	if _, e = in.Write([]byte{1}); e != nil {
		t.Fatal(e)
	}
	scan := bufio.NewScanner(out)
	if !scan.Scan() {
		t.Fatal("worker ended before ready")
	}
	id, e := windows.GUIDFromString(scan.Text())
	if e != nil {
		t.Fatal(scan.Text(), e)
	}
	if e = response.Probe(ctx, target); !errors.Is(e, windows.WSAEACCES) {
		t.Fatal("no denial", e)
	}
	rule := dynamicRule{id: id, ip: netip.MustParseAddr(drillTarget), tcpOnly: true}
	if err := rule.readBack(); err != nil {
		t.Fatal("verify filter before closing job", err)
	}
	start := time.Now()
	if e = windows.CloseHandle(job); e != nil {
		t.Fatal(e)
	}
	job = 0
	// Job termination can report exit code zero. Check the worker and its actual filter.
	err := cmd.Wait()
	elapsed := time.Since(start)
	if ctx.Err() != nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() == -1 || elapsed > 5*time.Second {
		t.Fatalf("worker did not exit on job closure: %v %v", elapsed, err)
	}
	t.Logf("worker exited after %s, exit code %d, wait=%v", elapsed, cmd.ProcessState.ExitCode(), err)
	limit := time.Now().Add(5 * time.Second)
	for absent(id) != nil && time.Now().Before(limit) {
		time.Sleep(100 * time.Millisecond)
	}
	if e = errors.Join(absent(id), response.Probe(ctx, target)); e != nil {
		t.Fatal(e)
	}
	t.Logf("verified GUID %s absent and TCP reachability restored in %s", id.String(), time.Since(start))
}
