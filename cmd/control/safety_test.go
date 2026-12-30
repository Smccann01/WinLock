package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"winlock/internal/response"

	"winlock/internal/evidence"
)

func TestSafeguards(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadSafety(dir); err == nil {
		t.Fatal("missing policy accepted")
	}
	if err := os.Mkdir(filepath.Join(dir, "secrets"), 0700); err != nil {
		t.Fatal(err)
	}
	const valid = `{"protected":["198.51.100.0/24","2001:db8::/32"],"recovery":"203.0.113.10:443"}`
	load := func(raw string) (safeguards, error) {
		if err := os.WriteFile(filepath.Join(dir, "secrets", "response.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		return loadSafety(dir)
	}
	for _, bad := range []string{"{}", valid + "{}", valid[:len(valid)-1] + `,"protected":["192.0.2.0/24"]}`, strings.Replace(valid, ".0/24", ".1/24", 1), strings.Replace(valid, "protected", "ignore", 1), strings.Replace(valid, "443", "0", 1), strings.Replace(valid, "203.0.113.10", "127.0.0.1", 1), strings.Replace(valid, "203.0.113.10", "example.org", 1)} {
		if _, err := load(bad); err == nil {
			t.Fatal(bad)
		}
	}
	s, err := load(valid)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.42")
	for _, protected := range []string{"198.51.100.42", "2001:db8::1", "203.0.113.10", "203.0.113.42"} {
		if err = s.check(netip.MustParseAddr(protected), nil, []netip.Addr{ip}); err == nil {
			t.Fatal(protected)
		}
	}
	rows := []evidence.Connection{{Local: "10.0.0.1:55123", Remote: "203.0.113.42:443"}}
	if err = s.check(ip, rows, nil); err != nil {
		t.Fatal(err)
	}
	for _, row := range []evidence.Connection{{Local: "10.0.0.1:3389", Remote: "203.0.113.42:1111"}, {Local: "10.0.0.1:1111", Remote: "[::ffff:203.0.113.42]:22"}, {Local: "10.0.0.1:1111", Remote: "203.0.113.42:5986"}, {Remote: "bad"}} {
		if err = s.check(ip, append(rows, row), nil); err == nil {
			t.Fatal(row)
		}
	}
}

type simulated struct {
	stage string
	calls []string
}

func (s *simulated) step(name string) error {
	s.calls = append(s.calls, name)
	if name == s.stage {
		return errors.New(name)
	}
	return nil
}
func (s *simulated) Install() error { return s.step("install") }
func (s *simulated) Release() error { return s.step("release") }
func (s *simulated) Verify() error  { return s.step("verify") }

func TestRollback(t *testing.T) {
	for _, stage := range []string{"before", "approved", "install", "installed", "during", "release", "verify", "after", "rollback verified", "cancel", "timeout"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			l := &simulated{stage: stage}
			health := func(ctx context.Context) error {
				switch {
				case len(l.calls) == 0:
					return l.step("before")
				case l.calls[len(l.calls)-1] == "verify":
					if ctx.Err() != nil {
						t.Fatal("verification inherited cancellation")
					}
					return l.step("after")
				default:
					if stage == "cancel" {
						cancel()
					}
					return l.step("during")
				}
			}
			err := response.Run(ctx, l, health, l.step, 20*time.Millisecond, time.Second)
			if (err == nil) != (stage == "cancel" || stage == "timeout") {
				t.Fatal(err, l.calls)
			}
			got := strings.Join(l.calls, " ")
			if stage == "before" || stage == "approved" {
				if strings.Contains(got, "install") {
					t.Fatal(got)
				}
				return
			}
			outcome := "rollback verified"
			if stage == "release" || stage == "verify" || stage == "after" {
				outcome = "rollback check failed"
			}
			if !strings.HasSuffix(got, "release verify after "+outcome) || strings.Count(got, "release") != 1 {
				t.Fatal(got)
			}
		})
	}
}
func TestRecoveryLoss(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	a := listener.Addr().(*net.TCPAddr).AddrPort()
	l := new(simulated)
	err = response.Run(t.Context(), l, func(ctx context.Context) error { return response.Probe(ctx, a) }, func(event string) error {
		if event == "installed" {
			listener.Close()
		}
		return l.step(event)
	}, time.Second, time.Millisecond)
	if err == nil || !strings.HasSuffix(strings.Join(l.calls, " "), "release verify rollback check failed") {
		t.Fatal(l.calls, err)
	}
}
