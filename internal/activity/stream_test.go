package activity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"winlock/internal/evidence"
)

func TestActivity(t *testing.T) {
	s := new(Stream)
	for i, id := range []string{"4688", "4689", "5156"} {
		e, err := parse([]byte(`<Event><System><EventID>` + id + `</EventID><TimeCreated SystemTime="2026-12-16T01:00:00Z"/></System><EventData><Data Name="CommandLine">secret</Data><Data Name="NewProcessId">0x10</Data><Data Name="ProcessId">16</Data><Data Name="ProcessID">16</Data><Data Name="ProcessName">C:\private\abc.exe</Data><Data Name="NewProcessName">C:\private\abc.exe</Data><Data Name="Application">C:\private\abc.exe</Data><Data Name="SourceAddress">::1</Data><Data Name="SourcePort">8000</Data><Data Name="DestAddress">127.0.0.1</Data><Data Name="DestPort">80</Data><Data Name="Protocol">6</Data></EventData></Event>`))
		if err != nil || !strings.Contains(e.Detail, "abc.exe · PID 16") || strings.Contains(e.Detail, "private") || strings.Contains(e.Detail, "secret") || (i == 2 && !strings.Contains(e.Detail, "[::1]:8000")) {
			t.Fatal(e, err)
		}
		s.add(e, id)
	}
	for range eventLimit + 4 {
		s.add(evidence.Event{Source: "File"}, "")
	}
	if a := s.Read(true); len(a.Events) != eventLimit || a.Dropped != 7 || a.Bookmark != "5156" {
		t.Fatal(a.Dropped)
	}
	if a := s.Read(false); len(a.Events) != 0 || a.Dropped != 0 || a.Bookmark != "5156" {
		t.Fatal(a)
	}
}
func TestDirectory(t *testing.T) {
	dir := t.TempDir()
	s := new(Stream)
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() { defer close(stopped); s.files(done, dir) }()
	defer func() { close(done); <-stopped }()
	for range 100 {
		if s.Read(false).Directory == "Watching" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	f := filepath.Join(dir, "test.txt")
	if err := os.WriteFile(f, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		for _, e := range s.Read(false).Events {
			if strings.HasSuffix(e.Detail, " · test.txt") {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("missing file event")
}

func TestActivityBurst(t *testing.T) {
	s := new(Stream)
	for range 295 {
		s.add(evidence.Event{Source: "TCP"}, "last")
	}
	got := s.Read(true)
	if len(got.Events) != 295 || got.Dropped != 0 || got.Bookmark != "last" {
		t.Fatal("lost burst events")
	}
	for range eventLimit {
		s.add(evidence.Event{Source: "File"}, "")
	}
	s.add(evidence.Event{Source: "TCP"}, "overflow")
	got = s.Read(true)
	if len(got.Events) != eventLimit || got.Dropped != 1 || got.Bookmark != "overflow" {
		t.Fatal("overflow accounting")
	}
	if got = s.Read(false); got.Dropped != 0 || len(got.Events) != 0 {
		t.Fatal("drain did not reset")
	}
}
