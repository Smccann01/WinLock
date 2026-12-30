package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"winlock/internal/evidence"
)

type meter struct {
	hash     string
	previous int64
	at       time.Time
}

func pilotMeter(dir string) (*meter, error) {
	data, err := os.ReadFile(filepath.Join(dir, "secrets", "pilot.enabled"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || strings.TrimSpace(string(data)) != "metrics-v1" {
		return nil, fmt.Errorf("invalid pilot opt-in")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	image, err := os.ReadFile(exe)
	if err != nil {
		return nil, err
	}
	return &meter{hash: fmt.Sprintf("%x", sha256.Sum256(image))}, nil
}

var processMemory = windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")

func (m *meter) sample(dir string, s *evidence.Sample) {
	// PROCESS_MEMORY_COUNTERS on Windows x64. Durations use 100-nanosecond units.
	var counters struct {
		Size, Faults  uint32
		Peak, Working uintptr
		Other         [6]uintptr
	}
	counters.Size = uint32(unsafe.Sizeof(counters))
	var created, exit, kernel, user windows.Filetime
	h := windows.CurrentProcess()
	ok, _, _ := processMemory.Call(uintptr(h), uintptr(unsafe.Pointer(&counters)), uintptr(counters.Size))
	if ok == 0 || windows.GetProcessTimes(h, &created, &exit, &kernel, &user) != nil {
		s.Issues = append(s.Issues, "Pilot process metrics unavailable")
		return
	}
	ticks := func(f windows.Filetime) int64 { return int64(f.HighDateTime)<<32 | int64(f.LowDateTime) }
	now := time.Now()
	total := ticks(kernel) + ticks(user)
	p := &evidence.Pilot{Build: m.hash, WorkingBytes: int64(counters.Working), Dropped: s.Activity.Dropped, Gaps: s.Activity.Gaps}
	if !m.at.IsZero() {
		p.IntervalMS = now.Sub(m.at).Milliseconds()
		p.CPUMS = (total - m.previous) / 10000
	}
	m.previous, m.at = total, now
	for _, file := range []string{"observe.db", "observe.db-wal", "observe.db-shm", "observe.db-journal"} {
		info, err := os.Stat(filepath.Join(dir, "data", file))
		if os.IsNotExist(err) && file != "observe.db" {
			continue
		}
		if err != nil {
			s.Issues = append(s.Issues, "Pilot storage metrics unavailable")
			return
		}
		p.DiskBytes += info.Size()
	}
	s.Pilot = p
}
