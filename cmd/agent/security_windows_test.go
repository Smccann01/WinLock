package main

import (
	"context"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"testing"
	"time"
	"winlock/internal/evidence"
)

// Replay only a bounded, historical Security channel window on the disposable
// test host. No event fields are exported from the host.
func TestSecurityBurst(t *testing.T) {
	start := os.Getenv("WINLOCK_BURST_START")
	if start == "" {
		t.Skip("requires an audited Windows fixture")
	}
	at, err := time.Parse(time.RFC3339, start)
	if err != nil {
		t.Fatal(err)
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	until := func(at time.Time) string {
		return fmt.Sprintf(" and TimeCreated[@SystemTime<'%s']", at.UTC().Format(time.RFC3339))
	}
	data, err := securityQuery(ctx, sys, 1, until(at))
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := evidence.Security(data, "")
	if err != nil || cursor == "" {
		t.Fatal("missing baseline", err)
	}
	var calls []int
	var s evidence.Sample
	query := func(limit int) ([]byte, error) {
		calls = append(calls, limit)
		return securityQuery(ctx, sys, limit, until(at.Add(time.Minute)))
	}
	if err = evidence.ReadSecurity(query, cursor, &s); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || s.SecurityRead != "Available" || len(s.Events) < 100 || s.SecurityCursor == cursor {
		t.Fatalf("limits %v status %s events %d", calls, s.SecurityRead, len(s.Events))
	}
	t.Logf("limits %v, recovered %d records", calls, len(s.Events))
	var repeat evidence.Sample
	if err = evidence.ReadSecurity(query, s.SecurityCursor, &repeat); err != nil || len(repeat.Events) != 0 || repeat.SecurityRead != "Available" || len(calls) != 3 {
		t.Fatal("repeat did not deduplicate", err)
	}
}

// Compare minute-by-minute reads with a separate fixed-window reference.
// The start time comes from the lab and is normalized before use in XPath.
func TestSecurityHistory(t *testing.T) {
	start := os.Getenv("WINLOCK_HISTORY_START")
	if start == "" {
		t.Skip("requires two hours of retained Security history")
	}
	at, err := time.Parse(time.RFC3339, start)
	if err != nil || at.Add(2*time.Hour).After(time.Now()) {
		t.Fatal("invalid historical window")
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 240*time.Second)
	defer cancel()
	until := func(at time.Time) string {
		return fmt.Sprintf(" and TimeCreated[@SystemTime<'%s']", at.UTC().Format(time.RFC3339))
	}
	data, err := securityQuery(ctx, sys, 1, until(at))
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := evidence.Security(data, "")
	if err != nil || cursor == "" {
		t.Fatal("missing baseline", err)
	}
	retries, total := 0, 0
	for i := 0; i < 120; i++ {
		end := at.Add(time.Minute)
		var s evidence.Sample
		err = evidence.ReadSecurity(func(limit int) ([]byte, error) {
			if limit > 100 {
				retries++
			}
			return securityQuery(ctx, sys, limit, until(end))
		}, cursor, &s)
		if err != nil || s.SecurityRead != "Available" {
			t.Fatalf("minute %d status %s error %v", i, s.SecurityRead, err)
		}
		window := fmt.Sprintf(" and TimeCreated[@SystemTime>='%s' and @SystemTime<'%s']", at.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339))
		reference, err := securityQuery(ctx, sys, 513, window)
		if err != nil {
			t.Fatal(err)
		}
		want, _, err := evidence.Security(reference, "")
		if err != nil || len(want) != len(s.Events) {
			t.Fatalf("minute %d got %d expected %d err %v", i, len(s.Events), len(want), err)
		}
		for j := range want {
			if want[j] != s.Events[j] {
				t.Fatalf("minute %d event %d mismatch", i, j)
			}
		}
		total += len(want)
		cursor = s.SecurityCursor
		at = end
	}
	if total == 0 {
		t.Fatal("no activity")
	}
	t.Logf("120 windows matched, %d records, %d larger reads", total, retries)
}
