package main

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"time"
)

// Only display fields written by recordServiceFailure. The data directory is
// service-writable and must not supply arbitrary text to the elevated UI.
var failureRecord = regexp.MustCompile(`^([0-9T:Z-]+) stage=(service|commit observation|commit local fallback|read committed observation) sqlite_code=([0-9]{1,10})\n$`)

func lastFailure(root string) string {
	const unavailable = "Service failure record unavailable"
	dir, err := os.OpenRoot(root)
	if err != nil {
		return unavailable
	}
	defer dir.Close()
	f, err := dir.Open("data/last-service-failure.txt")
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		return unavailable
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 161))
	if err != nil || len(data) > 160 {
		return unavailable
	}
	parts := failureRecord.FindSubmatch(data)
	if parts == nil {
		return unavailable
	}
	at, err := time.Parse(time.RFC3339, string(parts[1]))
	if err != nil || at.IsZero() {
		return unavailable
	}
	code, err := strconv.ParseUint(string(parts[3]), 10, 32)
	if err != nil {
		return unavailable
	}
	msg := at.UTC().Format("2006-01-02 15:04:05 UTC") + " · " + string(parts[2])
	if code != 0 {
		msg += fmt.Sprintf(" · SQLite %d", code)
	}
	return msg
}
