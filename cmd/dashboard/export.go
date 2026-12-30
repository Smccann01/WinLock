package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Preserve the exact sample displayed when Export was clicked, even when
// automatic refresh has already received a newer one.
func saveReport(path, body string) error {
	var report struct {
		Synthetic bool
		Snapshot  struct {
			Latest struct {
				Host string
				At   time.Time
			}
		}
	}
	if len(body) > 32<<20 || json.Unmarshal([]byte(body), &report) != nil || report.Synthetic || report.Snapshot.Latest.Host == "" || report.Snapshot.Latest.At.IsZero() {
		return errors.New("invalid Windows snapshot or report larger than 32 MiB")
	}
	return writeJSON(path, body)
}

// Only counts can cross the support-export boundary. Never forward raw JSON.
type SupportCounts struct {
	Processes, Connections, Findings, Issues, ActivityGaps, Dropped *int
}

func summaryJSON(counts SupportCounts) (string, error) {
	for _, n := range []*int{counts.Processes, counts.Connections, counts.Findings, counts.Issues, counts.ActivityGaps, counts.Dropped} {
		if n != nil && (*n < 0 || *n > 2147483647) {
			return "", errors.New("invalid observation count")
		}
	}
	data, e := json.MarshalIndent(struct {
		Format string
		Counts SupportCounts
	}{"WinLock-counts-v1", counts}, "", "  ")
	return string(data), e
}
func writeJSON(path, body string) error {
	if filepath.Ext(path) == "" {
		path += ".json"
	}
	if !strings.EqualFold(filepath.Ext(path), ".json") || strings.Contains(filepath.Base(path), ":") {
		return errors.New("choose a new JSON file")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		return errors.New("file already exists, choose a new name")
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(body)
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(path)
	}
	return err
}
