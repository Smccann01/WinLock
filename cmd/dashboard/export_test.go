package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveDesktopReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot")
	report := `{"Synthetic":false,"Snapshot":{"Latest":{"Host":"test","At":"2026-12-17T10:00:00Z"}},"AnalystNote":"on screen"}`
	for _, trial := range [][2]string{{path, "{}"}, {path, "not JSON"}, {path + ".exe", report}, {path + ":other.json", report}} {
		if saveReport(trial[0], trial[1]) == nil {
			t.Fatal(trial)
		}
	}
	if err := saveReport(path, report); err != nil {
		t.Fatal(err)
	}
	if saveReport(path+".json", report) == nil {
		t.Fatal("overwrote report")
	}
	b, err := os.ReadFile(path + ".json")
	if err != nil || string(b) != report {
		t.Fatal(err)
	}
}
