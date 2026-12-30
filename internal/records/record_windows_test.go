package records

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestOpenReaderDuringReplace(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, "live-arm.json")
	stage := filepath.Join(d, ".arm-next")
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.WriteFile(path, []byte("waiting"), 0600))
	must(os.WriteFile(stage, []byte("canceled"), 0600))
	// Hold the file open through the first attempt. Release it during
	// backoff to model a dashboard poll, without timing a goroutine.
	reader, e := os.Open(path)
	must(e)
	defer reader.Close()
	retried := false
	must(replace(stage, path, os.Rename, func(delay time.Duration) {
		if !retried {
			retried = true
			must(reader.Close())
		}
		time.Sleep(delay)
	}))
	t.Logf("Recovered after contention: %t", retried)
	current, e := os.ReadFile(path)
	must(e)
	if string(current) != "canceled" {
		t.Fatal("incorrect snapshot")
	}
}

func TestPersistentReader(t *testing.T) {
	d := t.TempDir()
	path := filepath.Join(d, "live-arm.json")
	stage := filepath.Join(d, ".arm-next")
	for name, data := range map[string]string{path: "waiting", stage: "canceled"} {
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	err = Replace(stage, path)
	if err == nil {
		t.Skip("filesystem allows replacement of open files")
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Fatal(err)
	}
	for name, want := range map[string]string{path: "waiting", stage: "canceled"} {
		if got, e := os.ReadFile(name); e != nil || string(got) != want {
			t.Fatalf("snapshot changed: %q %v", got, e)
		}
	}
}

func TestBoundedContention(t *testing.T) {
	for _, tc := range []struct {
		cause              error
		failures, expected int
	}{
		{windows.ERROR_ACCESS_DENIED, 2, 3}, {windows.ERROR_SHARING_VIOLATION, 4, 5}, {windows.ERROR_ACCESS_DENIED, 99, 7}, {windows.ERROR_FILE_NOT_FOUND, 1, 1},
	} {
		calls := 0
		var total time.Duration
		err := replace("stage", "dest", func(from, to string) error {
			calls++
			if from != "stage" || to != "dest" {
				t.Fatal("path changed")
			}
			if calls <= tc.failures {
				return &os.LinkError{Op: "rename", Old: from, New: to, Err: tc.cause}
			}
			return nil
		}, func(t time.Duration) { total += t })
		if calls != tc.expected || total > 510*time.Millisecond || ((calls <= tc.failures) != errors.Is(err, tc.cause)) {
			t.Fatal(calls, total, err)
		}
	}
}
