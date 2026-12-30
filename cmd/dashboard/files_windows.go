package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
	"winlock/internal/evidence"
	"winlock/internal/operations"
)

func (a *Admin) PickFile(reason string) (operations.Preview, error) {
	var zero operations.Preview
	if !a.busy.TryLock() {
		return zero, errors.New("another operation is running")
	}
	defer a.busy.Unlock()
	root, e := managedRoot()
	if e != nil {
		return zero, e
	}
	if recovery(root) == "Check required" {
		return zero, errors.New("verify rollback first")
	}
	path, e := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Choose a local file to monitor · maximum 8 MiB"})
	if e != nil {
		return zero, e
	}
	if path == "" {
		return zero, errors.New("file selection canceled")
	}
	q := Request{Group: "Files", Target: path, Action: "Watch file", Reason: reason}
	r, _, e := fileChange(root, q)
	if e != nil {
		return zero, e
	}
	p, e := a.gate.Prepare(time.Now(), q.Group, r, q.Action, reason)
	if e == nil {
		a.request = q
	}
	return p, e
}
func fileChange(root string, q Request) (row, []string, error) {
	files, e := evidence.CustomFiles(root)
	if e != nil {
		return row{}, nil, e
	}
	i := slices.IndexFunc(files, func(s string) bool { return strings.EqualFold(s, q.Target) })
	digest := ""
	switch q.Action {
	case "Watch file":
		sys, e := defaultWatches(root)
		if e != nil {
			return row{}, nil, e
		}
		if i >= 0 || slices.ContainsFunc(sys, func(path string) bool { return strings.EqualFold(path, q.Target) }) {
			return row{}, nil, errors.New("file already monitored")
		}
		if len(files) >= evidence.MaxCustomFiles {
			return row{}, nil, errors.New("limit of 16 additional files reached")
		}
		digest, e = evidence.LocalFingerprint(q.Target)
		if e != nil {
			return row{}, nil, e
		}
		if digest == "missing" {
			return row{}, nil, errors.New("choose an existing file")
		}
		files = append(files, q.Target)
	case "Remove watch":
		if i < 0 {
			return row{}, nil, errors.New("only additional file watches can be removed")
		}
		files = slices.Delete(files, i, i+1)
	default:
		return row{}, nil, errors.New("unknown file operation")
	}
	return row{Name: q.Target, Identity: fingerprint([]any{files, digest, q.Action}), Actions: []string{q.Action}}, files, nil
}
func commitFiles(root string, q Request, identity string) (string, error) {
	r, files, e := fileChange(root, q)
	if e != nil {
		return "", e
	}
	if r.Identity != identity {
		return "", errors.New("file or watch list changed")
	}
	if e = writeSetting(root, "watches.json", files); e != nil {
		return "", e
	}
	got, e := evidence.CustomFiles(root)
	if e != nil || !slices.Equal(got, files) {
		return "", errors.New("unable to verify watch list")
	}
	return fmt.Sprintf("Verified %d additional watches. Check Integrity and collection warnings after the next sample.", len(got)), nil
}
func defaultWatches(root string) ([]string, error) {
	sys, e := windows.GetSystemDirectory()
	return []string{filepath.Join(root, "policy.json"), filepath.Join(root, "canary.txt"), filepath.Join(sys, "drivers", "etc", "hosts")}, e
}
