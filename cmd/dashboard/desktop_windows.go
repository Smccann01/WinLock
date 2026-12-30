package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"winlock/internal/layout"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
)

type Desktop struct {
	ctx    context.Context
	saving sync.Mutex
}

func (d *Desktop) SaveReport(body string) (bool, error) {
	return d.save(body, false)
}
func (d *Desktop) SaveSummary(counts SupportCounts) (bool, error) {
	body, e := summaryJSON(counts)
	if e != nil {
		return false, e
	}
	return d.save(body, true)
}
func (d *Desktop) save(body string, summary bool) (bool, error) {
	title, name := "Save sensitive WinLock evidence in a private folder", "WinLock-"+time.Now().UTC().Format("20060102-150405")+".json"
	if summary {
		title, name = "Save redacted observation counts", "WinLock-counts.json"
	}
	if !d.saving.TryLock() {
		return false, errors.New("another save dialog is open")
	}
	defer d.saving.Unlock()
	path, err := runtime.SaveFileDialog(d.ctx, runtime.SaveDialogOptions{
		Title: title, DefaultFilename: name,
		Filters: []runtime.FileFilter{{DisplayName: "JSON report", Pattern: "*.json"}},
	})
	if err != nil || path == "" {
		return false, err
	}
	if strings.HasPrefix(path, `\\`) || !filepath.IsAbs(path) {
		return false, errors.New("choose a local folder")
	}
	if summary {
		err = writeJSON(path, body)
	} else {
		err = saveReport(path, body)
	}
	return err == nil, err
}

func nativeText(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
func startupError(s string) {
	windows.MessageBox(0, nativeText(s), nativeText("WinLock"), windows.MB_ICONERROR|windows.MB_OK)
}

// Only relaunch the fixed, installed dashboard. Never forward caller arguments.
func relaunchInstalled() bool {
	if windows.GetCurrentProcessToken().IsElevated() {
		return false
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	root := filepath.Join(base, "WinLock")
	if layout.Store {
		root, err = layout.Package()
	}
	if err != nil {
		return false
	}
	path, err := os.Executable()
	if err != nil || !strings.EqualFold(path, filepath.Join(root, "dashboard.exe")) {
		return false
	}
	if err = windows.ShellExecute(0, nativeText("runas"), nativeText(path), nil, nativeText(root), windows.SW_SHOWNORMAL); err != nil {
		startupError("WinLock needs administrator access to read the monitoring service. Open the installed dashboard again to retry.")
	}
	return true
}
