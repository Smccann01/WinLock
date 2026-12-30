package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"winlock/internal/layout"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"winlock/internal/evidence"
	"winlock/internal/operations"
)

func (a *Admin) PickApplication() (evidence.Image, error) {
	var empty evidence.Image
	if !a.busy.TryLock() {
		return empty, errors.New("finish the active operation first")
	}
	defer a.busy.Unlock()
	a.policyEdit = operations.PolicyEdit{}
	a.selection = empty
	if _, e := managedRoot(); e != nil {
		return empty, e
	}
	path, e := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Choose a local application · up to 8 MiB", Filters: []runtime.FileFilter{{DisplayName: "Windows applications", Pattern: "*.exe"}}})
	if e != nil {
		return empty, e
	}
	if !strings.EqualFold(filepath.Ext(path), ".exe") {
		return empty, errors.New("select an executable to continue")
	}
	digest, e := evidence.LocalFingerprint(path)
	if e != nil {
		return empty, e
	}
	if len(digest) != 64 {
		return empty, errors.New("application unavailable")
	}
	a.selection = evidence.Image{Path: path, Digest: digest}
	return a.selection, nil
}
func editorCommand(action string, in operations.PolicyEdit) (string, error) {
	root, e := managedRoot()
	if e != nil {
		return "", e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	b, e := json.Marshal(in)
	if e != nil {
		return "", e
	}
	cmd := exec.CommandContext(ctx, filepath.Join(layout.Binaries(root), "control.exe"), "live", action)
	cmd.Dir = root
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdin = bytes.NewReader(b)
	out, e := cmd.CombinedOutput()
	if e != nil {
		return "", fmt.Errorf("policy editor · %w · %s", e, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
func (a *Admin) PolicySettings() (string, error) {
	if !a.busy.TryLock() {
		return "", errors.New("finish the active operation first")
	}
	defer a.busy.Unlock()
	a.policyEdit = operations.PolicyEdit{}
	a.selection = evidence.Image{}
	return editorCommand("editor-read", operations.PolicyEdit{})
}
func (a *Admin) PreviewPolicy(d operations.PolicyDraft) (string, error) {
	if !a.busy.TryLock() {
		return "", errors.New("finish the active operation first")
	}
	defer a.busy.Unlock()
	a.policyEdit = operations.PolicyEdit{}
	if a.selection.Path == "" {
		return "", errors.New("select the application again")
	}
	in := operations.PolicyEdit{Draft: d, Application: a.selection.Path, SHA256: a.selection.Digest, Reviewed: time.Now().Unix()}
	out, e := editorCommand("editor-preview", in)
	if e != nil {
		return "", e
	}
	var preview struct{ Token string }
	if json.Unmarshal([]byte(out), &preview) != nil || len(preview.Token) != 64 {
		return "", errors.New("invalid preview")
	}
	in.Token = preview.Token
	a.policyEdit = in
	return out, nil
}
func (a *Admin) FinishPolicy(token string) (string, error) {
	if !a.busy.TryLock() {
		return "", errors.New("finish the active operation first")
	}
	defer a.busy.Unlock()
	in := a.policyEdit
	a.policyEdit = operations.PolicyEdit{}
	if token == "" {
		return "", nil
	}
	if token != in.Token || a.reconciliation != "" {
		return "", errors.New("review settings and recovery state again")
	}
	return editorCommand("editor-save", in)
}
