package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"winlock/internal/layout"
	"winlock/internal/shadow"
)

func (*Admin) ShadowReport(id string, offset int) (shadow.Report, error) {
	root, e := managedRoot()
	if e != nil {
		return shadow.Report{}, e
	}
	db, e := shadow.Open(root)
	if e != nil {
		return shadow.Report{}, e
	}
	defer db.Close()
	return shadow.Read(db, id, offset, time.Now())
}
func (a *Admin) StartShadow(minutes int) (string, error) {
	if minutes != 15 && minutes != 60 && minutes != 120 {
		return "", errors.New("unsupported duration")
	}
	if !a.busy.TryLock() {
		return "", errors.New("finish the current action first")
	}
	defer a.busy.Unlock()
	root, e := managedRoot()
	if e != nil {
		return "", e
	}
	if state, e := serviceAction(root, "status"); e != nil || state != "Running" {
		return "", errors.New("monitoring service unavailable")
	}
	id := rand.Text()
	cmd := exec.Command(filepath.Join(layout.Binaries(root), "control.exe"), "live", "shadow-desktop", id, strconv.Itoa(minutes))
	cmd.Dir = root
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var output bytes.Buffer
	cmd.Stderr = &output
	if e = cmd.Start(); e != nil {
		return "", e
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	db, e := shadow.Open(root)
	if e != nil {
		return "", e
	}
	defer db.Close()
	timeout := time.NewTimer(10 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case e := <-done:
			if e != nil {
				return "", fmt.Errorf("observer exited: %w %s", e, output.String())
			}
			return id, nil
		case <-timeout.C:
			return "", errors.New("start unconfirmed. Refresh sessions before retrying")
		case <-time.After(200 * time.Millisecond):
			var found int
			if db.QueryRow("SELECT 1 FROM runs WHERE id=?", id).Scan(&found) == nil {
				return id, nil
			}
		}
	}
}
func (*Admin) StopShadow(id string) error { return reviewShadow(id, 0, "", "") }
func (*Admin) LabelShadow(id string, event int64, prior, next string) error {
	if event < 1 {
		return errors.New("invalid event")
	}
	return reviewShadow(id, event, prior, next)
}
func reviewShadow(id string, event int64, prior, next string) error {
	root, e := managedRoot()
	if e != nil {
		return e
	}
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	db, e := shadow.Open(root)
	if e != nil {
		return e
	}
	defer db.Close()
	if event == 0 {
		return shadow.Stop(db, id, u.User.Sid.String())
	}
	return shadow.Label(db, id, event, prior, next, u.User.Sid.String())
}
