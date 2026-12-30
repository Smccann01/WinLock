package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"winlock/internal/evidence"
	"winlock/internal/operations"
	"winlock/internal/response"
)

func editorCheck(dir string, in operations.PolicyEdit) (s safeguards, err error) {
	if err = clearPrior(dir); err != nil {
		return
	}
	watchers := readWatchState(dir, time.Now())
	if watchers.Uncertain || len(watchers.Sessions) > 0 {
		return s, errors.New("finish shadow and one-shot sessions and verify controller health first")
	}
	old, err := editorStateFor(dir)
	if err != nil {
		return
	}
	host, err := os.Hostname()
	if err != nil {
		return
	}
	s, err = buildSettings(old, in, host, time.Now())
	if err != nil {
		return
	}
	if !strings.EqualFold(filepath.Ext(in.Application), ".exe") {
		return s, errors.New("choose a local executable")
	}
	hash, e := evidence.LocalFingerprint(in.Application)
	if e != nil || hash != in.SHA256 {
		return s, errors.New("the selected executable changed or is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Saving intent does not require an open connection. Applying it still
	// requires two observations and the controller's complete identity checks.
	err = checkCurrent(ctx, dir, s.Manual.Destination.Addr(), s, func(rows []evidence.Connection, _ []netip.Addr) error {
		var owner uint32
		for _, c := range rows {
			endpoint, e := netip.ParseAddrPort(c.Remote)
			if e != nil {
				return e
			}
			if c.State != "ESTABLISHED" || endpoint.Addr().Unmap() != s.Manual.Destination.Addr() {
				continue
			}
			if c.PID == 0 || s.Manual.Scope == "Shield" && owner != 0 && owner != c.PID {
				return errors.New("unknown owner or shared Shield destination")
			}
			owner = c.PID
		}
		return nil
	})
	return
}
func editPolicy(dir, action string) error {
	installed, e := operations.Installed(dir)
	if e != nil || installed != version {
		return errors.New("verify the installed version before editing")
	}
	enc := json.NewEncoder(os.Stdout)
	if action == "editor-read" {
		v, e := editorStateFor(dir)
		if e != nil {
			return e
		}
		return enc.Encode(v)
	}
	var in operations.PolicyEdit
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 32768))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid policy draft")
	}
	s, e := editorCheck(dir, in)
	if e != nil {
		return e
	}
	token := in.Token
	in.Token = ""
	expected := hashPlan(in)
	if action == "editor-preview" {
		return enc.Encode(struct {
			Token    string
			Proposed safeguards
		}{expected, s})
	}
	if token != expected {
		return errors.New("review the exact settings before saving")
	}
	p := s.Manual
	impact := "Every instance at this executable path"
	if p.Scope == "Shield" {
		impact = "ALL applications"
	}
	msg := fmt.Sprintf("Save manual %s policy on %s?\n%s\nSHA-256 %s\n%s · new outbound TCP to %s on ALL ports\nObserved endpoint %s · up to %d seconds\nExpires %s\nProtected networks %v\nTest recovery with a TCP connection to %s\nReason · %s\n\nThis replaces prior settings including any one-shot permission. No response will be armed.", p.Scope, p.Machine, p.Application, p.SHA256, impact, p.Destination.Addr(), p.Destination, s.limit(), p.Expires.Format(time.RFC3339), s.Protected, s.Recovery, in.Draft.Reason)
	body, e := windows.UTF16PtrFromString(msg)
	if e != nil {
		return e
	}
	title, _ := windows.UTF16PtrFromString("WinLock · Save local defense policy")
	answer, e := windows.MessageBox(0, body, title, windows.MB_YESNO|windows.MB_DEFBUTTON2|windows.MB_ICONWARNING|windows.MB_SETFOREGROUND)
	if e != nil || answer != 6 {
		return errors.New("save canceled in Windows")
	}
	lock, e := exclusive(dir)
	if e != nil {
		return e
	}
	defer lock.Close()
	if build, e := operations.Installed(dir); e != nil || build != version {
		return errors.New("installation changed")
	}
	if s, e = editorCheck(dir, in); e != nil {
		return e
	}
	if e = response.Probe(context.Background(), s.Recovery); e != nil {
		return e
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	record := fmt.Sprintf("manual policy %s by %s · %s · %s", expected, user.User.Sid.String(), s.Manual.Scope, in.Draft.Reason)
	if e = audit(dir, "approved "+record); e != nil {
		return e
	}
	if e = writeSettings(dir, s, func(stage, target string) error {
		v, err := editorStateFor(dir)
		age := time.Since(time.Unix(in.Reviewed, 0))
		if err != nil || v.Revision != in.Draft.Revision || age < 0 || age > 2*time.Minute {
			return errors.New("settings changed or preview expired")
		}
		return os.Rename(stage, target)
	}); e != nil {
		return e
	}
	if e = audit(dir, "saved "+record); e != nil {
		return enc.Encode("Saved. Final audit entry failed. Check history before continuing.")
	}
	return enc.Encode("Manual policy saved. Recovery TCP reachable. No response armed.")
}
