package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"winlock/internal/operations"
)

type editorState struct {
	Revision string
	Safety   safeguards
	Policy   *operations.LivePolicy
}

func savedPolicy(dir string, s safeguards) (*operations.LivePolicy, error) {
	if s.Manual != nil {
		return s.Manual, nil
	}
	f, e := os.Open(filepath.Join(dir, "secrets", "live.json"))
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 8193))
	if e != nil || len(b) > 8192 {
		return nil, errors.New("cannot read live policy")
	}
	if e = checkPolicyFields(b); e != nil {
		return nil, e
	}
	var p operations.LivePolicy
	if e = json.Unmarshal(b, &p); e != nil {
		return nil, e
	}
	return &p, nil
}
func editorStateFor(dir string) (editorState, error) {
	var v editorState
	s, e := loadSafety(dir)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return v, e
	}
	p, e := savedPolicy(dir, s)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return v, e
	}
	v.Safety = s
	v.Policy = p
	b, e := json.Marshal(v)
	v.Revision = fmt.Sprintf("%x", sha256.Sum256(b))
	return v, e
}
func buildSettings(old editorState, in operations.PolicyEdit, host string, now time.Time) (s safeguards, err error) {
	d := in.Draft
	if d.Revision == "" || d.Revision != old.Revision {
		return s, errors.New("settings changed, reload before editing")
	}
	reviewed := time.Unix(in.Reviewed, 0).UTC()
	if now.Before(reviewed) || now.Sub(reviewed) > 2*time.Minute {
		return s, errors.New("preview expired, review again")
	}
	if len(strings.TrimSpace(d.Reason)) < 5 || len(d.Reason) > 256 || strings.IndexFunc(d.Reason, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return s, errors.New("enter a printable change reason of 5–256 bytes")
	}
	if d.Minutes < 5 || d.Minutes > 1440 || d.MaxSeconds < 10 || d.MaxSeconds > 48 {
		return s, errors.New("choose 5–1440 minutes and a 10–48 second response limit")
	}
	dest, e := netip.ParseAddrPort(d.Destination)
	if e != nil || dest.String() != d.Destination || management(dest.Port()) {
		return s, errors.New("select a canonical destination IP:port outside management services")
	}
	p := operations.LivePolicy{Machine: host, Scope: d.Scope, Destination: dest, Application: in.Application, SHA256: in.SHA256, Expires: reviewed.Add(time.Duration(d.Minutes) * time.Minute)}
	if e = p.Validate(host, now); e != nil {
		return s, e
	}
	s.Manual = &p
	s.MaxSeconds = d.MaxSeconds
	s.Recovery, e = netip.ParseAddrPort(d.Recovery)
	if e != nil || s.Recovery.String() != d.Recovery {
		return s, errors.New("use a canonical recovery IP:port")
	}
	covered := false
	seen := map[netip.Prefix]bool{}
	for _, text := range d.Protected {
		prefix, e := netip.ParsePrefix(text)
		if e != nil || prefix.String() != text || prefix != prefix.Masked() || seen[prefix] {
			return s, errors.New("use distinct canonical protected CIDRs")
		}
		seen[prefix] = true
		s.Protected = append(s.Protected, prefix)
		covered = covered || prefix.Contains(s.Recovery.Addr())
	}
	if !covered {
		return s, errors.New("protect the recovery IP with a CIDR entry")
	}
	if e = s.check(dest.Addr(), nil, nil); e != nil {
		return s, e
	}
	b, e := json.Marshal(s)
	if e != nil {
		return s, e
	}
	return decodeSafety(b)
}

// Stage both settings in one directory entry. No delete-before-rename window.
func writeSettings(dir string, s safeguards, replace func(string, string) error) error {
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	if _, e = decodeSafety(b); e != nil {
		return e
	}
	root := filepath.Join(dir, "secrets")
	f, e := os.CreateTemp(root, ".response-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e = errors.Join(e, f.Sync(), f.Close()); e != nil {
		return e
	}
	return replace(f.Name(), filepath.Join(root, "response.json"))
}
