package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"

	"winlock/internal/evidence"
	"winlock/internal/operations"
)

type safeguards struct {
	Manual     *operations.LivePolicy `json:"manualPolicy,omitempty"`
	MaxSeconds int                    `json:"maxSeconds,omitempty"`
	Protected  []netip.Prefix         `json:"protected"`
	Recovery   netip.AddrPort         `json:"recovery"`
}

func loadSafety(dir string) (s safeguards, err error) {
	path := filepath.Join(dir, "secrets", "response.json")
	f, err := os.Open(path)
	if err != nil {
		return s, fmt.Errorf("response disabled until a recovery endpoint and protected networks are configured: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil {
		return s, err
	}
	return decodeSafety(raw)
}
func (s safeguards) limit() int {
	if s.MaxSeconds == 0 {
		return 48
	}
	return s.MaxSeconds
}
func decodeSafety(raw []byte) (s safeguards, err error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	// Reject repeated keys instead of silently replacing a protected list.
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return s, errors.New("expected response.json object")
	}
	seen := map[string]bool{}
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return s, errors.New("invalid or repeated response.json key")
		}
		seen[key] = true
		switch key {
		case "manualPolicy":
			var body json.RawMessage
			if err = d.Decode(&body); err == nil {
				err = checkPolicyFields(body)
			}
			if err == nil {
				err = json.Unmarshal(body, &s.Manual)
			}
		case "maxSeconds":
			err = d.Decode(&s.MaxSeconds)
		case "protected":
			err = d.Decode(&s.Protected)
		case "recovery":
			err = d.Decode(&s.Recovery)
		default:
			return s, errors.New("unknown response.json key")
		}
		if err != nil {
			return s, err
		}
	}
	end, err := d.Token()
	if len(raw) > 16384 || err != nil || end != json.Delim('}') || d.Decode(new(any)) != io.EOF || len(s.Protected) == 0 || len(s.Protected) > 128 || !s.Recovery.IsValid() || s.Recovery.Port() == 0 || !s.Recovery.Addr().IsGlobalUnicast() || s.Recovery.Addr().Is4In6() || s.Recovery.Addr().Zone() != "" {
		return s, errors.New("invalid response.json: require protected CIDRs and an independent unicast recovery IP:port")
	}
	if seen["manualPolicy"] != seen["maxSeconds"] || seen["maxSeconds"] && (s.MaxSeconds < 10 || s.MaxSeconds > 48 || s.Manual == nil || s.Manual.AllowOnce) {
		return s, errors.New("invalid manual policy or response duration")
	}
	for _, p := range s.Protected {
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
			return s, errors.New("protected networks must use canonical CIDRs")
		}
	}
	return s, nil
}
func management(port uint16) bool {
	switch port {
	case 22, 53, 88, 123, 135, 139, 389, 445, 464, 636, 3268, 3269, 3389, 5900, 5985, 5986:
		return true
	}
	return false
}
func (s safeguards) check(ip netip.Addr, rows []evidence.Connection, infrastructure []netip.Addr) error {
	if ip == s.Recovery.Addr() {
		return errors.New("refusing recovery destination")
	}
	for _, p := range s.Protected {
		if p.Contains(ip) {
			return fmt.Errorf("refusing protected network %s", p)
		}
	}
	for _, a := range infrastructure {
		if a.Unmap() == ip {
			return errors.New("refusing local, gateway, DNS or Exchange address")
		}
	}
	for _, row := range rows {
		remote, err := netip.ParseAddrPort(row.Remote)
		if err != nil {
			return errors.New("invalid TCP inventory")
		}
		if remote.Addr().Unmap() != ip {
			continue
		}
		local, err := netip.ParseAddrPort(row.Local)
		if err != nil || management(local.Port()) || management(remote.Port()) {
			return errors.New("possible management or infrastructure connection")
		}
	}
	return nil
}
