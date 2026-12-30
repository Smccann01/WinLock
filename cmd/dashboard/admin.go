package main

import (
	"errors"
	"net/netip"
	"strings"
	"unicode"
)

var changes = map[string]string{
	"start":    "Start the WinLock monitoring service.",
	"stop":     "Stop WinLock monitoring. Collection will remain off until the service starts again.",
	"restart":  "Restart WinLock. Collection will pause and may need manual recovery if startup fails.",
	"repair":   "Back up an existing invalid policy and restore OBSERVE mode.",
	"restrict": "Block new outbound connections across all apps for 60 seconds. Confirm independent console access before continuing.",
}

func validateRequest(action, target, note string) error {
	switch action {
	case "preview", "restrict":
		ip, err := netip.ParseAddr(target)
		if err != nil || ip.String() != target || ip.Is4In6() || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return errors.New("select one canonical non-private peer IP")
		}
	case "start", "stop", "restart", "repair", "audit", "verify":
		if target != "" {
			return errors.New("unexpected target")
		}
	default:
		return errors.New("unknown operation")
	}
	if len(note) > 256 || strings.IndexFunc(note, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 || (changes[action] != "" && len(strings.TrimSpace(note)) < 5) {
		return errors.New("enter a short change reason (5–256 bytes)")
	}
	return nil
}
