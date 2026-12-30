//go:build !windows

package main

import (
	"errors"
	"net/netip"
	"time"
)

func restrict(string, netip.Addr, time.Time, safeguards, bool) error {
	return errors.New("WFP requires Windows")
}

func verifyLast(string) error                        { return errors.New("WFP requires Windows") }
func preflight(string, netip.Addr, safeguards) error { return errors.New("WFP requires Windows") }

func live(string, []string) error { return errors.New("live response requires Windows") }
