// Package telemetry transports a minimal observation summary. No remote actions
// or generic event payloads are part of this protocol.
package telemetry

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"winlock/internal/evidence"
)

const MaxBytes = 256 << 10
const MaxRecords = 100

type Alert struct{ Rule, Severity string }
type Peer struct {
	Remote, Image string
	PID           uint32
	Started       string `json:",omitempty"`
}
type Record struct {
	Pilot                             *evidence.Pilot `json:",omitempty"`
	Version                           int
	Device, EventID, Source, Category string
	Sequence                          int64
	Observed                          time.Time
	Partial, Truncated                bool
	Alerts                            []Alert
	Peers                             []Peer
}
type Batch struct {
	Device                string
	Pending               int
	Pressure              bool
	LostFrom, LostThrough int64
	Records               []Record
}
type Receipt struct{ Last int64 }
type Device struct {
	ID, Label                  string
	Fixture, Revoked, Pressure bool
	Heartbeat, Received        time.Time
	Pending                    int
	LostFrom, LostThrough      int64
	Latest                     *Record
}

func summarize(id Identity, s evidence.Sample) Record {
	r := Record{Pilot: s.Pilot, Version: 1, Device: id.ID, Source: "WinLock", Category: "sample", Sequence: s.Sequence, Observed: s.At.UTC(), Partial: len(s.Issues) > 0}
	r.EventID = fmt.Sprintf("%s/%d", id.ID, s.Sequence)
	for _, f := range s.Findings {
		if len(r.Alerts) >= 64 {
			r.Truncated = true
			break
		}
		r.Alerts = append(r.Alerts, Alert{f.Rule, f.Severity})
	}
	if id.Peers {
		names := map[uint32]string{}
		for _, p := range s.Processes {
			names[p.PID] = p.Name
		}
		for _, c := range s.Network {
			a, err := netip.ParseAddrPort(c.Remote)
			if err != nil || a.Port() == 0 || a.Addr().IsLoopback() || a.Addr().Zone() != "" {
				continue
			}
			if len(r.Peers) >= 96 {
				r.Truncated = true
				break
			}
			name := names[c.PID]
			if strings.ContainsAny(name, "/\\") || len(name) > 256 {
				name = ""
			}
			p := Peer{Remote: a.String(), Image: name, PID: c.PID}
			if start := s.Started[c.PID]; !start.IsZero() {
				p.Started = start.UTC().Format(time.RFC3339Nano)
			}
			r.Peers = append(r.Peers, p)
		}
	}
	return r
}
func (b Batch) validate(device string, peers bool, now time.Time) error {
	bad := errors.New("invalid telemetry")
	if b.Device != device || len(b.Records) > MaxRecords || b.Pending < len(b.Records) || b.LostFrom < 0 || b.LostThrough < b.LostFrom || (b.LostFrom == 0) != (b.LostThrough == 0) {
		return bad
	}
	var prev int64
	for _, r := range b.Records {
		if r.Version != 1 || r.Device != device || r.EventID != fmt.Sprintf("%s/%d", device, r.Sequence) || r.Sequence <= prev || r.Observed.IsZero() || r.Observed.After(now.Add(5*time.Minute)) || r.Observed.Before(now.Add(-7*24*time.Hour)) || r.Source != "WinLock" || r.Category != "sample" || len(r.Alerts) > 64 || len(r.Peers) > 96 || (!peers && len(r.Peers) > 0) {
			return bad
		}
		if p := r.Pilot; p != nil {
			if _, err := hex.DecodeString(p.Build); len(p.Build) != 64 || err != nil || p.CPUMS < 0 || p.IntervalMS < 0 || p.DiskBytes < 0 || p.WorkingBytes <= 0 || p.Gaps < 0 || p.Dropped < 0 {
				return bad
			}
		}
		prev = r.Sequence
		for _, p := range r.Peers {
			if p.Started != "" {
				at, err := time.Parse(time.RFC3339Nano, p.Started)
				if err != nil || at.IsZero() || at.After(r.Observed) || at.UTC().Format(time.RFC3339Nano) != p.Started {
					return bad
				}
			}
			a, err := netip.ParseAddrPort(p.Remote)
			if err != nil || a.Port() == 0 || a.Addr().Zone() != "" || len(p.Image) > 256 || strings.ContainsAny(p.Image, "/\\") {
				return bad
			}
		}
		for _, a := range r.Alerts {
			if len(a.Rule) == 0 || len(a.Rule) > 32 || (a.Severity != "High" && a.Severity != "Medium" && a.Severity != "Review") {
				return bad
			}
		}
	}
	return nil
}

func encode(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
