package operations

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"winlock/internal/evidence"
)

type Scope struct{ Name, Action, Impact, Locked string }

const (
	observe = "Simulate Observe"
	scalpel = "Simulate Scalpel"
	shield  = "Simulate Shield"
	hammer  = "Simulate Sledgehammer"
)

func IsSimulation(action string) bool {
	switch action {
	case "Approve simulation", observe, scalpel, shield, hammer:
		return true
	}
	return false
}

func protectedPort(port uint16) bool {
	switch port {
	case 22, 53, 88, 123, 135, 139, 389, 445, 464, 636, 3268, 3269, 3389, 5900, 5985, 5986:
		return true
	}
	return false
}

// Only model effects from the latest pair. Never call a network adapter.
// A process lifetime and peer identify one review even if later samples refresh it.
func networkPlans(samples []evidence.Sample, policy evidence.DecisionPolicy) []Proposal {
	if len(samples) < 2 || !policy.Enabled || policy.Revision < 1 {
		return nil
	}
	a, b := samples[len(samples)-2], samples[len(samples)-1]
	if b.At.Sub(a.At) > 2*time.Minute || !b.At.After(a.At) || a.FeedSource != b.FeedSource || b.FeedSource == "" || b.FeedSource == "Off" || b.FeedSource == "Unavailable" {
		return nil
	}
	for _, s := range []evidence.Sample{a, b} {
		if s.Decisions == nil || s.Decisions.Warning != "" || !s.Decisions.At.Equal(s.At) || !reflect.DeepEqual(s.Decisions.Policy, policy) {
			return nil
		}
	}
	var plans []Proposal
	names := map[uint32]string{}
	for _, proc := range b.Processes {
		names[proc.PID] = proc.Name
	}
	for _, link := range b.PeerLinks {
		if !link.Repeated || !link.Until.After(b.At) || !slices.ContainsFunc(a.PeerLinks, func(old evidence.PeerLink) bool {
			return old.Until.After(a.At) && old.PID == link.PID && old.Started.Equal(link.Started) && old.Peer == link.Peer && old.Image == link.Image
		}) {
			continue
		}
		owners := map[uint32]bool{}
		protected, management, unknown := false, false, false
		total := 0
		for _, c := range b.Network {
			if !strings.EqualFold(c.State, "ESTABLISHED") {
				continue
			}
			total++
			local, le := netip.ParseAddrPort(c.Local)
			remote, re := netip.ParseAddrPort(c.Remote)
			if le != nil || re != nil {
				unknown = true
				continue
			}
			sensitive := protectedPort(local.Port()) || protectedPort(remote.Port())
			management = management || sensitive
			if remote.Addr().Unmap().String() != link.Peer {
				continue
			}
			owners[c.PID] = true
			protected = protected || sensitive
			if c.PID == 0 || names[c.PID] == "" {
				unknown = true
			}
		}
		if !owners[link.PID] {
			continue
		}
		var apps []string
		for pid := range owners {
			apps = append(apps, fmt.Sprintf("%s (PID %d)", names[pid], pid))
		}
		slices.Sort(apps)
		narrow, wide, host := "", "", ""
		if len(owners) > 1 || link.Shared {
			wide = "Shared peer. Review other applications before considering a wider scope."
		}
		if management {
			host = "An infrastructure or administration connection is present."
		}
		if protected || unknown || slices.ContainsFunc(policy.Exclude, func(path string) bool { return strings.EqualFold(path, link.Image.Path) }) {
			narrow = "Protected port, excluded program or incomplete connection ownership."
			wide, host = narrow, narrow
		}
		until := b.At.Add(2 * time.Minute)
		if link.Until.Before(until) {
			until = link.Until
		}
		p := Proposal{Rule: "COR-01", Sequence: b.Sequence, At: b.At, Expires: until, PolicyRevision: policy.Revision, Status: "Pending",
			Target: link.Image.Path + " → " + link.Peer, Response: "Compare network responses",
			Reason:    fmt.Sprintf("Same owner in samples %d and %d · %s · PID %d started %s", a.Sequence, b.Sequence, b.FeedSource, link.PID, link.Started.UTC().Format(time.RFC3339Nano)),
			Evidence:  "On-disk SHA-256 " + link.Image.Digest,
			Impact:    fmt.Sprintf("%d observed owners · %s", len(owners), strings.Join(apps, ", ")),
			Exception: "Port and path checks are partial. Direction, publisher and independent console access are unverified.",
			Recovery:  "Each rehearsal lasts 60 seconds. Release ends it early. No traffic changes.",
			Scopes: []Scope{
				{"Observe", observe, "Keep monitoring and record the review without restricting traffic.", ""},
				{"Scalpel", scalpel, "Model one executable reaching this peer. Other programs keep access.", narrow},
				{"Shield", shield, "Model all programs losing access to this peer, including future connections.", wide},
				{"Sledgehammer", hammer, fmt.Sprintf("Model device isolation. %d established TCP connections observed. Remote access could be lost.", total), host},
			}}
		p.ID = digest([]any{p.Rule, link.PID, link.Started, link.Image, link.Peer, policy})
		plans = append(plans, p)
	}
	return plans
}
