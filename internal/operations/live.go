package operations

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
	"winlock/internal/evidence"
)

// LivePolicy is local administrator intent, never obtained from the feed.
type LivePolicy struct {
	Machine, Scope, Application, SHA256 string
	Destination                         netip.AddrPort
	Expires                             time.Time
	AllowOnce                           bool
}
type LiveDecision struct {
	Observed           time.Time
	Impact             string
	Policy             LivePolicy
	Owner              evidence.PeerLink
	Sequence           int64
	ReviewID, Revision string
	Expires            time.Time
}

func (p LivePolicy) Validate(host string, now time.Time) error {
	hash, err := hex.DecodeString(p.SHA256)
	ip := p.Destination.Addr()
	if host == "" || !strings.EqualFold(host, p.Machine) || err != nil || len(hash) != 32 || p.Application == "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" || p.Destination.Port() == 0 || protectedPort(p.Destination.Port()) || !p.Expires.After(now) || p.Expires.Sub(now) > 24*time.Hour {
		return errors.New("invalid or expired local live policy")
	}
	if p.Scope != "Shield" && p.Scope != "Scalpel" || p.AllowOnce && p.Scope != "Scalpel" {
		return errors.New("only manual Shield and explicitly pinned Scalpel are supported")
	}
	return nil
}

// A rehearsal receipt cannot enter this authorization path. Rebuild from
// consecutive observations and the current local policy on every invocation.
func SelectLive(samples []evidence.Sample, d evidence.DecisionPolicy, p LivePolicy, host string, now time.Time) (LiveDecision, error) {
	var empty LiveDecision
	if err := p.Validate(host, now); err != nil {
		return empty, err
	}
	if len(samples) < 2 || !d.Enabled || d.Validate() != nil {
		return empty, errors.New("two observations with recording enabled required")
	}
	a, b := samples[len(samples)-2], samples[len(samples)-1]
	if a.Sequence < 1 || b.Sequence != a.Sequence+1 || now.Before(b.At) || now.Sub(b.At) >= 2*time.Minute {
		return empty, errors.New("clock, sequence or freshness check failed")
	}
	for _, s := range []evidence.Sample{a, b} {
		if !strings.EqualFold(s.Host, host) {
			return empty, errors.New("machine mismatch")
		}
	}
	// Live eligibility is independent of whether an executable name is new.
	// Reconstruct the pair from the attributed owners retained by the collector.
	a.PeerLinks = a.MatchedOwners
	for _, link := range b.MatchedOwners {
		link.Repeated = slices.ContainsFunc(a.MatchedOwners, func(old evidence.PeerLink) bool {
			return old.PID == link.PID && old.Started.Equal(link.Started) && old.Peer == link.Peer && old.Image == link.Image && old.Until.After(a.At)
		})
		if link.Image.Path != p.Application || link.Image.Digest != p.SHA256 || link.Peer != p.Destination.Addr().String() || !link.Repeated || link.Started.IsZero() || link.Started.After(a.At) {
			continue
		}
		valid := true
		for _, s := range []evidence.Sample{a, b} {
			if !slices.ContainsFunc(s.Network, func(c evidence.Connection) bool {
				return c.PID == link.PID && c.Remote == p.Destination.String() && c.State == "ESTABLISHED"
			}) {
				valid = false
			}
			for _, c := range s.Network {
				r, err := netip.ParseAddrPort(c.Remote)
				if err != nil {
					valid = false
					continue
				}
				if r.Addr().Unmap() == p.Destination.Addr() && c.State == "ESTABLISHED" && (c.PID == 0 || p.Scope == "Shield" && c.PID != link.PID) {
					valid = false
				}
			}
		}
		if !valid {
			continue
		}
		pair := []evidence.Sample{a, b}
		pair[1].PeerLinks = []evidence.PeerLink{link}
		plans := networkPlans(pair, d)
		if len(plans) != 1 || !now.Before(plans[0].Expires) {
			continue
		}
		plan := plans[0]
		if !slices.ContainsFunc(plan.Scopes, func(s Scope) bool { return s.Name == p.Scope && s.Locked == "" }) {
			continue
		}
		expiry := plan.Expires
		if p.Expires.Before(expiry) {
			expiry = p.Expires
		}
		return LiveDecision{Observed: b.At, Impact: plan.Impact, Policy: p, Owner: link, Sequence: b.Sequence, ReviewID: plan.ID, Revision: digest([]any{plan, p, link, d}), Expires: expiry}, nil
	}
	return empty, errors.New("no eligible pair for this exact application, destination, scope and policy")
}
