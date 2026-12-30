package evidence

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"path"
	"strings"
	"time"
)

// Image is the file observed on disk, not proof of the code loaded in memory.
type Image struct{ Path, Digest string }
type PeerLink struct {
	Until            time.Time
	PID              uint32
	Started          time.Time
	Image            Image
	Peer             string
	Repeated, Shared bool
}

func MatchedPeer(c Connection, feed map[string]float64) string {
	addr, e := netip.ParseAddrPort(c.Remote)
	if e != nil || addr.Port() == 0 || c.PID == 0 || !strings.EqualFold(c.State, "ESTABLISHED") {
		return ""
	}
	ip := addr.Addr().Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return ""
	}
	if score := feed[ip.String()]; score >= 80 && score <= 100 {
		return ip.String()
	}
	return ""
}
func correlate(prev Sample, s *Sample, feed map[string]float64, novel []string, images map[uint32]string) {
	s.PeerLinks = nil
	s.MatchedOwners = nil
	fresh := map[string]bool{}
	for _, name := range novel {
		fresh[strings.ToLower(name)] = true
	}
	owners := map[string]map[uint32]bool{}
	for _, c := range s.Network {
		peer := MatchedPeer(c, feed)
		if peer == "" {
			continue
		}
		if owners[peer] == nil {
			owners[peer] = map[uint32]bool{}
		}
		owners[peer][c.PID] = true
	}
	used := map[string]bool{}
	for _, c := range s.Network {
		peer := MatchedPeer(c, feed)
		if peer == "" {
			continue
		}
		key := fmt.Sprintf("%s/%d", peer, c.PID)
		if used[key] {
			continue
		}
		used[key] = true
		started := s.Started[c.PID]
		image := s.Images[c.PID]
		hash, err := hex.DecodeString(image.Digest)
		base := path.Base(strings.ReplaceAll(image.Path, "\\", "/"))
		if started.IsZero() || started.After(s.At) || err != nil || len(hash) != 32 || !strings.EqualFold(base, images[c.PID]) {
			continue
		}
		if t := prev.Started[c.PID]; !t.IsZero() && !t.Equal(started) {
			continue
		}
		link := PeerLink{Until: s.MatchExpiry[peer], PID: c.PID, Started: started, Image: image, Peer: peer, Shared: len(owners[peer]) > 1}
		if age := s.At.Sub(prev.At); age > 0 && age <= 2*time.Minute {
			for _, prior := range prev.PeerLinks {
				if prev.FeedSource == s.FeedSource && prior.PID == link.PID && prior.Started.Equal(started) && prior.Image == image && prior.Peer == peer {
					link.Repeated = true
					break
				}
			}
		}
		// Retain exact ownership independently of novelty. An administrator
		// may pin a previously known image, but this never generates a new-image alert.
		if link.Until.After(s.At) && len(s.MatchedOwners) < 128 {
			s.MatchedOwners = append(s.MatchedOwners, link)
		}
		if !link.Repeated && !fresh[strings.ToLower(base)] {
			continue
		}
		s.PeerLinks = append(s.PeerLinks, link)
		advice := "Observe. Confirm the same process and destination in another sample before considering a narrower response."
		if link.Repeated {
			advice = "Scalpel preview only. Review this executable and destination together. No restriction is applied."
		}
		if link.Shared {
			advice += " Multiple processes use this peer. A peer-wide block could disrupt other work."
		}
		s.Findings = append(s.Findings, Finding{Rule: "COR-01", Severity: "High", Title: "Program linked to a matched peer", Evidence: fmt.Sprintf("%s · PID %d · started %s · %s · on-disk SHA-256 %s", image.Path, c.PID, started.UTC().Format(time.RFC3339Nano), peer, image.Digest), Action: advice})
	}
	if len(novel) > 0 && hasRule(s.Findings, "HM-01") && len(s.PeerLinks) == 0 {
		s.Findings = append(s.Findings, Finding{Rule: "COR-00", Severity: "Review", Title: "No verified link to a new program", Evidence: "A new program and a matched peer appeared together. Connection ownership by the new program was not established.", Action: "Observe. Check process identity and source coverage before attributing the connection."})
	}
}
