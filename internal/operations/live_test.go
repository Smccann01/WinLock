package operations

import (
	"net/netip"
	"testing"
	"time"
	"winlock/internal/evidence"
)

func TestLiveSelection(t *testing.T) {
	for _, scenario := range []string{"Shield", "known image", "Scalpel", "wrong port", "expired indicator", "wrong hash", "other host", "PID changed", "policy changed", "gap", "clock", "auto shield", "isolation", "shared shield", "shared scalpel", "management", "missing owner", "old sample"} {
		t.Run(scenario, func(t *testing.T) {
			l, _ := peerLab(t)
			samples, e := evidence.RecentSamples(t.Context(), l.db)
			mustOK(t, e)
			samples = samples[1:]
			a, b := &samples[0], &samples[1]
			p := LivePolicy{Machine: "lab", Application: "C:/new.exe", SHA256: b.MatchedOwners[0].Image.Digest, Scope: "Shield", Destination: netip.MustParseAddrPort("203.0.113.8:443"), Expires: l.now.Add(time.Hour)}
			switch scenario {
			case "known image":
				a.PeerLinks = nil
				b.PeerLinks = nil
			case "Scalpel":
				p.Scope = "Scalpel"
				p.AllowOnce = true
			case "wrong port":
				p.Destination = netip.MustParseAddrPort("203.0.113.8:444")
			case "expired indicator":
				l.now = l.now.Add(30 * time.Second)
			case "wrong hash":
				p.SHA256 = "deadbeef"
			case "other host":
				a.Host = "other"
			case "PID changed":
				b.MatchedOwners[0].PID++
			case "policy changed":
				l.p.Revision++
			case "gap":
				b.Sequence++
			case "clock":
				l.now = l.now.Add(-time.Second)
			case "auto shield":
				p.AllowOnce = true
			case "isolation":
				p.Scope = "Sledgehammer"
			case "shared shield", "shared scalpel":
				if scenario == "shared scalpel" {
					p.Scope = "Scalpel"
				}
				c := b.Network[0]
				c.PID = 7
				b.Network = append(b.Network, c)
			case "management":
				b.Network[0].Local = "192.0.2.1:3389"
			case "missing owner":
				b.Network[0].PID = 0
			case "old sample":
				a.MatchedOwners[0].Until = time.Time{}
			}
			r, e := SelectLive(samples, l.p, p, "lab", l.now)
			want := scenario == "known image" || scenario == "Shield" || scenario == "Scalpel" || scenario == "shared scalpel"
			if want != (e == nil) || want && (r.Revision == "" || r.Owner.PID != 6 || !r.Expires.Equal(b.MatchedOwners[0].Until)) {
				t.Fatal(r, e)
			}
		})
	}
}
