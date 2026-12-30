package operations

import (
	"net/netip"
	"testing"
	"winlock/internal/evidence"
)

func TestIsolationReview(t *testing.T) {
	keep := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/64")}
	infra := []netip.Addr{netip.MustParseAddr("10.0.0.2")}
	a, b := netip.MustParseAddrPort("192.0.2.4:443"), netip.MustParseAddrPort("[2001:db8::5]:8443")
	var rows []evidence.Connection
	for _, r := range []string{a.String(), b.String(), "10.0.0.2:53", "[::ffff:192.0.2.8]:3389", "198.51.100.1:443", "[2001:db8:1::8]:443"} {
		rows = append(rows, evidence.Connection{Local: "10.0.0.1:5000", Remote: r, PID: 8, State: "ESTABLISHED"})
	}
	p, e := IsolationImpact(keep, infra, a, b, rows)
	if e != nil || p.Preserved != 4 || p.Interrupted != 2 || p.BlockedRanges == 0 {
		t.Fatal(p, e)
	}
	if _, e = IsolationImpact(keep, infra, a, a, rows); e == nil {
		t.Fatal("one recovery host")
	}
	rows[5].Remote = "198.51.100.2:3389"
	if _, e = IsolationImpact(keep, infra, a, b, rows); e == nil {
		t.Fatal("unprotected administration")
	}
}
