package operations

import (
	"errors"
	"net/netip"
	"slices"
	"strings"

	"go4.org/netipx"
	"winlock/internal/evidence"
)

// IsolationReview describes reachability only. No authority is conveyed by
// these inputs. Console confirmation and independent recovery are separate.
type IsolationReview struct {
	Protected              []netip.Prefix
	Interrupted, Preserved int
	BlockedRanges          int
}

func IsolationImpact(keep []netip.Prefix, infra []netip.Addr, primary, secondary netip.AddrPort, rows []evidence.Connection) (IsolationReview, error) {
	var review IsolationReview
	if len(keep) == 0 || len(keep) > 128 || len(infra) == 0 || len(rows) == 0 {
		return review, errors.New("missing protected networks, adapters or connections")
	}
	for _, p := range keep {
		if !p.IsValid() || p != p.Masked() || p.Bits() == 0 || p.Addr().Is4In6() {
			return review, errors.New("invalid protected network")
		}
	}
	if primary.Addr().Unmap() == secondary.Addr().Unmap() {
		return review, errors.New("two distinct recovery hosts required")
	}
	for _, a := range []netip.AddrPort{primary, secondary} {
		if !a.Addr().IsGlobalUnicast() || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().Is4In6() || !slices.ContainsFunc(keep, func(p netip.Prefix) bool { return p.Contains(a.Addr()) }) {
			return review, errors.New("each recovery host must be explicitly protected")
		}
	}
	var block netipx.IPSetBuilder
	block.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	block.AddPrefix(netip.MustParsePrefix("::/0"))
	review.Protected = slices.Clone(keep)
	for _, s := range []string{"127.0.0.0/8", "::1/128", "fe80::/10", "169.254.0.0/16", "ff00::/8", "224.0.0.0/4"} {
		review.Protected = append(review.Protected, netip.MustParsePrefix(s))
	}
	for _, ip := range infra {
		if !ip.IsValid() {
			return review, errors.New("invalid infrastructure address")
		}
		ip = ip.Unmap().WithZone("")
		review.Protected = append(review.Protected, netip.PrefixFrom(ip, ip.BitLen()))
	}
	for _, p := range review.Protected {
		block.RemovePrefix(p)
	}
	set, e := block.IPSet()
	if e != nil {
		return review, e
	}
	review.BlockedRanges = len(set.Ranges())
	for _, c := range rows {
		if !strings.EqualFold(c.State, "ESTABLISHED") {
			continue
		}
		a, e := netip.ParseAddrPort(c.Remote)
		b, f := netip.ParseAddrPort(c.Local)
		if e != nil || f != nil || c.PID == 0 {
			return review, errors.New("connection identity incomplete")
		}
		if !set.Contains(a.Addr().Unmap().WithZone("")) {
			review.Preserved++
			continue
		}
		if protectedPort(a.Port()) || protectedPort(b.Port()) {
			return review, errors.New("unprotected management or infrastructure connection")
		}
		review.Interrupted++
	}
	return review, nil
}
