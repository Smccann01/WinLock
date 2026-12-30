package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"winlock/internal/evidence"
	"winlock/internal/exchange"
)

func infrastructure(ctx context.Context, dir string) ([]netip.Addr, error) {
	size := uint32(16384)
	var first *windows.IpAdapterAddresses
	for {
		if size > 16<<20 {
			return nil, errors.New("adapter inventory too large")
		}
		buf := make([]byte, size)
		first = (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW && ctx.Err() == nil {
			continue
		}
		if err != nil {
			return nil, err
		}
		break
	}
	var out []netip.Addr
	add := func(addr windows.SocketAddress) {
		if a, ok := netip.AddrFromSlice(addr.IP()); ok {
			out = append(out, a.Unmap())
		}
	}
	for a := first; a != nil; a = a.Next {
		for v := a.FirstUnicastAddress; v != nil; v = v.Next {
			add(v.Address)
		}
		for v := a.FirstDnsServerAddress; v != nil; v = v.Next {
			add(v.Address)
		}
		for v := a.FirstGatewayAddress; v != nil; v = v.Next {
			add(v.Address)
		}
	}
	for _, name := range []string{"hosted.json", "exchange.json"} {
		b, err := os.ReadFile(filepath.Join(dir, "secrets", name))
		if os.IsNotExist(err) {
			continue
		}
		var cfg exchange.Config
		if err != nil || json.Unmarshal(b, &cfg) != nil || !exchange.ValidOrigin(cfg.Origin) {
			return nil, errors.New("cannot identify configured Exchange destination")
		}
		u, _ := url.Parse(cfg.Origin)
		addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
		if err != nil || len(addresses) == 0 {
			return nil, errors.New("cannot resolve configured Exchange destination")
		}
		out = append(out, addresses...)
	}
	return out, nil
}

func preflight(dir string, ip netip.Addr, s safeguards) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return checkCurrent(ctx, dir, ip, s, nil)
}
func checkCurrent(ctx context.Context, dir string, ip netip.Addr, s safeguards, check func([]evidence.Connection, []netip.Addr) error) error {
	local, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, addr := range local {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil {
			return err
		}
		if prefix.Addr().Unmap() == s.Recovery.Addr() {
			return errors.New("recovery endpoint must be on a different host")
		}
	}
	infra, err := infrastructure(ctx, dir)
	if err != nil {
		return err
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	data, err := exec.CommandContext(ctx, filepath.Join(sys, "netstat.exe"), "-ano").Output()
	if err != nil {
		return err
	}
	rows, err := evidence.TCP(string(data))
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return errors.New("empty TCP inventory")
	}
	if !ip.IsValid() && check != nil {
		return check(rows, infra)
	}
	if err = s.check(ip, rows, infra); err != nil {
		return err
	}
	if check != nil {
		return check(rows, infra)
	}
	for _, row := range rows {
		peer, _ := netip.ParseAddrPort(row.Remote)
		if peer.Addr() == ip && peer.Port() != 0 && row.State == "ESTABLISHED" {
			return nil
		}
	}
	return errors.New("target must still be an established TCP peer")
}
