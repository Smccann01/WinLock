package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"winlock/internal/exchange"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"winlock/internal/evidence"
)

func drivers() (map[string]string, error) {
	services, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, err
	}
	defer services.Close()
	names, err := services.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	list := map[string]string{}
	skipped := 0
	for _, name := range names {
		key, err := registry.OpenKey(services, name, registry.QUERY_VALUE)
		if err != nil {
			skipped++
			continue
		}
		kind, _, err := key.GetIntegerValue("Type")
		if err == nil && kind&3 != 0 {
			path, _, _ := key.GetStringValue("ImagePath")
			start, _, _ := key.GetIntegerValue("Start")
			list[name] = fmt.Sprintf("Start %d · %s", start, path)
		}
		key.Close()
	}
	if skipped != 0 {
		return list, fmt.Errorf("%d service keys inaccessible", skipped)
	}
	return list, nil
}

func visibility(ctx context.Context, prev evidence.Sample, s *evidence.Sample, sys, dir string) {
	issue := func(name string, err error) {
		if err != nil {
			s.Issues = append(s.Issues, name+" · "+err.Error())
		}
	}
	var err error
	s.Drivers, err = drivers()
	issue("Driver registry", err)
	s.Files = map[string]string{}
	for _, path := range []string{filepath.Join(dir, "policy.json"), filepath.Join(sys, "drivers", "etc", "hosts"), filepath.Join(dir, "canary.txt")} {
		digest, err := evidence.Fingerprint(path)
		if err != nil {
			issue(path, err)
			continue
		}
		s.Files[path] = digest
	}
	extra, watchErr := evidence.CustomFiles(dir)
	issue("Custom files", watchErr)
	for _, path := range extra {
		if ctx.Err() != nil {
			issue("Custom files", ctx.Err())
			break
		}
		digest, e := evidence.LocalFingerprint(path)
		if e != nil {
			issue(path, e)
			continue
		}
		s.Files[path] = digest
	}
	out, err := exec.CommandContext(ctx, filepath.Join(sys, "netstat.exe"), "-ano").Output()
	if err == nil {
		s.Network, err = evidence.TCP(string(out))
		s.Started = map[uint32]time.Time{}
		seen := map[uint32]bool{}
		for _, c := range s.Network {
			if seen[c.PID] {
				continue
			}
			seen[c.PID] = true
			h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, c.PID)
			if e != nil {
				continue
			}
			var created, exit, kernel, user windows.Filetime
			e = windows.GetProcessTimes(h, &created, &exit, &kernel, &user)
			windows.CloseHandle(h)
			if e == nil {
				at := time.Unix(0, created.Nanoseconds()).UTC()
				if !at.After(s.At) {
					s.Started[c.PID] = at
				}
			}
		}
	}
	issue("TCP", err)
	err = evidence.ReadSecurity(func(limit int) ([]byte, error) {
		return securityQuery(ctx, sys, limit, "")
	}, prev.SecurityCursor, s)
	if err != nil {
		s.SecurityRead = "Unavailable"
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 5 {
			s.SecurityRead = "Access denied"
		}
	}
	issue("Security log · check read access and audit policy", err)
	s.At = time.Now().UTC()
	feed, err := indicators(ctx, dir, s)
	if err != nil {
		s.FeedSource = "Unavailable"
		issue("HoneyMesh", err)
	}
	s.FeedSize = len(feed)
	s.Images = map[uint32]evidence.Image{}
	// Only inspect eligible feed matches. Limit disk work per observation.
	checked := map[uint32]bool{}
	for _, c := range s.Network {
		if len(checked) >= 8 || ctx.Err() != nil {
			break
		}
		if evidence.MatchedPeer(c, feed) == "" || checked[c.PID] || s.Started[c.PID].IsZero() {
			continue
		}
		checked[c.PID] = true
		if image, ok := evidence.PeerImage(c.PID, s.Started[c.PID]); ok {
			s.Images[c.PID] = image
		}
	}
	evidence.Analyze(prev, s, feed)
}

func readFeed(path string, s *evidence.Sample) (map[string]float64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	if err != nil {
		return nil, err
	}
	return evidence.FeedForSample(data, info.ModTime(), s.At, s)
}

func indicators(ctx context.Context, dir string, s *evidence.Sample) (map[string]float64, error) {
	hosted, loadErr := exchange.LoadHosted(dir)
	if loadErr == nil {
		s.FeedSource = "Hosted Exchange"
		return hosted.PullReviewed(ctx, s)
	}
	if !errors.Is(loadErr, os.ErrNotExist) {
		return nil, loadErr
	}
	b, err := os.ReadFile(filepath.Join(dir, "secrets", "exchange.json"))
	if errors.Is(err, os.ErrNotExist) {
		feed, err := readFeed(filepath.Join(dir, "exchange.json"), s)
		if errors.Is(err, os.ErrNotExist) {
			s.FeedSource = "Off"
			return nil, nil
		}
		s.FeedSource = "Offline file"
		return feed, err
	}
	var c exchange.Config
	if err != nil || json.Unmarshal(b, &c) != nil {
		return nil, errors.New("cannot read Exchange settings")
	}
	s.FeedSource = "Signed Exchange"
	return c.PullReviewed(ctx, s)
}

const securityIDs = "(EventID=4625 or EventID=4624 or EventID=4720 or EventID=4732 or EventID=4740 or EventID=4688 or EventID=4689)"

func securityQuery(ctx context.Context, sys string, limit int, condition string) ([]byte, error) {
	return exec.CommandContext(ctx, filepath.Join(sys, "wevtutil.exe"), "qe", "Security", "/q:*[System["+securityIDs+condition+"]]", fmt.Sprintf("/c:%d", limit), "/rd:true", "/f:xml", "/e:Events", "/uni:true").Output()
}
