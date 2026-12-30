package evidence

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

type LogonFailure struct {
	Record, Source, Account string
	At                      time.Time
}

func logonFailure(record, address, user, domain string, at time.Time) (LogonFailure, bool) {
	ip, e := netip.ParseAddr(address)
	user = strings.TrimSpace(user)
	if e != nil || !ip.Unmap().IsGlobalUnicast() || ip.Zone() != "" || user == "" || user == "-" || len(user)+len(domain) > 512 {
		return LogonFailure{}, false
	}
	account := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ToLower(domain+"\x00"+user))))
	return LogonFailure{record, ip.Unmap().String(), account, at}, true
}

// Advisory only. No identity signal is a network block target.
func groupLogons(prev Sample, s *Sample) {
	if s.SecurityRead != "Available" {
		s.Logons = nil
		return
	}
	records := s.Logons
	if prev.SecurityRead == "Available" && s.At.After(prev.At) && s.At.Sub(prev.At) <= 2*time.Minute {
		records = append(records, prev.Logons...)
	}
	cutoff := s.At.Add(-5 * time.Minute)
	seen := map[string]bool{}
	fresh := map[string]bool{}
	for _, f := range s.Logons {
		if !f.At.After(s.At) && f.At.After(cutoff) {
			fresh[f.Source] = true
		}
	}
	s.Logons = nil
	accounts := map[string]map[string]bool{}
	attempts := map[string]int{}
	for _, f := range records {
		if seen[f.Record] || f.At.After(s.At) || !f.At.After(cutoff) {
			continue
		}
		if len(s.Logons) >= 512 {
			s.Issues = append(s.Issues, "Identity grouping capped at 512 records")
			break
		}
		seen[f.Record] = true
		s.Logons = append(s.Logons, f)
		if accounts[f.Source] == nil {
			accounts[f.Source] = map[string]bool{}
		}
		accounts[f.Source][f.Account] = true
		attempts[f.Source]++
	}
	var sources []string
	for ip, n := range attempts {
		if fresh[ip] && n >= 5 && len(accounts[ip]) >= 3 {
			sources = append(sources, ip)
		}
	}
	slices.Sort(sources)
	for _, ip := range sources {
		s.Findings = append(s.Findings, Finding{Rule: "ID-03", Severity: "Review", Title: "Multiple accounts failed from one source", Evidence: fmt.Sprintf("%s · %d failures across %d accounts in five minutes", ip, attempts[ip], len(accounts[ip])), Action: "Check shared VPNs, gateways and scheduled retries. Review the original 4625 records before attributing activity."})
	}
}
