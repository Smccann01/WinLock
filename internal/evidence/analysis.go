package evidence

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Connection struct {
	Local, Remote, State string
	PID                  uint32
}

func TCP(output string) ([]Connection, error) {
	rows := []Connection{}
	for _, line := range strings.Split(output, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "TCP" {
			continue
		}
		if len(f) != 5 {
			return nil, errors.New("unexpected netstat row")
		}
		local, e1 := netip.ParseAddrPort(f[1])
		remote, e2 := netip.ParseAddrPort(f[2])
		pid, e3 := strconv.ParseUint(f[4], 10, 32)
		if e1 != nil || e2 != nil || e3 != nil {
			return nil, errors.New("invalid TCP endpoint")
		}
		if len(rows) >= 4096 {
			return nil, errors.New("TCP inventory exceeds 4096 rows")
		}
		rows = append(rows, Connection{local.String(), remote.String(), f[3], uint32(pid)})
	}
	return rows, nil
}

func Fingerprint(path string) (string, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "missing", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > 8<<20 {
		return "", errors.New("expected regular file up to 8 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, (8<<20)+1))
	if err != nil || n != info.Size() {
		return "", errors.New("file changed or could not be read")
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

type Indicator struct {
	IP         string  `json:"attackerIp"`
	Confidence float64 `json:"confidence"`
	TTL        int     `json:"ttl"`
	Status     string  `json:"status"`
}

func Feed(b []byte, issued, now time.Time) (map[string]float64, error) {
	return FeedForSample(b, issued, now, nil)
}
func FeedForSample(b []byte, issued, now time.Time, s *Sample) (map[string]float64, error) {
	var f struct {
		Merged []Indicator `json:"mergedFeed"`
	}
	if len(b) > 2<<20 || json.Unmarshal(b, &f) != nil || f.Merged == nil || issued.After(now) {
		return nil, errors.New("invalid Exchange snapshot")
	}
	return MatchForSample(f.Merged, issued, now, s), nil
}

// Matchable applies the same confidence, address and expiration limits to both sources.
func Matchable(records []Indicator, issued, now time.Time) map[string]float64 {
	return MatchForSample(records, issued, now, nil)
}
func MatchForSample(records []Indicator, issued, now time.Time, s *Sample) map[string]float64 {
	if s != nil {
		s.MatchExpiry = map[string]time.Time{}
	}
	matches := map[string]float64{}
	if issued.After(now) {
		return matches
	}
	for _, r := range records {
		a, err := netip.ParseAddr(r.IP)
		if err != nil || !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" || r.Confidence < 80 || r.Confidence > 100 || r.TTL <= 0 || (r.Status != "" && !strings.EqualFold(r.Status, "active") && !strings.EqualFold(r.Status, "approved")) {
			continue
		}
		until := issued.Add(time.Duration(min(r.TTL, 300)) * time.Second)
		if now.Before(until) {
			ip := a.Unmap().String()
			if s != nil && until.After(s.MatchExpiry[ip]) {
				s.MatchExpiry[ip] = until
			}
			matches[ip] = max(matches[ip], r.Confidence)
		}
	}
	return matches
}

type FileChange struct{ Path, Before, After string }
type Finding struct {
	Change                                  *FileChange `json:",omitempty"`
	Rule, Severity, Title, Evidence, Action string
}
type Baseline struct {
	Samples int
	Images  []string
	Peers   []string
}

// Analyze is shared by the Windows collector and the offline scenario runner.
func Analyze(prev Sample, s *Sample, feed map[string]float64) {
	add := func(rule, severity, title, detail, action string) {
		s.Findings = append(s.Findings, Finding{Rule: rule, Severity: severity, Title: title, Evidence: detail, Action: action})
	}
	images := map[uint32]string{}
	for _, p := range s.Processes {
		images[p.PID] = p.Name
	}
	base := prev.Baseline
	known := func(items []string) map[string]bool {
		m := map[string]bool{}
		for _, item := range items {
			m[item] = true
		}
		return m
	}
	seen := known(base.Images)
	peers := known(base.Peers)
	var novel []string
	for _, p := range s.Processes {
		name := strings.ToLower(p.Name)
		if !seen[name] {
			seen[name] = true
			if base.Samples >= 3 {
				novel = append(novel, p.Name)
			}
		}
	}
	if len(novel) > 0 {
		add("BL-01", "Review", "New process images", strings.Join(novel[:min(len(novel), 8)], ", "), "Verify publisher and parent process before trusting these images.")
	}
	hits := map[string]bool{}
	for _, c := range s.Network {
		local, le := netip.ParseAddrPort(c.Local)
		remote, re := netip.ParseAddrPort(c.Remote)
		if le != nil || re != nil {
			continue
		}
		if remote.Port() == 0 {
			if !local.Addr().IsLoopback() && (local.Port() == 445 || local.Port() == 3389) && !hits[c.Local] {
				hits[c.Local] = true
				add("NET-01", "Medium", "Remote service listening", fmt.Sprintf("%s · PID %d · %s", c.Local, c.PID, images[c.PID]), "Check the firewall scope and confirm this listener is required.")
			}
			continue
		}
		ip := remote.Addr().Unmap().String()
		if remote.Addr().IsLoopback() {
			continue
		}
		if !peers[ip] && base.Samples >= 3 {
			s.Events = append(s.Events, Event{s.At, "Network", fmt.Sprintf("New peer %s · PID %d · %s", ip, c.PID, images[c.PID]), "Info"})
		}
		peers[ip] = true
		if score, ok := feed[ip]; ok && !hits[ip] {
			hits[ip] = true
			add("HM-01", "High", "HoneyMesh peer match", fmt.Sprintf("%s · %s · PID %d · confidence %.0f/100", ip, images[c.PID], c.PID, score), "Confirm the source and connection owner. A feed match alone cannot authorize a restriction.")
		}
	}
	if s.Processes != nil && s.Network != nil {
		base.Samples++
		base.Images = bounded(seen)
		base.Peers = bounded(peers)
	}
	s.Baseline = base
	var changed []string
	for name, value := range s.Files {
		if old, ok := prev.Files[name]; ok && old != value {
			if value != "" && old != "" && value != "missing" && old != "missing" {
				changed = append(changed, name)
			}
			add("FIM-01", "High", "Monitored file changed", name+" · "+old+" → "+value, "Compare with a trusted backup and verify the expected digest.")
			s.Findings[len(s.Findings)-1].Change = &FileChange{name, old, value}
		}
	}
	if len(changed) >= 3 && s.At.After(prev.At) && s.At.Sub(prev.At) <= 2*time.Minute {
		slices.Sort(changed)
		add("FIM-02", "Review", "Multiple monitored files changed", fmt.Sprintf("%d paths in one interval · %s", len(changed), strings.Join(changed[:min(5, len(changed))], " · ")), "Check for a planned upgrade or maintenance. Compare fingerprints before attributing the changes to a process.")
	}
	for name, path := range s.Drivers {
		if old, ok := prev.Drivers[name]; prev.Drivers != nil && (!ok || old != path) {
			add("DRV-01", "Medium", "Driver registration changed", name+" · "+path, "Review the vendor signature and installation record.")
		}
	}
	for name := range prev.Drivers {
		if _, ok := s.Drivers[name]; s.Drivers != nil && !ok {
			add("DRV-02", "Medium", "Driver registration removed", name, "Confirm an authorized removal.")
		}
	}
	if !s.At.Before(prev.At) && !prev.At.IsZero() && s.At.Sub(prev.At) > 2*time.Minute {
		s.Events = append(s.Events, Event{s.At, "Collector", "Sampling gap since " + prev.At.Format(time.RFC3339), "Warning"})
	}
	for _, at := range prev.FailedAt {
		if !at.After(s.At) && s.At.Sub(at) <= 5*time.Minute {
			s.FailedAt = append(s.FailedAt, at)
		}
	}
	for _, e := range s.Events {
		if e.Source != "Identity" || e.Time.After(s.At) || s.At.Sub(e.Time) > 5*time.Minute {
			continue
		}
		if strings.HasPrefix(e.Detail, "4625 ") {
			s.FailedAt = append(s.FailedAt, e.Time)
		}
		if strings.HasPrefix(e.Detail, "4732 ") || strings.HasPrefix(e.Detail, "4720 ") {
			add("ID-02", "Medium", "Account or local group changed", e.Detail, "Confirm the account change with an administrator.")
		}
	}
	if failures := len(s.FailedAt); failures >= 5 {
		add("ID-01", "High", "Failed sign-in burst", fmt.Sprintf("%d failures within five minutes", failures), "Review Security event 4625 source addresses and affected accounts.")
	}
	groupLogons(prev, s)
	correlate(prev, s, feed, novel, images)
	slices.SortFunc(s.Findings, func(a, b Finding) int {
		rank := map[string]int{"High": 0, "Medium": 1, "Review": 2}
		if a.Severity != b.Severity {
			return rank[a.Severity] - rank[b.Severity]
		}
		return strings.Compare(a.Rule+a.Evidence, b.Rule+b.Evidence)
	})
	prior := make(map[Finding]bool)
	for _, f := range prev.Findings {
		prior[f] = true
	}
	var detections []Event
	for _, f := range s.Findings {
		if !prior[f] {
			level := "Warning"
			if f.Severity == "High" {
				level = "Error"
			}
			detections = append(detections, Event{s.At, "Detection", f.Rule + " · " + f.Title + " · " + f.Evidence, level})
		}
	}
	s.Events = append(detections, s.Events...)
}
func bounded(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys[:min(len(keys), 4096)]
}
func hasRule(fs []Finding, rule string) bool {
	return slices.ContainsFunc(fs, func(f Finding) bool { return f.Rule == rule })
}
