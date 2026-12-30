package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Local-only alert rules have no executor and never authorize a host change.
type AlertPolicy struct {
	Version  int
	Enabled  bool
	Rules    []string
	Cooldown int
}
type Alert struct {
	Target                          string `json:",omitempty"`
	Rule, Severity, Title, Evidence string
	At                              time.Time
	Partial                         bool
}
type AlertLog struct {
	Recent     []Alert
	Suppressed int
	Enabled    bool
	Policy     AlertPolicy
}

func RuleIDs() []string {
	return []string{"BL-01", "NET-01", "FIM-01", "DRV-01", "DRV-02", "ID-01", "ID-02", "HM-01", "COR-01"}
}
func DefaultAlerts() AlertPolicy {
	return AlertPolicy{1, false, []string{"FIM-01", "ID-01", "HM-01", "COR-01"}, 15}
}
func (p AlertPolicy) Validate() error {
	if p.Version != 1 || !slices.Contains([]int{1, 5, 15, 60}, p.Cooldown) || len(p.Rules) == 0 || len(p.Rules) > len(RuleIDs()) {
		return errors.New("choose at least one rule and a supported cooldown")
	}
	for i, v := range p.Rules {
		if !slices.Contains(RuleIDs(), v) || slices.Contains(p.Rules[:i], v) {
			return errors.New("invalid or duplicate alert rule")
		}
	}
	return nil
}
func ReadAlerts(path string) (AlertPolicy, error) {
	f, e := os.Open(path)
	if os.IsNotExist(e) {
		return DefaultAlerts(), nil
	}
	if e != nil {
		return AlertPolicy{}, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || len(b) > 4096 {
		return AlertPolicy{}, errors.New("cannot read alert policy")
	}
	var p AlertPolicy
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
		return AlertPolicy{}, errors.New("invalid alert policy")
	}
	return p, p.Validate()
}

// The newest alert per rule and file target determines its cooldown across agent restarts.
// Carry a bounded local inbox with the persisted observation, newest first.
func EvaluateAlerts(p AlertPolicy, prev *AlertLog, s Sample) *AlertLog {
	out := &AlertLog{Enabled: p.Enabled, Policy: p}
	seen := map[string]time.Time{}
	if prev != nil {
		for _, a := range prev.Recent {
			if _, ok := seen[a.Rule+"|"+strings.ToLower(a.Target)]; !ok {
				seen[a.Rule+"|"+strings.ToLower(a.Target)] = a.At
			}
		}
	}
	if p.Enabled && p.Validate() == nil {
		for _, f := range s.Findings {
			if !slices.Contains(p.Rules, f.Rule) {
				continue
			}
			target := ""
			if f.Change != nil {
				target = f.Change.Path
			}
			key := f.Rule + "|" + strings.ToLower(target)
			if last, ok := seen[key]; ok && s.At.Sub(last) < time.Duration(p.Cooldown)*time.Minute {
				out.Suppressed++
				continue
			}
			detail := f.Evidence
			if len(detail) > 512 {
				detail = detail[:512]
				for !utf8.ValidString(detail) {
					detail = detail[:len(detail)-1]
				}
				detail += "…"
			}
			out.Recent = append(out.Recent, Alert{target, f.Rule, f.Severity, f.Title, detail, s.At, len(s.Issues) > 0})
			seen[key] = s.At
		}
	}
	if prev != nil {
		out.Recent = append(out.Recent, prev.Recent...)
	}
	if len(out.Recent) > 64 {
		out.Recent = out.Recent[:64]
	}
	return out
}
func ApplyAlerts(path string, prev Sample, s *Sample) {
	p, e := ReadAlerts(path)
	if e != nil {
		s.Issues = append(s.Issues, fmt.Sprintf("Automatic alerts paused: %v", e))
		p = DefaultAlerts()
	}
	if !p.Enabled && prev.Alerts == nil {
		return
	}
	s.Alerts = EvaluateAlerts(p, prev.Alerts, *s)
}
