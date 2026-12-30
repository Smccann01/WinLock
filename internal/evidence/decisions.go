package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Shadow rules can recommend review. There is deliberately no action field.
type DecisionPolicy struct {
	Version, Revision                                 int
	Owner                                             string
	Enabled                                           bool
	FileThreshold, FailureThreshold, Window, Cooldown int
	Exclude                                           []string
}

func DefaultDecisions() DecisionPolicy {
	return DecisionPolicy{Version: 1, FileThreshold: 2, FailureThreshold: 5, Window: 5, Cooldown: 15}
}
func (p DecisionPolicy) Validate() error {
	if p.Version != 1 || p.Revision < 0 || p.Revision > 1000000000 || len(p.Owner) > 192 || p.FileThreshold < 1 || p.FileThreshold > 30 || p.FailureThreshold < 1 || p.FailureThreshold > 100 || p.Window < 1 || p.Window > 60 || p.Cooldown < 1 || p.Cooldown > 1440 || len(p.Exclude) > 19 {
		return errors.New("invalid decision policy version, limits or revision")
	}
	seen := map[string]bool{}
	for _, path := range p.Exclude {
		k := strings.ToLower(path)
		if path == "" || strings.TrimSpace(path) != path || len(path) > 1024 || strings.IndexFunc(path, unicode.IsControl) >= 0 || strings.ContainsAny(path, "*?") || seen[k] {
			return errors.New("use distinct exact file paths without wildcards")
		}
		seen[k] = true
	}
	return nil
}
func ReadDecisions(path string) (DecisionPolicy, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return DefaultDecisions(), nil
	}
	if err != nil {
		return DecisionPolicy{}, err
	}
	defer f.Close()
	r := &io.LimitedReader{R: f, N: 65537}
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	var p DecisionPolicy
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF || r.N <= 0 || p.Revision < 1 || !strings.HasPrefix(p.Owner, "S-1-") {
		return DecisionPolicy{}, errors.New("invalid decision settings or missing operator")
	}
	return p, p.Validate()
}

type Decision struct {
	At                            time.Time
	Rule, Target, Outcome, Reason string
}
type WindowState struct {
	Hits []time.Time
	Last time.Time
}
type DecisionLog struct {
	Policy  DecisionPolicy
	At      time.Time
	Warning string
	Windows map[string]WindowState
	Recent  []Decision
}
type DecisionReplay struct {
	Samples, Reviews, Excluded, Suppressed, Gaps int
	Rows                                         []Decision
}

// EvaluateDecisions starts a new window after a policy change. Each file can
// contribute once per observation. Count fresh 4625 events, never the recurring
// ID-01 summary. Only event times and file paths enter the decision state.
func EvaluateDecisions(p DecisionPolicy, prev *DecisionLog, s Sample) *DecisionLog {
	out := &DecisionLog{Policy: p, At: s.At, Windows: map[string]WindowState{}}
	if err := p.Validate(); err != nil {
		out.Warning = err.Error()
		return out
	}
	if !p.Enabled {
		return out
	}
	cutoff := s.At.Add(-time.Duration(p.Window) * time.Minute)
	record := func(rule, target, result, why string) {
		out.Recent = append(out.Recent, Decision{s.At, rule, target, result, why})
	}
	same := prev != nil && reflect.DeepEqual(prev.Policy, p)
	if same {
		if !s.At.After(prev.At) {
			out.Warning = "Clock moved backward or sample repeated. Evaluation paused."
			out.At = prev.At
			out.Windows = prev.Windows
			out.Recent = prev.Recent
			return out
		}
		gap := s.At.Sub(prev.At) > 2*time.Minute
		if gap {
			record("Coverage", "Device", "Gap", "Over two minutes between observations. Counts restarted.")
		}
		for key, w := range prev.Windows {
			next := WindowState{Last: w.Last}
			if !gap {
				for _, at := range w.Hits {
					if at.After(cutoff) {
						next.Hits = append(next.Hits, at)
					}
				}
			}
			if len(next.Hits) > 0 || s.At.Sub(next.Last) < time.Duration(p.Cooldown)*time.Minute {
				out.Windows[key] = next
			}
		}
	}
	check := func(rule, target string, n int, times []time.Time) {
		key := rule + "|" + strings.ToLower(target)
		w := out.Windows[key]
		w.Hits = append(w.Hits, times...)
		slices.SortFunc(w.Hits, time.Time.Compare)
		if len(w.Hits) > n {
			w.Hits = w.Hits[len(w.Hits)-n:]
		}
		result := "Below threshold"
		why := fmt.Sprintf("%d of %d required within %d min", len(w.Hits), n, p.Window)
		if len(w.Hits) >= n {
			until := w.Last.Add(time.Duration(p.Cooldown) * time.Minute)
			if s.At.Before(until) {
				result = "Cooldown"
				why += " · eligible again " + until.UTC().Format(time.RFC3339)
			} else {
				result = "Review"
				w.Last = s.At
			}
		}
		record(rule, target, result, why)
		out.Windows[key] = w
	}
	excluded := map[string]bool{}
	for _, f := range p.Exclude {
		excluded[strings.ToLower(f)] = true
	}
	changes := map[string]string{}
	for _, f := range s.Findings {
		if f.Rule != "FIM-01" {
			continue
		}
		c := f.Change
		if c == nil || c.Path == "" || c.Before == "" || c.After == "" || c.Before == c.After || s.Files[c.Path] != c.After {
			record("FIM-01", "File", "Gap", "Missing or inconsistent structured file evidence")
			continue
		}
		changes[strings.ToLower(c.Path)] = c.Path
	}
	var keys []string
	for key := range changes {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if excluded[k] {
			record("FIM-01", changes[k], "Excluded", "Exact file path excluded by administrator")
			continue
		}
		check("FIM-01", changes[k], p.FileThreshold, []time.Time{s.At})
	}
	if s.SecurityRead != "Available" {
		status := s.SecurityRead
		if status == "" {
			status = "unknown in this sample"
		}
		record("4625", "Device", "Gap", "Security log · "+status)
		w := out.Windows["4625|device"]
		w.Hits = nil
		out.Windows["4625|device"] = w
	} else {
		var times []time.Time
		for _, e := range s.Events {
			if e.Source == "Identity" && strings.HasPrefix(e.Detail, "4625 ") && e.Time.After(cutoff) && !e.Time.After(s.At) {
				times = append(times, e.Time)
			}
		}
		if len(times) > 0 {
			check("4625", "Device", p.FailureThreshold, times)
		}
	}
	if same {
		out.Recent = append(out.Recent, prev.Recent...)
	}
	if len(out.Recent) > 64 {
		out.Recent = out.Recent[:64]
	}
	return out
}
func ApplyDecisions(path string, prev Sample, s *Sample) {
	p, err := ReadDecisions(path)
	if err != nil {
		s.Decisions = &DecisionLog{Warning: err.Error(), At: s.At}
		s.Issues = append(s.Issues, "Decisions paused · "+err.Error())
		return
	}
	if p.Enabled || prev.Decisions != nil {
		s.Decisions = EvaluateDecisions(p, prev.Decisions, *s)
		// Only the service path can nominate fresh evidence. Replay never calls this.
		if p.Enabled && s.Decisions.Warning == "" {
			for _, d := range s.Decisions.Recent {
				if !d.At.Equal(s.At) {
					break
				}
				if d.Outcome == "Review" {
					s.Reviews = append(s.Reviews, d)
				}
			}
		}
	}
}
func ReplayDecisions(ctx context.Context, db *sql.DB, p DecisionPolicy) (DecisionReplay, error) {
	var report DecisionReplay
	if err := p.Validate(); err != nil {
		return report, err
	}
	samples, err := RecentSamples(ctx, db)
	if err != nil {
		return report, err
	}
	p.Enabled = true
	var prev *DecisionLog
	for i, s := range samples {
		if i > 0 && (samples[i-1].Sequence+1 != s.Sequence || !s.At.After(samples[i-1].At)) {
			return DecisionReplay{}, errors.New("history discontinuity. Audit the local sample history")
		}
		prev = EvaluateDecisions(p, prev, s)
		report.Samples++
		for _, d := range prev.Recent {
			if !d.At.Equal(s.At) {
				break
			}
			report.Rows = append(report.Rows, d)
			switch d.Outcome {
			case "Review":
				report.Reviews++
			case "Excluded":
				report.Excluded++
			case "Cooldown":
				report.Suppressed++
			case "Gap":
				report.Gaps++
			}
		}
	}
	return report, nil
}
