package evidence

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

type ReplayResult struct {
	Count, Partial, Gaps, Suppressed, Emitted int
	First, Last                               time.Time
	PerRule                                   map[string]int
}

// ReplayAlerts only reads local evidence. It evaluates the proposed selection
// as enabled, starting with an empty cooldown window. It cannot execute actions.
func ReplayAlerts(ctx context.Context, db *sql.DB, p AlertPolicy) (ReplayResult, error) {
	var report ReplayResult
	if err := p.Validate(); err != nil {
		return report, err
	}
	p.Enabled = true
	samples, err := RecentSamples(ctx, db)
	if err != nil {
		return report, err
	}
	report.PerRule = map[string]int{}
	var prev *AlertLog
	for i, s := range samples {
		if i == 0 {
			report.First = s.At
		} else {
			if s.Sequence != samples[i-1].Sequence+1 || !s.At.After(report.Last) {
				return ReplayResult{}, errors.New("history discontinuity. Check Audit history and the system clock")
			}
			if s.At.Sub(report.Last) > 2*time.Minute {
				report.Gaps++
			}
		}
		report.Count++
		report.Last = s.At
		if len(s.Issues) > 0 {
			report.Partial++
		}
		prev = EvaluateAlerts(p, prev, s)
		report.Suppressed += prev.Suppressed
		for _, a := range prev.Recent {
			if !a.At.Equal(s.At) {
				break
			}
			report.Emitted++
			report.PerRule[a.Rule]++
		}
	}
	return report, nil
}

type sampleReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// RecentSamples verifies committed sample digests and returns the latest 60 in chronological order.
func RecentSamples(ctx context.Context, db sampleReader) ([]Sample, error) {
	rows, err := db.QueryContext(ctx, "SELECT id,payload,digest FROM samples ORDER BY id DESC LIMIT 60")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var samples []Sample
	for rows.Next() {
		var id int64
		var b, d []byte
		if err = rows.Scan(&id, &b, &d); err != nil {
			return nil, err
		}
		if len(d) != 32 || sha256.Sum256(b) != [32]byte(d) {
			return nil, fmt.Errorf("checksum mismatch in sample %d", id)
		}
		var s Sample
		if json.Unmarshal(b, &s) != nil || s.Sequence != id || s.At.IsZero() {
			return nil, fmt.Errorf("invalid sample %d", id)
		}
		samples = append(samples, Sample{Reviews: s.Reviews, Decisions: s.Decisions, At: s.At, Sequence: id, Findings: s.Findings, Issues: s.Issues, Events: s.Events, Files: s.Files, SecurityRead: s.SecurityRead})
		// Only the latest pair is eligible for a network rehearsal.
		if len(samples) <= 2 {
			last := &samples[len(samples)-1]
			last.Host = s.Host
			last.MatchedOwners = s.MatchedOwners
			last.FeedSource, last.PeerLinks = s.FeedSource, s.PeerLinks
			last.Network, last.Processes = s.Network, s.Processes
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(samples) == 0 {
		return nil, errors.New("no samples available yet")
	}
	slices.Reverse(samples)
	return samples, nil
}
