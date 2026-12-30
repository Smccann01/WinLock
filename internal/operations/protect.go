package operations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"winlock/internal/evidence"
)

const reviewLifetime = 15 * time.Minute
const hold = 5 * time.Minute

type Receipt struct {
	Result                                     string
	Sequence                                   int64
	ID, Target, Rule, Action, Operator, Reason string
	At                                         time.Time
}
type Proposal struct {
	Scopes                                                                                                   []Scope `json:",omitempty"`
	ID, Revision, Rule, Target, Reason, Evidence, Response, Impact, Recovery, Exception, Status, Explanation string
	Sequence                                                                                                 int64
	PolicyRevision                                                                                           int
	At, Expires                                                                                              time.Time
	Resume                                                                                                   *time.Time
	Actions                                                                                                  []string
}
type ReviewBoard struct {
	Items     []Proposal
	History   []Receipt
	Latest    time.Time
	Recording bool
}
type ReviewRequest struct {
	ID, Operator, Identity string
	Preview                Preview
}

func digest(v any) string {
	b, _ := json.Marshal(v)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func (p Proposal) Row() Row {
	return Row{Name: fmt.Sprintf("Simulation · %s · %s · sample %d · %s · expires %s", p.Response, p.Target, p.Sequence, p.Reason, p.Expires.UTC().Format(time.RFC3339)), Identity: p.Revision, Actions: p.Actions}
}
func (b ReviewBoard) Find(id string) (Proposal, error) {
	for _, p := range b.Items {
		if p.ID == id {
			return p, nil
		}
	}
	return Proposal{}, errors.New("proposal no longer in recent evidence. Reload Protect")
}

func proposal(s evidence.Sample, d evidence.Decision) (Proposal, bool) {
	l := s.Decisions
	if l == nil || !l.Policy.Enabled || l.Warning != "" || l.Policy.Validate() != nil || l.Policy.Revision < 1 || !s.At.Equal(l.At) || d.Outcome != "Review" || !d.At.Equal(s.At) {
		return Proposal{}, false
	}
	w := l.Windows[d.Rule+"|"+strings.ToLower(d.Target)]
	if !w.Last.Equal(s.At) {
		return Proposal{}, false
	}
	p := Proposal{Sequence: s.Sequence, At: s.At, Expires: s.At.Add(reviewLifetime), Rule: d.Rule, Target: d.Target, Reason: d.Reason, PolicyRevision: l.Policy.Revision, Status: "Pending", Recovery: "No rollback needed. A local receipt records your choice."}
	switch d.Rule {
	case "FIM-01":
		if len(w.Hits) < l.Policy.FileThreshold {
			return Proposal{}, false
		}
		for _, path := range l.Policy.Exclude {
			if strings.EqualFold(path, d.Target) {
				return Proposal{}, false
			}
		}
		for _, f := range s.Findings {
			if c := f.Change; f.Rule == d.Rule && c != nil && c.Path == d.Target && c.Before != "" && c.Before != c.After && c.After != "" && s.Files[c.Path] == c.After {
				p.Evidence = c.Before + " → " + c.After
				break
			}
		}
		if p.Evidence == "" {
			return Proposal{}, false
		}
		p.Response = "Compare file fingerprints"
		p.Impact = "Model a file-integrity review using stored fingerprints. The file and baseline stay unchanged."
		p.Exception = "No exact path exclusion matched. Coverage is required for this file."
	case "4625":
		if s.SecurityRead != "Available" || d.Target != "Device" || len(w.Hits) < l.Policy.FailureThreshold {
			return Proposal{}, false
		}
		p.Evidence = fmt.Sprintf("Windows Security 4625 · %d recent failures retained · latest %s", len(w.Hits), w.Hits[len(w.Hits)-1].UTC().Format(time.RFC3339))
		p.Response = "Review failed sign-ins"
		p.Impact = "Model a device-wide sign-in investigation. No accounts, sessions or network rules change."
		p.Exception = "Device-wide rule. No individual source is authorized for blocking."
	default:
		return Proposal{}, false
	}
	p.ID = digest([]any{s.Sequence, s.At, d, l.Policy, p.Evidence})
	return p, true
}

// An intervening policy change, loss of required coverage or newer evidence
// permanently supersedes this observation within the review window.
func evaluate(p *Proposal, samples []evidence.Sample, policy evidence.DecisionPolicy, now time.Time, events []Receipt) {
	origin := samples[0]
	p.Revision = digest([]any{p.ID, events})
	for _, r := range events {
		switch r.Action {
		case "Approve simulation", observe, scalpel, shield, hammer:
			p.Status = "Simulated"
			return
		case "Decline proposal":
			p.Status = "Declined"
			return
		case "Defer 5 minutes":
			resume := r.At.Add(hold)
			p.Resume = &resume
		}
	}
	if !now.Before(p.Expires) {
		p.Status = "Expired"
		return
	}
	stale := func(reason string) { p.Status = "Superseded"; p.Explanation = reason }
	if !reflect.DeepEqual(policy, origin.Decisions.Policy) {
		stale("Policy changed or recording paused.")
		return
	}
	for i, s := range samples {
		if s.Decisions == nil || s.Decisions.Warning != "" || !reflect.DeepEqual(policy, s.Decisions.Policy) {
			stale("Decision coverage or policy changed.")
			return
		}
		if i > 0 {
			if s.At.Sub(samples[i-1].At) > 2*time.Minute {
				stale("Observation gap.")
				return
			}
			for _, d := range s.Reviews {
				if d.Rule == p.Rule && strings.EqualFold(d.Target, p.Target) {
					stale("A newer review replaced this proposal.")
					return
				}
			}
		}
		if p.Rule == "FIM-01" && s.Files[p.Target] != origin.Files[p.Target] {
			stale("File fingerprint changed or unavailable.")
			return
		}
		if p.Rule == "4625" && s.SecurityRead != "Available" {
			stale("Security log coverage was interrupted.")
			return
		}
	}
	latest := samples[len(samples)-1].At
	if now.Before(latest) || now.Sub(latest) > 2*time.Minute {
		p.Status = "Stale"
		p.Explanation = "Wait for a fresh sample and verify the system clock."
		return
	}
	if p.Resume != nil && now.Before(*p.Resume) {
		p.Status = "Deferred"
		return
	}
	if len(p.Scopes) > 0 {
		for _, scope := range p.Scopes {
			if scope.Locked == "" {
				p.Actions = append(p.Actions, scope.Action)
			}
		}
		p.Actions = append(p.Actions, "Decline proposal")
		return
	}
	p.Actions = []string{"Approve simulation", "Decline proposal"}
	if p.Resume == nil && now.Add(hold).Before(p.Expires) {
		p.Actions = append(p.Actions, "Defer 5 minutes")
	}
}

// Protect combines immutable observations with administrator-only receipts.
// The source read transaction pins the evidence snapshot through receipt commit.
// No service, firewall, file remediation or account adapter is reachable here.
func Protect(root string, clock func() time.Time, req *ReviewRequest) (ReviewBoard, error) {
	var b ReviewBoard
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	path := filepath.Join(root, "data", "observe.db")
	if _, err := os.Stat(path); err != nil {
		return b, err
	}
	src, err := sql.Open("sqlite", path)
	if err != nil {
		return b, err
	}
	defer src.Close()
	src.SetMaxOpenConns(1)
	if _, err = src.ExecContext(ctx, "PRAGMA query_only=1"); err != nil {
		return b, err
	}
	db, err := ledger(ctx, root)
	if err != nil {
		return b, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return b, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "UPDATE safety SET paused=paused WHERE id=1"); err != nil {
		return b, err
	}
	safe, err := state(tx)
	if err != nil {
		return b, err
	}
	snapshot, err := src.BeginTx(ctx, nil)
	if err != nil {
		return b, err
	}
	defer snapshot.Rollback()
	samples, err := evidence.RecentSamples(ctx, snapshot)
	if err != nil {
		return b, err
	}
	for i := 1; i < len(samples); i++ {
		if samples[i].Sequence != samples[i-1].Sequence+1 || !samples[i].At.After(samples[i-1].At) {
			return b, errors.New("history discontinuity. Audit evidence and check the clock")
		}
	}
	policy, err := evidence.ReadDecisions(filepath.Join(root, "secrets", "decisions.json"))
	if err != nil {
		return b, err
	}
	b.Recording = policy.Enabled
	b.Latest = samples[len(samples)-1].At
	rows, err := tx.QueryContext(ctx, "SELECT body FROM receipts ORDER BY rowid DESC LIMIT 100")
	if err != nil {
		return b, err
	}
	for rows.Next() {
		var raw []byte
		var r Receipt
		if rows.Scan(&raw) != nil || json.Unmarshal(raw, &r) != nil {
			rows.Close()
			return b, errors.New("unreadable receipt history")
		}
		b.History = append(b.History, r)
	}
	if err = rows.Err(); err != nil {
		return b, err
	}
	now := clock().UTC()
	if err = reconcile(tx, &safe, now, false); err != nil {
		return b, err
	}
	for i := len(samples) - 1; i >= 0; i-- {
		s := samples[i]
		var candidates []Proposal
		if i == len(samples)-1 {
			candidates = networkPlans(samples, policy)
		}
		for _, d := range s.Reviews {
			if p, ok := proposal(s, d); ok {
				candidates = append(candidates, p)
			}
		}
		for _, p := range candidates {
			if req != nil && req.ID != p.ID {
				continue
			}
			var events []Receipt
			for step := 1; step <= 2; step++ {
				var raw []byte
				err = tx.QueryRowContext(ctx, "SELECT body FROM receipts WHERE id=? AND step=?", p.ID, step).Scan(&raw)
				if errors.Is(err, sql.ErrNoRows) {
					break
				}
				var r Receipt
				if err != nil || json.Unmarshal(raw, &r) != nil || r.ID != p.ID {
					return b, errors.New("invalid proposal receipt")
				}
				events = append(events, r)
			}
			evaluate(&p, samples[i:], policy, now, events)
			p.Revision = digest([]any{p, safe.Generation})
			if p.Status == "Pending" && (safe.Paused || safe.Active != "") {
				p.Actions = slices.DeleteFunc(p.Actions, IsSimulation)
				p.Explanation = "Approval is unavailable while paused or another simulation is active. You can still decline or defer."
			}
			b.Items = append(b.Items, p)
			if req == nil {
				continue
			}
			at := clock().UTC()
			v := req.Preview
			if v.Group != "Protect" || req.Operator == "" || !at.Before(p.Expires) || at.Before(now) || at.Sub(b.Latest) > 2*time.Minute || (v.Action == "Defer 5 minutes" && !at.Add(hold).Before(p.Expires)) {
				return b, errors.New("proposal expired or unavailable")
			}
			if err = Check(v, req.Identity, p.Row(), at); err != nil {
				return b, err
			}
			r := Receipt{ID: p.ID, Target: p.Target, Rule: p.Rule, Action: v.Action, Operator: req.Operator, Reason: v.Reason, At: at, Sequence: p.Sequence}
			switch v.Action {
			case "Approve simulation", observe, scalpel, shield, hammer:
				if err = startSimulation(tx, &safe, p.ID, req.Operator, at); err != nil {
					return b, err
				}
				if p.Rule == "COR-01" {
					for _, scope := range p.Scopes {
						if scope.Action == v.Action {
							r.Result = scope.Impact + " " + p.Impact + " " + p.Exception + " " + p.Recovery + " " + p.Reason + " " + p.Evidence
						}
					}
				} else if p.Rule == "FIM-01" {
					r.Result = "Simulated comparison · latest observed fingerprint still matches the changed value. Baseline unchanged."
				} else {
					r.Result = "Simulated sign-in review · " + p.Evidence + ". No account or network changes."
				}
			case "Decline proposal":
				r.Result = "Closed without a simulation."
			case "Defer 5 minutes":
				r.Result = "Review resumes at " + at.Add(hold).Format(time.RFC3339)
			}
			raw, err := json.Marshal(r)
			if err != nil {
				return b, err
			}
			if _, err = tx.ExecContext(ctx, "INSERT INTO receipts VALUES(?,?,?)", p.ID, len(events)+1, raw); err != nil {
				return b, err
			}
			return b, tx.Commit()
		}
	}
	if req != nil {
		return b, errors.New("proposal missing or replaced")
	}
	return b, tx.Commit()
}
