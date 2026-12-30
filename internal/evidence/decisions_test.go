package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func decisionSample(minute int, files ...string) Sample {
	s := Sample{At: time.Unix(1700000000+60*int64(minute), 0).UTC(), SecurityRead: "Available", Files: map[string]string{}}
	for _, f := range files {
		s.Files[f] = "new"
		s.Findings = append(s.Findings, Finding{Rule: "FIM-01", Change: &FileChange{Path: f, Before: "old", After: "new"}})
	}
	return s
}
func TestReviewReplay(t *testing.T) {
	root := t.TempDir()
	db, err := Open(filepath.Join(root, "observe.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := DefaultDecisions()
	p.Enabled = true
	p.Revision = 1
	p.Owner = "S-1-5-18"
	p.Exclude = []string{"C"}
	p.Cooldown = 2
	data, _ := json.Marshal(p)
	path := filepath.Join(root, "decisions.json")
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	var live []Decision
	for _, s := range []Sample{decisionSample(1, "b", "a", "a", "c"), decisionSample(2, "a", "b"), decisionSample(3, "a"), decisionSample(4, "a")} {
		v, _ := Read(db)
		ApplyDecisions(path, v.Latest, &s)
		for _, r := range s.Decisions.Recent {
			if r.At.Equal(s.At) {
				live = append(live, r)
			}
		}
		if err = Save(db, s); err != nil {
			t.Fatal(err)
		}
	}
	p.Enabled = false
	for range 2 {
		r, err := ReplayDecisions(t.Context(), db, p)
		if err != nil || r.Reviews != 3 || r.Excluded != 1 || r.Suppressed != 1 || !reflect.DeepEqual(r.Rows, live) {
			t.Fatal(err, r, live)
		}
	}
	if _, err = db.Exec("UPDATE samples SET digest=zeroblob(32) WHERE id=2"); err != nil {
		t.Fatal(err)
	}
	if _, err = ReplayDecisions(t.Context(), db, p); err == nil {
		t.Fatal("accepted damaged sample")
	}
}
func TestDecisionCoverage(t *testing.T) {
	p := DefaultDecisions()
	p.Enabled = true
	p.FailureThreshold = 2
	p.FileThreshold = 1
	failed := func(min int) Sample {
		s := decisionSample(min)
		s.Events = []Event{{Time: s.At, Source: "Identity", Detail: "4625 · Record 1"}, {Time: s.At.Add(-5 * time.Minute), Source: "Identity", Detail: "4625 old"}, {Time: s.At.Add(time.Minute), Source: "Identity", Detail: "4625 future"}}
		return s
	}
	log := EvaluateDecisions(p, nil, failed(1))
	if log.Recent[0].Outcome != "Below threshold" {
		t.Fatal(log)
	}
	s := decisionSample(2, "a")
	s.SecurityRead = "Access denied"
	log = EvaluateDecisions(p, log, s)
	if log.Recent[0].Outcome != "Review" || log.Recent[1].Outcome != "Gap" {
		t.Fatal(log)
	}
	log = EvaluateDecisions(p, log, failed(3))
	if log.Recent[0].Outcome != "Below threshold" {
		t.Fatal(log)
	}
	log = EvaluateDecisions(p, log, failed(4))
	if log.Recent[0].Outcome != "Review" {
		t.Fatal(log)
	}
	if copy := EvaluateDecisions(p, log, failed(4)); copy.Warning == "" {
		t.Fatal("duplicate timestamp")
	}
	p.Revision++
	log = EvaluateDecisions(p, log, failed(5))
	if len(log.Recent) != 1 || log.Recent[0].Outcome != "Below threshold" {
		t.Fatal(log)
	}
	log = EvaluateDecisions(p, log, failed(9))
	if log.Recent[0].Outcome != "Gap" || log.Recent[1].Outcome != "Below threshold" {
		t.Fatal(log)
	}
}
func TestInvalidDecisionsPause(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decisions.json")
	p := DefaultDecisions()
	p.Exclude = []string{"x", "X"}
	if p.Validate() == nil {
		t.Fatal("duplicate exclusions")
	}
	for _, bad := range []string{"{}", "null", "{\"Version\":2}", "invalid"} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		s := decisionSample(2, "a")
		ApplyDecisions(path, Sample{}, &s)
		if len(s.Issues) != 1 || s.Decisions.Warning == "" || len(s.Decisions.Recent) != 0 || len(s.Findings) != 1 {
			t.Fatal(s)
		}
	}
}
