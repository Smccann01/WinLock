package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestAlertPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "alerts.json")
	p, e := ReadAlerts(path)
	if e != nil || p.Enabled {
		t.Fatal(p, e)
	}
	p.Enabled = true
	b, _ := json.Marshal(p)
	os.WriteFile(path, b, 0600)
	s := Sample{At: time.Unix(1000, 0).UTC(), Issues: []string{"partial"}, Findings: []Finding{{Rule: "ID-01"}, {Rule: "ID-01"}, {Rule: "BL-01"}}}
	ApplyAlerts(path, Sample{}, &s)
	if len(s.Alerts.Recent) != 1 || s.Alerts.Suppressed != 1 || !s.Alerts.Recent[0].Partial {
		t.Fatal(s.Alerts)
	}
	db, e := Open(filepath.Join(dir, "sample.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	if e = Save(db, s); e != nil {
		t.Fatal(e)
	}
	v, e := Read(db)
	if e != nil || !reflect.DeepEqual(s.Alerts, v.Latest.Alerts) {
		t.Fatal(v, e)
	}
	s.At = s.At.Add(time.Minute)
	if a := EvaluateAlerts(p, v.Latest.Alerts, s); a.Suppressed != 2 {
		t.Fatal(a)
	}
	s.At = s.At.Add(14 * time.Minute)
	if a := EvaluateAlerts(p, v.Latest.Alerts, s); len(a.Recent) != 2 {
		t.Fatal(a)
	}
	for _, bad := range []string{"{", string(b) + " {}", string(b[:len(b)-1]) + ",\"execute\":true}"} {
		os.WriteFile(path, []byte(bad), 0600)
		old := len(s.Issues)
		ApplyAlerts(path, v.Latest, &s)
		if s.Alerts.Enabled || len(s.Issues) <= old {
			t.Fatal("invalid policy accepted")
		}
	}
	p.Rules = []string{"ID-01", "ID-01"}
	if p.Validate() == nil {
		t.Fatal("duplicate")
	}
	p.Rules = []string{"other"}
	if p.Validate() == nil {
		t.Fatal("unknown rule")
	}
}
func TestAlertBound(t *testing.T) {
	p := DefaultAlerts()
	p.Enabled = true
	var prev *AlertLog
	for i := 0; i < 100; i++ {
		prev = EvaluateAlerts(p, prev, Sample{At: time.Unix(int64(i*900), 0), Findings: []Finding{{Rule: "ID-01"}}})
	}
	if len(prev.Recent) != 64 || prev.Recent[0].At.Unix() != 99*900 {
		t.Fatal(prev)
	}
}

func TestReplayReadOnly(t *testing.T) {
	db, e := Open(filepath.Join(t.TempDir(), "r.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	p := DefaultAlerts()
	for i := 0; i < 61; i++ {
		s := Sample{At: time.Unix(int64(60*i), 0).UTC(), Findings: []Finding{{Rule: "FIM-01"}, {Rule: "NET-01"}}}
		if i == 15 {
			s.Issues = []string{"missing events"}
		}
		if e = Save(db, s); e != nil {
			t.Fatal(e)
		}
	}
	a, e := AuditAll(db)
	if e != nil {
		t.Fatal(e)
	}
	for range 2 {
		r, e := ReplayAlerts(t.Context(), db, p)
		if e != nil || r.Count != 60 || r.Emitted != 4 || r.PerRule["FIM-01"] != 4 || r.Suppressed != 56 || r.Partial != 1 {
			t.Fatal(e, r)
		}
	}
	b, e := AuditAll(db)
	if e != nil || a.SHA256 != b.SHA256 {
		t.Fatal("modified journal")
	}
	db.Exec("UPDATE samples SET digest=X'00' WHERE id=55")
	if _, e = ReplayAlerts(t.Context(), db, p); e == nil {
		t.Fatal("accepted damaged history")
	}
}
