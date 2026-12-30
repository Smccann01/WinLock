package watch

import (
	"path/filepath"
	"testing"
	"time"
)

func TestWorkspace(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "watch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	b, err := Read(db)
	if err != nil {
		t.Fatal(err)
	}
	c := Capture{At: now, Mission: "Full review"}
	names, _ := Sources(c.Mission, b.Config.Policy)
	for _, name := range names {
		c.Groups = append(c.Groups, Group{Name: name, Rows: []Row{{Name: "sample", Value: "old"}}})
	}
	c.Groups[2].Warning = "partial"
	run := func(r Request, want bool) {
		t.Helper()
		r.Note = "operator note"
		r.Token = Token(&c)
		err := Apply(db, r, &c, "operator", now)
		if (err == nil) != want {
			t.Fatalf("%v %v", r, err)
		}
	}
	run(Request{Action: "approve"}, true)
	b, err = Read(db)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Config.Approved) != 4 || b.Config.Approved["Services"] != nil {
		t.Fatal(b.Config)
	}
	run(Request{Action: "approve"}, false)
	c.Groups[0].Rows = []Row{{Name: "sample", Value: "new"}, {Name: "another", Value: "new"}}
	c.Groups[1].Rows = nil
	c.Groups[3].Warning = "denied"
	c.Groups[3].Rows = nil
	c.Groups[5].Rows = make([]Row, 5)
	for i := range c.Groups[5].Rows {
		c.Groups[5].Rows[i].State = "Failed"
	}
	Compare(&c, b.Config)
	if len(c.Changes) != 3 || len(c.Alerts) != 3 {
		t.Fatal(c)
	}
	run(Request{Action: "create", Revision: 1, Title: "Investigate startup"}, true)
	c.Groups = nil
	run(Request{Action: "note", Revision: 1, ID: 1}, true)
	run(Request{Action: "close", Revision: 1, ID: 1}, true)
	run(Request{Action: "note", Revision: 1, ID: 1}, false)
	run(Request{Action: "reopen", Revision: 1, ID: 1}, true)
	r, err := Evidence(db, 1)
	if err != nil || len(r.Capture.Groups) != 6 || r.Incident.Status != "Open" || len(r.Incident.History) != 4 {
		t.Fatal(r, err)
	}
	if _, err = db.Exec("UPDATE incidents SET capture='{}'"); err != nil {
		t.Fatal(err)
	}
	if _, err = Evidence(db, 1); err == nil {
		t.Fatal("tampering undetected")
	}
	run(Request{Action: "policy", Revision: 1, Policy: Policy{Interval: 1, Failures: 0}}, false)
	run(Request{Action: "policy", Revision: 1, Policy: Policy{Interval: 5, Failures: 2}}, true)
	cfg, err := Settings(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Sources("Access", cfg.Policy); err == nil {
		t.Fatal("disabled access")
	}
	if _, err = Sources("Persistence", cfg.Policy); err == nil {
		t.Fatal("disabled startup")
	}
}
func TestStale(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	c := Capture{Mission: "Full review", At: now.Add(-6 * time.Minute)}
	for _, name := range []string{"Files", "Listeners", "Services", "Tasks", "Startup", "Sign-ins"} {
		c.Groups = append(c.Groups, Group{Name: name})
	}
	for _, token := range []string{"fake", Token(&c)} {
		if Apply(db, Request{Action: "approve", Token: token, Note: "approved"}, &c, "test", now) == nil {
			t.Fatal("accepted invalid review")
		}
	}
}
