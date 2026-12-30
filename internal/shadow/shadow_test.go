package shadow

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLifecycle(t *testing.T) {
	root := t.TempDir()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.Mkdir(filepath.Join(root, "secrets"), 0700))
	db, e := Open(root)
	must(e)
	now := time.Now()
	at := now.UnixMilli()
	run := Session{ID: "a", Start: at, Deadline: at + 60000, Owner: "operator"}
	must(Begin(db, run))
	run.ID = "b"
	if Begin(db, run) == nil {
		t.Fatal("duplicate start")
	}
	r, e := Read(db, "", 0, now)
	must(e)
	if r.Total != 0 || r.Selected != "a" {
		t.Fatal(r)
	}
	for _, s := range []string{"no match", "no match", "eligible", "no match", "eligible"} {
		ok, e := Observe(db, "a", at, s == "eligible", s)
		must(e)
		if !ok {
			t.Fatal("inactive")
		}
	}
	must(db.Close())
	db, e = Open(root)
	must(e)
	defer db.Close()
	r, e = Read(db, "a", 0, now.Add(20*time.Second))
	must(e)
	if r.Runs[0].State != "Unconfirmed" || r.Total != 4 || r.Abstained != 2 {
		t.Fatal(r)
	}
	for i, v := range r.Events {
		label := "Threat"
		if i < 2 {
			label = "Benign"
		}
		must(Label(db, "a", v.ID, "", label, "admin"))
		if Label(db, "a", v.ID, "", "Threat", "admin") == nil || Label(db, "b", v.ID, label, "", "admin") == nil {
			t.Fatal("accepted stale or wrong session")
		}
	}
	r, e = Read(db, "a", 0, now)
	must(e)
	if r.FalsePositives != 1 || r.Misses != 1 || r.Benign != 2 || r.Threat != 2 {
		t.Fatal(r)
	}
	must(Label(db, "a", r.Events[0].ID, "Benign", "", "admin"))
	must(Stop(db, "a", "admin"))
	if ok, e := Observe(db, "a", at, true, "late"); e != nil || ok {
		t.Fatal(e)
	}
	must(Finish(db, "a", "Stopped", ""))
	must(Begin(db, run))
	if ok, e := Observe(db, "b", run.Deadline, true, "late"); e != nil || ok {
		t.Fatal(e)
	}
	must(Finish(db, "b", "Expired", ""))
	r, e = Read(db, "a", 0, now)
	must(e)
	if r.Total != 4 || r.FalsePositives != 0 || r.Benign != 1 || r.Runs[1].State != "Stopped" {
		t.Fatal(r)
	}
}
