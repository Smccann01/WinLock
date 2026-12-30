package inbox_test

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
	"winlock/internal/evidence"
	"winlock/internal/inbox"
	"winlock/internal/watch"
)

func setup(t *testing.T) (*sql.DB, *sql.DB, string) {
	t.Helper()
	root := t.TempDir()
	if e := os.Mkdir(filepath.Join(root, "data"), 0700); e != nil {
		t.Fatal(e)
	}
	src, e := evidence.Open(filepath.Join(root, "observe.db"))
	if e != nil {
		t.Fatal(e)
	}
	dst, e := inbox.Open(inbox.Path(root))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { src.Close(); dst.Close() })
	return src, dst, root
}
func require(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func change(path string, at int, prev, next string) evidence.Sample {
	s := evidence.Sample{At: time.Unix(int64(at)*60, 0).UTC(), Files: map[string]string{path: next}}
	evidence.Analyze(evidence.Sample{Files: map[string]string{path: prev}}, &s, nil)
	return s
}
func board(t *testing.T, d *sql.DB) inbox.Board { b, e := inbox.List(d); require(t, e); return b }
func TestOvernight(t *testing.T) {
	src, dst, root := setup(t)
	a := "A · →.txt"
	base := change(a, 1, "a", "a")
	require(t, evidence.Save(src, base))
	require(t, inbox.Sync(t.Context(), src, dst))
	if len(board(t, dst).Items) != 0 {
		t.Fatal("initial file created an incident")
	}
	p := evidence.DefaultAlerts()
	p.Enabled = true
	var prev *evidence.AlertLog
	for i, s := range []evidence.Sample{change(a, 2, "a", "b"), change("B", 3, "x", "y"), change(a, 4, "b", "c")} {
		if i == 2 {
			s.Issues = []string{"missing source"}
		}
		s.Alerts = evidence.EvaluateAlerts(p, prev, s)
		prev = s.Alerts
		require(t, evidence.Save(src, s))
	}
	if len(prev.Recent) != 2 || prev.Suppressed != 1 {
		t.Fatal("file-specific cooldown", prev)
	}
	dst.Close()
	q, e := inbox.Open(inbox.Path(root))
	require(t, e)
	defer q.Close()
	for range 2 {
		require(t, inbox.Sync(t.Context(), src, q))
	}
	b := board(t, q)
	if len(b.Items) != 2 || b.Cursor != 4 {
		t.Fatal(b)
	}
	r := b.Items[0]
	if r.Target != a || r.Count != 2 || r.Timeline[0].Before != "a" || r.Timeline[1].After != "c" || !r.Partial {
		t.Fatal(r)
	}
	require(t, inbox.Update(q, r.ID, r.Revision, "Acknowledge", "operator", "checking", time.Now()))
	if inbox.Update(q, r.ID, r.Revision, "Resolve", "other", "stale", time.Now()) == nil {
		t.Fatal("stale write")
	}
	r = board(t, q).Items[0]
	cases, e := watch.Open(filepath.Join(root, "cases.db"))
	require(t, e)
	defer cases.Close()
	for range 2 {
		id, e := watch.Import(cases, r, "operator", "reviewing", time.Now())
		require(t, e)
		if id != 1 {
			t.Fatal(id)
		}
	}
	c, e := watch.Read(cases)
	require(t, e)
	if len(c.Log) != 1 || len(c.Cases) != 1 || c.Config.Revision != 0 {
		t.Fatal(c)
	}
	report, e := watch.Evidence(cases, 1)
	require(t, e)
	if len(report.Capture.Groups[0].Rows) != 2 {
		t.Fatal(report)
	}
	require(t, inbox.Update(q, r.ID, r.Revision, "Resolve", "operator", "authorized", time.Now()))
	if ack := board(t, q).Items[1].Acknowledged; ack == nil || ack.Note != "checking" {
		t.Fatal("lost acknowledgment")
	}
	require(t, evidence.Save(src, change(a, 5, "c", "d")))
	require(t, inbox.Sync(t.Context(), src, q))
	items := board(t, q).Items
	if len(items) != 3 || items[0].Previous != r.ID || items[1].Target != "B" || items[1].Status != "Open" || items[2].Status != "Resolved" {
		t.Fatal(items)
	}
}
func TestFailureAndConcurrency(t *testing.T) {
	src, dst, root := setup(t)
	require(t, evidence.Save(src, change("A", 1, "a", "b")))
	_, e := dst.Exec("CREATE TRIGGER disk BEFORE INSERT ON files BEGIN SELECT RAISE(ABORT,'disk full'); END")
	require(t, e)
	var v evidence.View
	inbox.Refresh(t.Context(), src, root, &v)
	if v.InboxWarning == "" || board(t, dst).Cursor != 0 {
		t.Fatal(v)
	}
	require(t, evidence.Save(src, change("B", 2, "a", "b")))
	_, e = dst.Exec("DROP TRIGGER disk")
	require(t, e)
	second, e := inbox.Open(inbox.Path(root))
	require(t, e)
	defer second.Close()
	var wg sync.WaitGroup
	for _, db := range []*sql.DB{dst, second} {
		wg.Go(func() {
			if e := inbox.Sync(t.Context(), src, db); e != nil {
				t.Error(e)
			}
		})
	}
	wg.Wait()
	if b := board(t, dst); len(b.Items) != 2 || b.Items[0].Count != 1 {
		t.Fatal(b)
	}
	r := board(t, dst).Items[0]
	for range 2 {
		db, e := watch.Open(filepath.Join(root, "cases.db"))
		require(t, e)
		defer db.Close()
		wg.Go(func() {
			id, e := watch.Import(db, r, "user", "operator note", time.Now())
			if id != 1 || e != nil {
				t.Error(id, e)
			}
		})
	}
	wg.Wait()
}
func TestLimitsAndCorruption(t *testing.T) {
	src, dst, _ := setup(t)
	for i := 0; i < 36; i++ {
		require(t, evidence.Save(src, change("A", i, "x", "y")))
	}
	_, e := src.Exec("DELETE FROM samples WHERE id=2")
	require(t, e)
	require(t, inbox.Sync(t.Context(), src, dst))
	b := board(t, dst)
	r := b.Items[0]
	if r.Count != 35 || len(r.Timeline) != 32 || r.Timeline[0].Sequence != 1 || r.Timeline[31].Sequence != 36 || b.Gap == "" {
		t.Fatal(b)
	}
	require(t, evidence.Save(src, change("B", 50, "b", "c")))
	_, e = src.Exec("UPDATE samples SET digest=X'00' WHERE id=37")
	require(t, e)
	if inbox.Sync(t.Context(), src, dst) == nil || board(t, dst).Cursor != 36 {
		t.Fatal("bad digest accepted")
	}
}
func TestCapacity(t *testing.T) {
	src, dst, _ := setup(t)
	s := evidence.Sample{At: time.Now(), Files: map[string]string{}}
	prev := evidence.Sample{Files: map[string]string{}}
	for i := range inbox.Capacity {
		k := fmt.Sprint(i)
		s.Files[k] = "a"
		prev.Files[k] = "b"
	}
	evidence.Analyze(prev, &s, nil)
	require(t, evidence.Save(src, s))
	require(t, inbox.Sync(t.Context(), src, dst))
	require(t, evidence.Save(src, change("more", 2, "b", "a")))
	if inbox.Sync(t.Context(), src, dst) == nil {
		t.Fatal("silent eviction")
	}
	b := board(t, dst)
	if b.Cursor != 1 || len(b.Items) != inbox.Capacity {
		t.Fatal(b.Cursor)
	}
	r := b.Items[0]
	require(t, inbox.Update(dst, r.ID, r.Revision, "Resolve", "operator", "verified", time.Now()))
	require(t, inbox.Sync(t.Context(), src, dst))
	if b = board(t, dst); b.Cursor != 2 || b.Items[0].Target != "more" {
		t.Fatal(b.Cursor)
	}
}

func TestLegacyAndDuplicateFindings(t *testing.T) {
	src, dst, _ := setup(t)
	legacy := change("A", 1, "a", "b")
	legacy.Findings[0].Change = nil
	require(t, evidence.Save(src, legacy))
	require(t, inbox.Sync(t.Context(), src, dst))
	if b := board(t, dst); b.Gap == "" || b.Cursor != 1 || len(b.Items) != 0 {
		t.Fatal(b)
	}
	current := change("A", 2, "b", "c")
	current.Findings = append(current.Findings, current.Findings[0])
	require(t, evidence.Save(src, current))
	require(t, inbox.Sync(t.Context(), src, dst))
	if b := board(t, dst); len(b.Items) != 1 || b.Items[0].Count != 1 || b.Cursor != 2 {
		t.Fatal(b)
	}
}
