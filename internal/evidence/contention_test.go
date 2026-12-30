package evidence

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestConcurrentControllerRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observe.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = Save(db, Sample{At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	reader, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	tx, err := reader.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var n int
	if err = tx.QueryRow("SELECT count(*) FROM samples").Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	done := make(chan error, 1)
	go func() { done <- Save(db, Sample{At: time.Now()}) }()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal("sample lost during controller read", err)
		}
	case <-time.After(180 * time.Millisecond):
		if err = tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err = <-done; err != nil {
			t.Fatal("commit after reader closed", err)
		}
	}
	v, err := Read(db)
	if err != nil || v.Latest.Sequence != 2 {
		t.Fatal(v.Latest.Sequence, err)
	}
}

// A reader that outlasts busy_timeout can block COMMIT after both inserts.
// The writer must remain usable and the next save must not skip a sequence.
func TestReadLockBeyondTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("holds a reader past the five-second busy timeout")
	}
	path := filepath.Join(t.TempDir(), "observe.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = Save(db, Sample{At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("CREATE TABLE pending(seq INTEGER PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	reader, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	tx, err := reader.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var n int
	if err = tx.QueryRow("SELECT count(*) FROM samples").Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if err = db.QueryRow("PRAGMA busy_timeout").Scan(&n); err != nil || n != 5000 {
		t.Fatal("writer busy timeout", n, err)
	}
	var inserted bool
	save := func() error {
		return SaveWith(db, Sample{At: time.Now()}, func(w *sql.Tx, s Sample) error {
			_, e := w.Exec("INSERT INTO pending VALUES(?)", s.Sequence)
			inserted = e == nil
			return e
		})
	}
	start := time.Now()
	err = save()
	// The busy handler counts sleep attempts. Wall time can differ under
	// instrumentation. Assert the actual SQLite result and lock duration separately.
	var dbError interface{ Code() int }
	if !inserted || !errors.As(err, &dbError) || dbError.Code() != 5 {
		t.Fatalf("expected SQLITE_BUSY after staging the insert, got %v after %v", err, time.Since(start))
	}
	time.Sleep(time.Until(start.Add(5100 * time.Millisecond)))
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRow("SELECT count(*) FROM pending").Scan(&n); err != nil || n != 0 {
		t.Fatal("partial forwarding record", n, err)
	}
	if err = save(); err != nil {
		t.Fatal("retry", err)
	}
	v, err := Read(db)
	if err != nil || v.Count != 2 || v.Latest.Sequence != 2 {
		t.Fatal(v.Count, v.Latest.Sequence, err)
	}
	if err = db.QueryRow("SELECT seq FROM pending").Scan(&n); err != nil || n != 2 {
		t.Fatal(n, err)
	}
}
