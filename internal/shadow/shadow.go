// Package shadow records observational decisions. No enforcement is exposed here.
package shadow

import (
	"database/sql"
	"errors"
	_ "modernc.org/sqlite"
	"path/filepath"
	"time"
)

type Session struct {
	ID, Owner, State, Scope, Application, Destination, Detail string
	Start, Deadline, Heartbeat                                int64
}
type Event struct {
	ID, At                  int64
	Eligible                bool
	Reason, Label, Reviewer string
}
type Report struct {
	Runs                                                     []Session
	Selected                                                 string
	Events                                                   []Event
	Total, Abstained, Benign, Threat, FalsePositives, Misses int
}

func Open(root string) (*sql.DB, error) {
	db, e := sql.Open("sqlite", filepath.Join(root, "secrets", "shadow.db")+"?_pragma=busy_timeout(3000)&_txlock=immediate")
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	_, e = db.Exec(`CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY,owner TEXT,state TEXT,scope TEXT,app TEXT,dest TEXT,detail TEXT,start INTEGER,deadline INTEGER,heartbeat INTEGER);
 CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,run TEXT,at INTEGER,eligible INTEGER,reason TEXT,label TEXT DEFAULT '', reviewer TEXT DEFAULT '', reviewed INTEGER);
 CREATE INDEX IF NOT EXISTS by_run ON events(run,id);`)
	if e != nil {
		db.Close()
		return nil, e
	}
	return db, nil
}
func Begin(db *sql.DB, s Session) error {
	r, e := db.Exec(`INSERT INTO runs SELECT ?,?,'Running',?,?,?,'',?,?,? WHERE NOT EXISTS (SELECT 1 FROM runs WHERE state IN ('Running','Stopping') AND deadline>?)`, s.ID, s.Owner, s.Scope, s.Application, s.Destination, s.Start, s.Deadline, s.Start, s.Start)
	return changed(r, e)
}
func changed(r sql.Result, e error) error {
	if e != nil {
		return e
	}
	n, e := r.RowsAffected()
	if e == nil && n != 1 {
		return errors.New("session or label changed. Refresh before continuing")
	}
	return e
}
func Stop(db *sql.DB, id, owner string) error {
	return changed(db.Exec("UPDATE runs SET state='Stopping',detail=? WHERE id=? AND state='Running'", "Requested by "+owner, id))
}
func Finish(db *sql.DB, id, state, detail string) error {
	return changed(db.Exec("UPDATE runs SET state=?,detail=trim(detail||' '||?) WHERE id=? AND state IN ('Running','Stopping')", state, detail, id))
}

// Record only changes. A stop that won the write lock prevents another event.
func Observe(db *sql.DB, id string, now int64, eligible bool, reason string) (bool, error) {
	tx, e := db.Begin()
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	r, e := tx.Exec("UPDATE runs SET heartbeat=? WHERE id=? AND state='Running' AND deadline>?", now, id, now)
	if e != nil {
		return false, e
	}
	n, e := r.RowsAffected()
	if e != nil || n == 0 {
		return false, e
	}
	_, e = tx.Exec(`INSERT INTO events(run,at,eligible,reason) SELECT ?,?,?,? WHERE NOT EXISTS
 (SELECT 1 FROM (SELECT eligible,reason FROM events WHERE run=? ORDER BY id DESC LIMIT 1) WHERE eligible=? AND reason=?)`, id, now, eligible, reason, id, eligible, reason)
	if e != nil {
		return false, e
	}
	return true, tx.Commit()
}
func Label(db *sql.DB, id string, event int64, prior, next, reviewer string) error {
	if reviewer == "" || (next != "Threat" && next != "Benign" && next != "") {
		return errors.New("invalid review")
	}
	return changed(db.Exec("UPDATE events SET label=?, reviewer=?, reviewed=? WHERE run=? AND id=? AND label=?", next, reviewer, time.Now().UnixMilli(), id, event, prior))
}
func Read(db *sql.DB, id string, offset int, now time.Time) (v Report, err error) {
	if offset < 0 {
		return v, errors.New("invalid page")
	}
	tx, e := db.Begin()
	if e != nil {
		return v, e
	}
	defer tx.Rollback()
	rows, e := tx.Query("SELECT * FROM runs ORDER BY start DESC,rowid DESC LIMIT 30")
	if e != nil {
		return v, e
	}
	defer rows.Close()
	for rows.Next() {
		var s Session
		if e = rows.Scan(&s.ID, &s.Owner, &s.State, &s.Scope, &s.Application, &s.Destination, &s.Detail, &s.Start, &s.Deadline, &s.Heartbeat); e != nil {
			return v, e
		}
		if s.State == "Running" || s.State == "Stopping" {
			if now.UnixMilli() >= s.Deadline || now.UnixMilli()-s.Heartbeat > 15000 || now.UnixMilli() < s.Heartbeat {
				s.State = "Unconfirmed"
			}
		}
		v.Runs = append(v.Runs, s)
		if id == "" || s.ID == id {
			v.Selected = s.ID
			id = s.ID
		}
	}
	if e = rows.Err(); e != nil {
		return v, e
	}
	if v.Selected == "" {
		if id != "" {
			return v, errors.New("session unavailable")
		}
		return v, nil
	}
	e = tx.QueryRow(`SELECT count(*),count(*) FILTER(WHERE eligible=0),count(*) FILTER(WHERE label='Benign'),count(*) FILTER(WHERE label='Threat'),count(*) FILTER(WHERE eligible=1 AND label='Benign'),count(*) FILTER(WHERE eligible=0 AND label='Threat') FROM events WHERE run=?`, id).Scan(&v.Total, &v.Abstained, &v.Benign, &v.Threat, &v.FalsePositives, &v.Misses)
	if e != nil {
		return v, e
	}
	rows, e = tx.Query("SELECT id,at,eligible,reason,label,reviewer FROM events WHERE run=? ORDER BY id DESC LIMIT 20 OFFSET ?", id, offset)
	if e != nil {
		return v, e
	}
	defer rows.Close()
	for rows.Next() {
		var r Event
		if e = rows.Scan(&r.ID, &r.At, &r.Eligible, &r.Reason, &r.Label, &r.Reviewer); e != nil {
			return v, e
		}
		v.Events = append(v.Events, r)
	}
	return v, rows.Err()
}
