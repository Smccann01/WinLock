package operations

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"time"
)

// There is no external effect to roll back. A simulation and its receipt
// become visible in one transaction. A lease is never replayed on restart.
type Safety struct {
	Paused     bool
	Generation int64
	Active     string
	Until      time.Time
	Events     []SafetyEvent
}
type SafetyEvent struct {
	Action, Operator, Proposal string
	At                         time.Time
}

func ledger(ctx context.Context, root string) (*sql.DB, error) {
	db, e := sql.Open("sqlite", filepath.Join(root, "releases", "protect.db"))
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	_, e = db.ExecContext(ctx, `PRAGMA busy_timeout=2000;
 CREATE TABLE IF NOT EXISTS receipts(id TEXT NOT NULL,step INTEGER NOT NULL, body BLOB NOT NULL, PRIMARY KEY(id,step));
 CREATE TABLE IF NOT EXISTS safety(id INTEGER PRIMARY KEY CHECK(id=1),paused INTEGER NOT NULL CHECK(paused IN(0,1)),generation INTEGER NOT NULL,active TEXT NOT NULL,until_s INTEGER NOT NULL);
 INSERT OR IGNORE INTO safety VALUES(1,0,0,'',0);
 CREATE TABLE IF NOT EXISTS safety_events(action TEXT NOT NULL,operator TEXT NOT NULL,proposal TEXT NOT NULL,at_s INTEGER NOT NULL);`)
	if e != nil {
		db.Close()
		return nil, e
	}
	return db, nil
}
func state(tx *sql.Tx) (Safety, error) {
	var s Safety
	var until int64
	e := tx.QueryRow("SELECT paused,generation,active,until_s FROM safety WHERE id=1").Scan(&s.Paused, &s.Generation, &s.Active, &until)
	if e != nil {
		return s, e
	}
	if until != 0 {
		s.Until = time.Unix(0, until).UTC()
	}
	if (s.Active == "") != (until == 0) || s.Generation < 0 {
		return s, errors.New("inconsistent simulation state")
	}
	return s, nil
}
func transition(tx *sql.Tx, s *Safety, action, operator, proposal string, now time.Time) error {
	var until int64
	if s.Active != "" {
		until = s.Until.UnixNano()
	}
	s.Generation++
	if _, err := tx.Exec("UPDATE safety SET paused=?,generation=?,active=?,until_s=? WHERE id=1", s.Paused, s.Generation, s.Active, until); err != nil {
		return err
	}
	_, err := tx.Exec("INSERT INTO safety_events VALUES(?,?,?,?)", action, operator, proposal, now.UnixNano())
	return err
}
func reconcile(tx *sql.Tx, s *Safety, now time.Time, startup bool) error {
	if s.Active == "" {
		return nil
	}
	action := ""
	switch {
	case !now.Before(s.Until):
		action = "Simulation expired"
	case now.Before(s.Until.Add(-time.Minute)):
		action = "Clock changed · released and paused"
		s.Paused = true
	case startup:
		action = "Dashboard restarted · simulation released"
	default:
		return nil
	}
	id := s.Active
	s.Active = ""
	s.Until = time.Time{}
	return transition(tx, s, action, "WinLock", id, now)
}

// Recovery remains usable when observation history is damaged or unavailable.
func Recovery(root string, now time.Time, action, operator string, generation int64) (Safety, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var s Safety
	db, e := ledger(ctx, root)
	if e != nil {
		return s, e
	}
	defer db.Close()
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return s, e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("UPDATE safety SET paused=paused WHERE id=1"); e != nil {
		return s, e
	}
	s, e = state(tx)
	if e != nil {
		return s, e
	}
	if e = reconcile(tx, &s, now, action == "Startup"); e != nil {
		return s, e
	}
	if action != "Status" && action != "Startup" {
		if generation != s.Generation || operator == "" {
			return s, errors.New("simulation state changed. Reload Protect")
		}
		id := s.Active
		switch action {
		case "Pause":
			if s.Paused {
				return s, errors.New("already paused")
			}
			s.Paused = true
		case "Resume":
			if !s.Paused {
				return s, errors.New("already resumed")
			}
			s.Paused = false
		case "Release":
			if id == "" {
				return s, errors.New("no active simulation")
			}
			s.Active = ""
			s.Until = time.Time{}
		default:
			return s, errors.New("unsupported simulation control")
		}
		if e = transition(tx, &s, action, operator, id, now); e != nil {
			return s, e
		}
	}
	rows, e := tx.Query("SELECT action,operator,proposal,at_s FROM safety_events ORDER BY rowid DESC LIMIT 30")
	if e != nil {
		return s, e
	}
	defer rows.Close()
	for rows.Next() {
		var r SafetyEvent
		var when int64
		if e = rows.Scan(&r.Action, &r.Operator, &r.Proposal, &when); e != nil {
			return s, e
		}
		r.At = time.Unix(0, when).UTC()
		s.Events = append(s.Events, r)
	}
	if e = rows.Err(); e != nil {
		return s, e
	}
	return s, tx.Commit()
}
func startSimulation(tx *sql.Tx, s *Safety, id, owner string, now time.Time) error {
	if s.Paused || s.Active != "" {
		return errors.New("simulations paused or already active")
	}
	s.Active = id
	s.Until = now.Add(time.Minute)
	return transition(tx, s, "Simulation started", owner, id, now)
}
