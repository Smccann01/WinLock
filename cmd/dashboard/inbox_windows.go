package main

import (
	"database/sql"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"time"
	"winlock/internal/inbox"
	"winlock/internal/watch"
)

type IncidentBoard struct {
	Queue inbox.Board
	Cases map[string]int
}

func installedQueue() (*sql.DB, error) {
	root, e := managedRoot()
	if e != nil {
		return nil, e
	}
	path := inbox.Path(root)
	if _, e = os.Stat(path); e != nil {
		return nil, errors.New("incident database unavailable. Check the installed agent and its first sample")
	}
	return inbox.Open(path)
}
func (a *Admin) Incidents() (IncidentBoard, error) {
	var board IncidentBoard
	db, e := installedQueue()
	if e != nil {
		return board, e
	}
	defer db.Close()
	board.Queue, e = inbox.List(db)
	if e != nil {
		return board, e
	}
	cases, e := workspace()
	if e != nil {
		return board, e
	}
	defer cases.Close()
	board.Cases, e = watch.Imported(cases)
	return board, e
}
func (a *Admin) Triage(id string, revision int, action, note string) (string, error) {
	if !a.busy.TryLock() {
		return "", errors.New("finish the current action first")
	}
	defer a.busy.Unlock()
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return "", e
	}
	operator := user.User.Sid.String()
	db, e := installedQueue()
	if e != nil {
		return "", e
	}
	defer db.Close()
	if action == "Import" {
		r, e := inbox.Get(db, id, revision)
		if e != nil {
			return "", e
		}
		cases, e := workspace()
		if e != nil {
			return "", e
		}
		defer cases.Close()
		n, e := watch.Import(cases, r, operator, note, time.Now())
		if e != nil {
			return "", e
		}
		return fmt.Sprintf("Evidence saved in case #%d. Open Investigate → Cases to verify it.", n), nil
	}
	if e = inbox.Update(db, id, revision, action, operator, note, time.Now()); e != nil {
		return "", e
	}
	return "Incident updated. Monitoring and approved baselines are unchanged.", nil
}
