package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"winlock/internal/telemetry"
)

type caseStore struct {
	db      *sql.DB
	analyst string
}
type change struct {
	At                           time.Time
	Analyst, Owner, Status, Note string
}
type incident struct {
	ID, Device, Label, EventID string
	Fixture                    bool
	Summary                    *telemetry.Record
	Match                      *liveMatch
	History                    []change
}
type edit struct {
	ID, EventID, MatchID, Owner, Status, Note string
	Revision                                  int
}

func openCases(path, analyst string) (*caseStore, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if len(analyst) > 64 {
		return nil, errors.New("invalid analyst")
	}
	uri := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro&_pragma=busy_timeout(3000)"}
	if analyst != "" {
		f, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, 0600)
		if err != nil {
			return nil, err
		}
		f.Close()
		uri.RawQuery = "mode=rw&_pragma=busy_timeout(3000)&_txlock=immediate"
	}
	info, err := os.Lstat(abs)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("cases require a private regular file (0600)")
	}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if analyst != "" {
		_, err = db.Exec("CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY,changed INTEGER,closed INTEGER,payload BLOB)")
		if err != nil {
			db.Close()
			return nil, err
		}
	}
	store := &caseStore{db, analyst}
	if _, err = store.list(); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}
func (c *caseStore) list() ([]incident, error) {
	cutoff := time.Now().Add(-30 * 24 * time.Hour).Unix()
	if c.analyst != "" {
		if _, err := c.db.Exec("DELETE FROM incidents WHERE closed=1 AND changed<?", cutoff); err != nil {
			return nil, err
		}
	}
	rows, err := c.db.Query("SELECT payload FROM incidents WHERE closed=0 OR changed>=? ORDER BY changed DESC,id LIMIT 100", cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []incident
	for rows.Next() {
		var doc incident
		var data []byte
		if err = rows.Scan(&data); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(data, &doc); err != nil || len(doc.History) == 0 {
			return nil, errors.New("invalid case")
		}
		list = append(list, doc)
	}
	return list, rows.Err()
}
func digest(v any) string { b, _ := json.Marshal(v); return fmt.Sprintf("%x", sha256.Sum256(b)) }
func resolve(o overview, e edit) (incident, bool) {
	if e.MatchID != "" {
		for _, m := range o.Live {
			if m.ID == e.MatchID {
				return incident{ID: m.ID, Device: m.Device, Label: m.Label, EventID: m.EventID, Match: &m}, true
			}
		}
	} else {
		for _, d := range o.Devices {
			if !d.Revoked && d.Latest != nil && d.Latest.EventID == e.EventID && e.EventID != "" {
				return incident{ID: digest(d.Latest), Device: d.ID, Label: d.Label, EventID: e.EventID, Fixture: d.Fixture, Summary: d.Latest}, true
			}
		}
	}
	return incident{}, false
}
func (b bridge) writeCase(w http.ResponseWriter, r *http.Request) {
	c := b.cases
	if c == nil || c.analyst == "" || r.Header.Get("Origin") != "http://"+r.Host || r.Header.Get("Content-Type") != "application/json" {
		w.WriteHeader(403)
		return
	}
	var e edit
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&e) != nil || len(e.Note) > 1500 || len(e.Owner) > 64 || e.Revision < 0 || e.Revision >= 100 {
		w.WriteHeader(400)
		return
	}
	switch e.Status {
	case "Open", "Investigating", "Benign", "Confirmed":
	default:
		w.WriteHeader(400)
		return
	}
	var doc incident
	if e.Revision == 0 {
		var ok bool
		doc, ok = resolve(b.read(r.Context()), e)
		if !ok {
			w.WriteHeader(409)
			return
		}
	}
	tx, err := c.db.BeginTx(r.Context(), nil)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	defer tx.Rollback()
	if e.Revision > 0 {
		var data []byte
		if tx.QueryRow("SELECT payload FROM incidents WHERE id=?", e.ID).Scan(&data) != nil || json.Unmarshal(data, &doc) != nil || len(doc.History) != e.Revision {
			w.WriteHeader(409)
			return
		}
	} else {
		var count int
		if tx.QueryRow("SELECT count(*) FROM incidents").Scan(&count) != nil || count >= 100 {
			w.WriteHeader(507)
			return
		}
	}
	now := time.Now().UTC()
	doc.History = append(doc.History, change{now, c.analyst, strings.TrimSpace(e.Owner), e.Status, strings.TrimSpace(e.Note)})
	data, err := json.Marshal(doc)
	if err != nil {
		w.WriteHeader(500)
		return
	}
	query := "INSERT INTO incidents(changed,closed,payload,id) VALUES(?,?,?,?)"
	if e.Revision > 0 {
		query = "UPDATE incidents SET changed=?,closed=?,payload=? WHERE id=?"
	}
	if _, err = tx.Exec(query, now.Unix(), e.Status == "Benign" || e.Status == "Confirmed", data, doc.ID); err != nil {
		w.WriteHeader(409)
		return
	}
	if tx.Commit() != nil {
		w.WriteHeader(503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}
