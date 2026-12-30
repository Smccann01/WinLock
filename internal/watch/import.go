package watch

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"winlock/internal/inbox"
)

// Import freezes the retained timeline in an administrator-owned capture.
// The unique source mapping and journal entry commit with the case.
func Import(db *sql.DB, r inbox.Item, operator, note string, now time.Time) (int, error) {
	if !good(note, 500) || operator == "" || len(r.ID) != 32 || len(r.Timeline) == 0 || r.Rule != "FIM-01" {
		return 0, errors.New("invalid incident or note")
	}
	tx, e := db.Begin()
	if e != nil {
		return 0, e
	}
	defer tx.Rollback()
	var id int
	// Acquire the writer lock before allocating IDs across dashboard instances.
	if _, e = tx.Exec("UPDATE inbox_imports SET case_id=case_id WHERE source=?", r.ID); e != nil {
		return 0, e
	}
	e = tx.QueryRow("SELECT case_id FROM inbox_imports WHERE source=?", r.ID).Scan(&id)
	if e == nil {
		_, e = Evidence(tx, id)
		return id, e
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return 0, e
	}
	if e = tx.QueryRow("SELECT coalesce(max(id),0)+1 FROM incidents").Scan(&id); e != nil {
		return 0, e
	}
	g := Group{Name: "File changes"}
	for _, o := range r.Timeline {
		state := "Observed"
		if o.Partial {
			state = "Partial coverage"
		}
		g.Rows = append(g.Rows, Row{Name: fmt.Sprintf("#%d · %s", o.Sequence, o.At.UTC().Format(time.RFC3339)), Value: o.Before + " → " + o.After, State: state})
	}
	c := Capture{Mission: "File incident", At: r.Last, Groups: []Group{g}, Alerts: []string{r.Rule + " · " + r.Target, fmt.Sprintf("Source %s · %d of %d changes retained", r.ID, len(r.Timeline), r.Count)}}
	if r.Previous != "" {
		c.Alerts = append(c.Alerts, "Previous incident "+r.Previous)
	}
	if r.Partial {
		c.Alerts = append(c.Alerts, "Some changes occurred with incomplete coverage")
	}
	if a := r.Acknowledged; a != nil && r.Status == "Resolved" {
		c.Alerts = append(c.Alerts, "Acknowledged · "+a.Owner+" · "+a.At.UTC().Format(time.RFC3339)+" · "+a.Note)
	}
	if r.Note != "" {
		c.Alerts = append(c.Alerts, r.Status+" · "+r.Owner+" · "+r.Updated.UTC().Format(time.RFC3339)+" · "+r.Note)
	}
	raw, e := json.Marshal(c)
	if e != nil {
		return 0, e
	}
	entry := Entry{At: now.UTC().Format(time.RFC3339), Operator: operator, Action: fmt.Sprintf("Import %s into case #%d", r.ID, id), Note: note}
	item := Incident{ID: id, Title: "FIM-01 · " + r.ID[:12], Status: "Open", Hash: Digest(raw), History: []Entry{entry}}
	meta, _ := json.Marshal(item)
	j, _ := json.Marshal(entry)
	if _, e = tx.Exec("INSERT INTO incidents VALUES(?,?,?)", id, meta, raw); e != nil {
		return 0, e
	}
	if _, e = tx.Exec("INSERT INTO inbox_imports VALUES(?,?)", r.ID, id); e != nil {
		return 0, e
	}
	if _, e = tx.Exec("INSERT INTO journal(entry) VALUES(?)", j); e != nil {
		return 0, e
	}
	return id, tx.Commit()
}
func Imported(db *sql.DB) (map[string]int, error) {
	rows, e := db.Query("SELECT source,case_id FROM inbox_imports")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if e = rows.Scan(&id, &n); e != nil {
			return nil, e
		}
		out[id] = n
	}
	return out, rows.Err()
}
