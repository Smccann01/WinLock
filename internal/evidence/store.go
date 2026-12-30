package evidence

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

const Pipe = `\\.\pipe\WinLock.Observe.v1`

type Process struct {
	PID, Parent uint32
	Name        string
}
type Event struct {
	Time                  time.Time
	Source, Detail, Level string
}
type Activity struct {
	Security, Directory, Bookmark string
	Dropped, Gaps                 int
	Events                        []Event
}
type Pilot struct {
	Build                                      string
	WorkingBytes, DiskBytes, IntervalMS, CPUMS int64
	Dropped, Gaps                              int
}
type Sample struct {
	MatchedOwners    []PeerLink           `json:",omitempty"`
	Logons           []LogonFailure       `json:",omitempty"`
	MatchExpiry      map[string]time.Time `json:"-"` // transient, retain deadlines for attributed peers only
	Images           map[uint32]Image     `json:",omitempty"`
	PeerLinks        []PeerLink           `json:",omitempty"`
	Reviews          []Decision           `json:",omitempty"`
	SecurityRead     string               `json:",omitempty"`
	Decisions        *DecisionLog         `json:",omitempty"`
	Alerts           *AlertLog            `json:",omitempty"`
	Pilot            *Pilot               `json:",omitempty"`
	Activity         Activity
	Started          map[uint32]time.Time `json:",omitempty"`
	ReviewedBans     []string
	ReviewedUntil    map[string]time.Time `json:",omitempty"`
	Sequence         int64
	FeedSource       string
	FailedAt         []time.Time
	Network          []Connection
	Files, Drivers   map[string]string
	Findings         []Finding
	Baseline         Baseline
	SecurityCursor   string
	FeedSize         int
	At               time.Time
	Host, OS, Cursor string
	Processes        []Process
	Events           []Event
	Issues           []string
}
type View struct {
	Launch          string `json:",omitempty"`
	InboxWarning    string `json:",omitempty"`
	ActiveIncidents int    `json:",omitempty"`
	Pending         Activity
	Forwarding      string
	Latest          Sample
	Timeline        []Event
	Count           int
}

func Open(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS samples(id INTEGER PRIMARY KEY, payload BLOB NOT NULL, digest BLOB NOT NULL)`)
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func Save(db *sql.DB, s Sample) error { return SaveWith(db, s, nil) }

// SaveWith commits a sample and its optional forwarding record atomically.
func SaveWith(db *sql.DB, s Sample, enqueue func(*sql.Tx, Sample) error) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = tx.QueryRow("SELECT coalesce(max(id),0)+1 FROM samples").Scan(&s.Sequence); err != nil {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	if enqueue != nil {
		if err = enqueue(tx, s); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("INSERT INTO samples(payload,digest) VALUES(?,?)", b, sum[:]); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM samples WHERE id <= (SELECT max(id) FROM samples)-1440"); err != nil {
		return err
	}
	return tx.Commit()
}

func Read(db *sql.DB) (View, error) {
	var v View
	rows, err := db.Query("SELECT id,payload,digest FROM samples ORDER BY id DESC")
	if err != nil {
		return v, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var b, d []byte
		if err := rows.Scan(&id, &b, &d); err != nil {
			return View{}, err
		}
		if len(d) != 32 || sha256.Sum256(b) != [32]byte(d) {
			return View{}, fmt.Errorf("checksum mismatch in sample %d", id)
		}
		var s Sample
		if err := json.Unmarshal(b, &s); err != nil {
			return View{}, err
		}
		if v.Count == 0 {
			v.Latest = s
		}
		v.Count++
		for _, e := range s.Events {
			if len(v.Timeline) >= 200 {
				break
			}
			v.Timeline = append(v.Timeline, e)
		}
		if len(v.Timeline) >= 200 {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return View{}, err
	}
	if v.Count == 0 {
		return v, sql.ErrNoRows
	}
	return v, nil
}

func Changes(prev, next []Process, at time.Time) []Event {
	index := make(map[uint32]Process)
	for _, p := range prev {
		index[p.PID] = p
	}
	var events []Event
	for _, p := range next {
		if old, ok := index[p.PID]; !ok || old != p {
			events = append(events, Event{at, "Process", fmt.Sprintf("First seen in sample · %s (PID %d, parent %d)", p.Name, p.PID, p.Parent), "Info"})
		}
	}
	return events
}

func ValidatePolicy(b []byte) error {
	var p map[string]any
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	if len(p) != 2 || p["version"] != float64(1) || p["mode"] != "OBSERVE" {
		return errors.New("expected policy version 1 and mode OBSERVE only")
	}
	return nil
}
