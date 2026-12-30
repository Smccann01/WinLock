// Package watch compares local observations and stores incident evidence.
// No collector accepts a caller-provided path, query or command.
package watch

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	_ "modernc.org/sqlite"
	"slices"
	"strings"
	"time"
	"unicode"
)

type Policy struct {
	Interval, Failures int
	Identity, Startup  bool
}

func (p Policy) valid() bool {
	return (p.Interval == 0 || p.Interval == 5 || p.Interval == 15 || p.Interval == 60) && p.Failures >= 1 && p.Failures <= 100
}

type Row struct{ Name, Value, State string }
type Group struct {
	Name, Warning string
	Rows          []Row
}
type Change struct{ Source, Name, Before, After string }
type Capture struct {
	At       time.Time
	Mission  string
	Revision int
	Groups   []Group
	Changes  []Change
	Alerts   []string
}
type Config struct {
	Revision           int
	Policy             Policy
	Approved           map[string]map[string]string
	At, Operator, Note string
}
type Entry struct{ At, Operator, Action, Note string }
type Incident struct {
	ID                  int
	Title, Status, Hash string
	History             []Entry
}
type Board struct {
	Config Config
	Cases  []Incident
	Log    []Entry
}
type Request struct {
	Action, Note, Title, Token string
	ID, Revision               int
	Policy                     Policy
}
type Report struct {
	Incident Incident
	Capture  Capture
}

func Digest(b []byte) string  { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func Token(c *Capture) string { b, _ := json.Marshal(c); return Digest(b) }
func Sources(m string, p Policy) ([]string, error) {
	switch m {
	case "Full review":
		groups := []string{"Files", "Listeners", "Services"}
		if p.Startup {
			groups = append(groups, "Tasks", "Startup")
		}
		if p.Identity {
			groups = append(groups, "Sign-ins")
		}
		return groups, nil
	case "Exposure":
		return []string{"Files", "Listeners"}, nil
	case "Persistence":
		if p.Startup {
			return []string{"Services", "Tasks", "Startup"}, nil
		}
	case "Access":
		if p.Identity {
			return []string{"Sign-ins"}, nil
		}
	}
	return nil, errors.New("unknown or disabled investigation")
}
func baseline(g Group) (map[string]string, error) {
	if g.Warning != "" || g.Name == "Sign-ins" {
		return nil, errors.New("only complete inventory can be approved")
	}
	m := map[string]string{}
	for _, r := range g.Rows {
		if _, exists := m[r.Name]; exists || r.Name == "" || r.Value == "" {
			return nil, errors.New("invalid or duplicate inventory row")
		}
		m[r.Name] = r.Value
	}
	return m, nil
}
func Eligible(c *Capture) []string {
	var names []string
	for _, g := range c.Groups {
		if _, err := baseline(g); err == nil {
			names = append(names, g.Name)
		}
	}
	return names
}
func Compare(c *Capture, b Config) {
	c.Revision = b.Revision
	c.Alerts = nil
	c.Changes = nil
	for _, g := range c.Groups {
		if g.Warning != "" {
			c.Alerts = append(c.Alerts, g.Name+" · "+g.Warning)
			continue
		}
		if g.Name == "Sign-ins" {
			count := 0
			for _, r := range g.Rows {
				if r.State == "Failed" {
					count++
				}
			}
			if count >= b.Policy.Failures {
				c.Alerts = append(c.Alerts, fmt.Sprintf("%d failed sign-ins in the returned records", count))
			}
			continue
		}
		old, ok := b.Approved[g.Name]
		if !ok {
			continue
		}
		next, err := baseline(g)
		if err != nil {
			c.Alerts = append(c.Alerts, g.Name+" · "+err.Error())
			continue
		}
		for k, v := range next {
			if old[k] != v {
				c.Changes = append(c.Changes, Change{g.Name, k, old[k], v})
			}
		}
		for k, v := range old {
			if _, ok := next[k]; !ok {
				c.Changes = append(c.Changes, Change{g.Name, k, v, ""})
			}
		}
	}
	slices.SortFunc(c.Changes, func(a, b Change) int {
		if n := strings.Compare(a.Source, b.Source); n != 0 {
			return n
		}
		return strings.Compare(a.Name, b.Name)
	})
}

func Open(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`PRAGMA busy_timeout=3000;
 CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY, body BLOB);
 CREATE TABLE IF NOT EXISTS inbox_imports(source TEXT PRIMARY KEY,case_id INTEGER UNIQUE NOT NULL);
 CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, meta BLOB, capture BLOB);
 CREATE TABLE IF NOT EXISTS journal(id INTEGER PRIMARY KEY, entry BLOB);`)
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

type reader interface{ QueryRow(string, ...any) *sql.Row }

func Settings(db reader) (Config, error) {
	var cfg Config
	var raw []byte
	err := db.QueryRow("SELECT body FROM settings WHERE id=1").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Config{Policy: Policy{0, 5, true, true}, Approved: map[string]map[string]string{}}, nil
	}
	if err != nil {
		return cfg, err
	}
	if json.Unmarshal(raw, &cfg) != nil || !cfg.Policy.valid() || cfg.Approved == nil {
		return cfg, errors.New("damaged monitoring configuration")
	}
	return cfg, nil
}
func recent[T any](db *sql.DB, q string) ([]T, error) {
	rows, err := db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []T{}
	for rows.Next() {
		var b []byte
		var item T
		if err = rows.Scan(&b); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(b, &item); err != nil {
			return nil, err
		}
		list = append(list, item)
	}
	return list, rows.Err()
}
func Read(db *sql.DB) (b Board, err error) {
	if b.Config, err = Settings(db); err != nil {
		return
	}
	if b.Cases, err = recent[Incident](db, "SELECT meta FROM incidents ORDER BY id DESC"); err != nil {
		return
	}
	b.Log, err = recent[Entry](db, "SELECT entry FROM journal ORDER BY id DESC LIMIT 20")
	return
}
func Evidence(db reader, id int) (Report, error) {
	var out Report
	var meta, data []byte
	if err := db.QueryRow("SELECT meta,capture FROM incidents WHERE id=?", id).Scan(&meta, &data); err != nil {
		return out, err
	}
	if json.Unmarshal(meta, &out.Incident) != nil || out.Incident.ID != id || Digest(data) != out.Incident.Hash || json.Unmarshal(data, &out.Capture) != nil {
		return out, errors.New("incident integrity check failed")
	}
	return out, nil
}
func good(s string, max int) bool {
	return len(strings.TrimSpace(s)) >= 3 && len(s) <= max && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// A revision prevents an old dashboard from overwriting another operator's baseline.
func Apply(db *sql.DB, r Request, c *Capture, operator string, now time.Time) error {
	if !good(r.Note, 500) {
		return errors.New("enter a printable 3–500 byte note")
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cfg, err := Settings(tx)
	if err != nil {
		return err
	}
	if cfg.Revision != r.Revision {
		return errors.New("settings changed, reload the workspace")
	}
	at := now.UTC().Format(time.RFC3339)
	e := Entry{at, operator, r.Action, r.Note}
	if r.Action == "approve" || r.Action == "create" {
		if c == nil || c.Revision != cfg.Revision || Token(c) != r.Token {
			return errors.New("capture changed, run the investigation again")
		}
	}
	switch r.Action {
	case "approve", "policy":
		if r.Action == "approve" {
			if now.Before(c.At) || now.Sub(c.At) > 5*time.Minute || c.Mission != "Full review" {
				return errors.New("approval requires a full review within five minutes")
			}
			approved := Eligible(c)
			if len(approved) == 0 {
				return errors.New("no complete inventory sources")
			}
			e.Action += " " + strings.Join(approved, ", ")
			expected, _ := Sources(c.Mission, cfg.Policy)
			if len(c.Groups) != len(expected) {
				return errors.New("incomplete inventory")
			}
			for i, g := range c.Groups {
				if g.Name != expected[i] {
					return errors.New("unexpected source")
				}
				if !slices.Contains(approved, g.Name) {
					continue
				}
				m, err := baseline(g)
				if err != nil {
					return err
				}
				cfg.Approved[g.Name] = m
			}
			cfg.At, cfg.Operator, cfg.Note = at, operator, r.Note
		} else {
			if !r.Policy.valid() {
				return errors.New("invalid monitoring settings")
			}
			cfg.Policy = r.Policy
			e.Note += fmt.Sprintf(" · interval %d min, failures %d, identity %t, startup %t", r.Policy.Interval, r.Policy.Failures, r.Policy.Identity, r.Policy.Startup)
		}
		cfg.Revision++
		b, _ := json.Marshal(cfg)
		if _, err = tx.Exec("INSERT OR REPLACE INTO settings VALUES(1,?)", b); err != nil {
			return err
		}
	case "create", "note", "close", "reopen":
		var incident Incident
		if r.Action == "create" {
			if !good(r.Title, 100) {
				return errors.New("enter a case title of 3–100 bytes")
			}
			var id int
			if err = tx.QueryRow("SELECT coalesce(max(id),0)+1 FROM incidents").Scan(&id); err != nil {
				return err
			}
			data, _ := json.Marshal(c)
			incident = Incident{ID: id, Title: r.Title, Status: "Open", Hash: Digest(data)}
			if _, err = tx.Exec("INSERT INTO incidents(id,capture) VALUES(?,?)", id, data); err != nil {
				return err
			}
		} else {
			report, err := Evidence(tx, r.ID)
			if err != nil {
				return err
			}
			incident = report.Incident
			if r.Action == "reopen" {
				if incident.Status != "Closed" {
					return errors.New("case is already open")
				}
				incident.Status = "Open"
			} else if incident.Status != "Open" {
				return errors.New("reopen the case first")
			} else if r.Action == "close" {
				incident.Status = "Closed"
			}
		}
		e.Action = fmt.Sprintf("%s #%d", r.Action, incident.ID)
		incident.History = append(incident.History, e)
		meta, _ := json.Marshal(incident)
		if _, err = tx.Exec("UPDATE incidents SET meta=? WHERE id=?", meta, incident.ID); err != nil {
			return err
		}
	default:
		return errors.New("unsupported action")
	}
	b, _ := json.Marshal(e)
	if _, err = tx.Exec("INSERT INTO journal(entry) VALUES(?)", b); err != nil {
		return err
	}
	return tx.Commit()
}
