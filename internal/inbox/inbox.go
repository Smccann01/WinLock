// Package inbox turns committed file changes into durable local incidents.
// The service owns this database. No hosted credentials or response actions.
package inbox

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"winlock/internal/evidence"
)

const Capacity = 256
const TimelineLimit = 32

type Occurrence struct {
	Sequence      int64
	At            time.Time
	Before, After string
	Partial       bool
}
type Acknowledgment struct {
	Owner, Note string
	At          time.Time
}
type Item struct {
	Acknowledged                                    *Acknowledgment `json:",omitempty"`
	ID, Previous, Rule, Target, Status, Owner, Note string
	First, Last, Updated                            time.Time
	Count, Revision                                 int
	Partial                                         bool
	Timeline                                        []Occurrence
}
type Board struct {
	Items    []Item
	Cursor   int64
	Gap      string
	Capacity int
}

func Path(root string) string { return filepath.Join(root, "data", "incidents.db") }

func Open(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`PRAGMA busy_timeout=1000;
 CREATE TABLE IF NOT EXISTS checkpoint(id INTEGER PRIMARY KEY CHECK(id=1),origin TEXT NOT NULL,seq INTEGER NOT NULL,gap TEXT NOT NULL);
 INSERT OR IGNORE INTO checkpoint VALUES(1,lower(hex(randomblob(16))),0,'');
 CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY,target TEXT NOT NULL,sequence INTEGER NOT NULL,resolved INTEGER NOT NULL,body BLOB NOT NULL,digest BLOB NOT NULL);
 CREATE UNIQUE INDEX IF NOT EXISTS active_file ON files(target) WHERE resolved=0;`)
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}
func decode(b, d []byte) (Item, error) {
	var r Item
	if len(d) != 32 || sha256.Sum256(b) != [32]byte(d) || json.Unmarshal(b, &r) != nil || len(r.Timeline) == 0 || len(r.Timeline) > TimelineLimit || r.ID == "" || r.Rule != "FIM-01" {
		return Item{}, errors.New("invalid incident record")
	}
	return r, nil
}

type scanner interface{ Scan(...any) error }

func scan(row scanner) (Item, error) {
	var b, d []byte
	if err := row.Scan(&b, &d); err != nil {
		return Item{}, err
	}
	return decode(b, d)
}
func save(tx *sql.Tx, r Item) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	d := sha256.Sum256(b)
	_, err = tx.Exec(`INSERT INTO files VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET sequence=excluded.sequence,resolved=excluded.resolved,body=excluded.body,digest=excluded.digest`, r.ID, strings.ToLower(r.Target), r.Timeline[len(r.Timeline)-1].Sequence, r.Status == "Resolved", b, d[:])
	return err
}
func appendChange(tx *sql.Tx, origin string, s evidence.Sample, c evidence.FileChange) error {
	key := strings.ToLower(c.Path)
	if key == "" || c.Before == "" || c.After == "" || c.Before == c.After || s.Files[c.Path] != c.After {
		return errors.New("inconsistent file change")
	}
	r, err := scan(tx.QueryRow("SELECT body,digest FROM files WHERE target=? ORDER BY sequence DESC LIMIT 1", key))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if r.ID == "" || r.Status == "Resolved" {
		var count int
		if err = tx.QueryRow("SELECT count(*) FROM files").Scan(&count); err != nil {
			return err
		}
		if count >= Capacity {
			res, err := tx.Exec("DELETE FROM files WHERE id=(SELECT id FROM files WHERE resolved=1 ORDER BY sequence,id LIMIT 1)")
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errors.New("incident inbox full. Preserve and resolve reviewed incidents to resume ingestion")
			}
		}
		id := sha256.Sum256([]byte(fmt.Sprintf("%s/%d/FIM-01/%s", origin, s.Sequence, key)))
		r = Item{ID: fmt.Sprintf("%x", id[:16]), Rule: "FIM-01", Target: c.Path, First: s.At, Previous: r.ID, Status: "Open"}
	}
	if len(r.Timeline) > 0 && r.Timeline[len(r.Timeline)-1].Sequence == s.Sequence {
		return nil
	}
	r.Last = s.At
	r.Count++
	r.Revision++
	partial := len(s.Issues) > 0
	r.Partial = r.Partial || partial
	if len(r.Timeline) == TimelineLimit {
		r.Timeline = append(r.Timeline[:1], r.Timeline[2:]...)
	}
	r.Timeline = append(r.Timeline, Occurrence{s.Sequence, s.At, c.Before, c.After, partial})
	return save(tx, r)
}

// A short transaction per sample keeps a failed queue write from rolling back
// observation or advancing the cursor. Subsequent calls retry in sequence.
func Sync(ctx context.Context, src, dst *sql.DB) error {
	var cursor, maxID int64
	if err := dst.QueryRowContext(ctx, "SELECT seq FROM checkpoint").Scan(&cursor); err != nil {
		return err
	}
	if err := src.QueryRowContext(ctx, "SELECT coalesce(max(id),0) FROM samples").Scan(&maxID); err != nil {
		return err
	}
	if maxID < cursor {
		return errors.New("sample history behind incident cursor. Verify restored databases")
	}
	for cursor < maxID {
		if err := ctx.Err(); err != nil {
			return err
		}
		var id int64
		var b, d []byte
		err := src.QueryRowContext(ctx, "SELECT id,payload,digest FROM samples WHERE id>? ORDER BY id LIMIT 1", cursor).Scan(&id, &b, &d)
		if err != nil {
			return err
		}
		var s evidence.Sample
		if len(d) != 32 || sha256.Sum256(b) != [32]byte(d) || json.Unmarshal(b, &s) != nil || s.Sequence != id || s.At.IsZero() {
			return fmt.Errorf("cannot verify incident input sample %d", id)
		}
		if err = commit(ctx, dst, s); err != nil {
			return err
		}
		cursor = id
	}
	return nil
}
func commit(ctx context.Context, db *sql.DB, s evidence.Sample) error {
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var origin, gap string
	var seq int64
	if e = tx.QueryRow("UPDATE checkpoint SET seq=seq WHERE id=1 RETURNING origin,seq,gap").Scan(&origin, &seq, &gap); e != nil {
		return e
	}
	if s.Sequence <= seq {
		return nil
	}
	if s.Sequence > seq+1 {
		gap = fmt.Sprintf("Last missing sample range %d–%d", seq+1, s.Sequence-1)
	}
	for _, f := range s.Findings {
		if f.Rule != "FIM-01" {
			continue
		}
		if f.Change == nil {
			if gap == "" {
				gap = fmt.Sprintf("Legacy file finding without structured evidence at sample %d", s.Sequence)
			}
			continue
		}
		if e = appendChange(tx, origin, s, *f.Change); e != nil {
			return e
		}
	}
	if _, e = tx.Exec("UPDATE checkpoint SET seq=?,gap=? WHERE id=1", s.Sequence, gap); e != nil {
		return e
	}
	return tx.Commit()
}

func List(db *sql.DB) (Board, error) {
	b := Board{Capacity: Capacity, Items: []Item{}}
	tx, e := db.Begin()
	if e != nil {
		return b, e
	}
	defer tx.Rollback()
	if e = tx.QueryRow("SELECT seq,gap FROM checkpoint").Scan(&b.Cursor, &b.Gap); e != nil {
		return b, e
	}
	rows, e := tx.Query("SELECT body,digest FROM files ORDER BY resolved,sequence DESC,id")
	if e != nil {
		return b, e
	}
	defer rows.Close()
	for rows.Next() {
		r, e := scan(rows)
		if e != nil {
			return Board{}, e
		}
		b.Items = append(b.Items, r)
	}
	return b, rows.Err()
}

func Get(db *sql.DB, id string, revision int) (Item, error) {
	r, e := scan(db.QueryRow("SELECT body,digest FROM files WHERE id=?", id))
	if e == nil && r.Revision != revision {
		e = errors.New("incident changed. Reload before continuing")
	}
	return r, e
}

func Update(db *sql.DB, id string, revision int, action, owner, note string, now time.Time) error {
	note = strings.TrimSpace(note)
	if len(note) < 3 || len(note) > 500 || strings.IndexFunc(note, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 || owner == "" {
		return errors.New("enter a printable note of 3–500 bytes")
	}
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	r, e := scan(tx.QueryRow("UPDATE files SET sequence=sequence WHERE id=? RETURNING body,digest", id))
	if e != nil {
		return e
	}
	if r.Revision != revision || r.Status == "Resolved" {
		return errors.New("incident changed. Reload before continuing")
	}
	switch action {
	case "Acknowledge":
		if r.Status != "Open" {
			return errors.New("already acknowledged")
		}
		r.Status = "Acknowledged"
		r.Acknowledged = &Acknowledgment{owner, note, now.UTC()}
	case "Resolve":
		r.Status = "Resolved"
	default:
		return errors.New("invalid incident action")
	}
	r.Owner = owner
	r.Note = note
	r.Updated = now.UTC()
	r.Revision++
	if e = save(tx, r); e != nil {
		return e
	}
	return tx.Commit()
}

// Refresh isolates a faulty inbox from the normal sample write path.
func Refresh(parent context.Context, src *sql.DB, root string, v *evidence.View) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	db, e := Open(Path(root))
	if e == nil {
		defer db.Close()
		e = Sync(ctx, src, db)
		var gap string
		err := db.QueryRow("SELECT gap,(SELECT count(*) FROM files WHERE resolved=0) FROM checkpoint").Scan(&gap, &v.ActiveIncidents)
		v.InboxWarning = gap
		e = errors.Join(e, err)
	}
	if e != nil {
		v.InboxWarning = "Incident capture delayed. " + e.Error()
	}
}
