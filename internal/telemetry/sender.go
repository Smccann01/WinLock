package telemetry

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"
	"winlock/internal/evidence"
)

type Sender struct {
	db      *sql.DB
	id      Identity
	http    *http.Client
	wake    chan struct{}
	failure atomic.Bool
}

func NewSender(db *sql.DB, id Identity) (*Sender, error) {
	client, err := client(id)
	if err != nil {
		return nil, err
	}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS outbox(device TEXT,seq INTEGER,created INTEGER,payload BLOB,PRIMARY KEY(device,seq));
 CREATE TABLE IF NOT EXISTS delivery(device TEXT PRIMARY KEY,next INTEGER,lostFrom INTEGER DEFAULT 0,lostThrough INTEGER DEFAULT 0);
 CREATE TABLE IF NOT EXISTS evictions(device TEXT,first INTEGER,last INTEGER,PRIMARY KEY(device,first))`)
	if err != nil {
		return nil, err
	}
	return &Sender{db: db, id: id, http: client, wake: make(chan struct{}, 1)}, nil
}

const queueLimit = 128 << 20

func (s *Sender) Enqueue(tx *sql.Tx, sample evidence.Sample) error {
	id := s.id.ID
	if err := tx.QueryRow("INSERT INTO delivery(device,next) VALUES(?,1) ON CONFLICT(device) DO UPDATE SET next=next+1 RETURNING next", id).Scan(&sample.Sequence); err != nil {
		return err
	}
	r := summarize(s.id, sample)
	now := time.Now()
	if _, err := tx.Exec("INSERT INTO outbox VALUES(?,?,?,?)", id, r.Sequence, now.Unix(), encode(r)); err != nil {
		return err
	}
	return prune(tx, id, now, queueLimit)
}

func prune(tx *sql.Tx, id string, now time.Time, limit int64) error {
	var first, last int64
	err := tx.QueryRow(`SELECT coalesce(min(seq),0),coalesce(max(seq),0) FROM
 (SELECT seq,created,sum(length(payload)) OVER(ORDER BY seq DESC) AS total FROM outbox WHERE device=?)
 WHERE created<=? OR total>?`, id, now.Add(-24*time.Hour).Unix(), limit).Scan(&first, &last)
	if err != nil || last == 0 {
		return err
	}
	// Always evict a complete prefix, including on wall clock adjustments.
	if err = tx.QueryRow("SELECT min(seq) FROM outbox WHERE device=?", id).Scan(&first); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO evictions VALUES(?,?,?)", id, first, last); err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE delivery SET lostFrom=CASE WHEN lostThrough>0 AND lostThrough+1=? THEN lostFrom ELSE ? END,lostThrough=? WHERE device=?", first, first, last, id); err != nil {
		return err
	}
	_, err = tx.Exec("DELETE FROM outbox WHERE device=? AND seq<=?", id, last)
	return err
}

func (s *Sender) batch() (Batch, error) {
	b := Batch{Device: s.id.ID}
	tx, err := s.db.Begin()
	if err != nil {
		return b, err
	}
	defer tx.Rollback()
	if err = prune(tx, b.Device, time.Now(), queueLimit); err != nil {
		return b, err
	}
	var size int64
	err = tx.QueryRow("SELECT count(*),coalesce(sum(length(payload)),0) FROM outbox WHERE device=?", b.Device).Scan(&b.Pending, &size)
	if err != nil {
		return b, err
	}
	b.Pressure = size >= queueLimit*8/10
	err = tx.QueryRow("SELECT lostFrom,lostThrough FROM delivery WHERE device=?", b.Device).Scan(&b.LostFrom, &b.LostThrough)
	if err != nil && err != sql.ErrNoRows {
		return b, err
	}
	rows, err := tx.Query("SELECT payload FROM outbox WHERE device=? ORDER BY seq LIMIT ?", b.Device, MaxRecords)
	if err != nil {
		return b, err
	}
	defer rows.Close()
	total := len(encode(b))
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			return b, err
		}
		total += len(raw) + 1
		if total > MaxBytes {
			if len(b.Records) == 0 {
				return b, errors.New("record exceeds batch limit")
			}
			break
		}
		var r Record
		if err = json.Unmarshal(raw, &r); err != nil {
			return b, err
		}
		b.Records = append(b.Records, r)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return b, err
	}
	return b, tx.Commit()
}

func post(ctx context.Context, c *http.Client, url string, v, reply any) error {
	raw := encode(v)
	if len(raw) > MaxBytes {
		return errors.New("batch exceeds limit")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("receiver returned %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(reply)
}

func (s *Sender) Flush(ctx context.Context) error {
	for {
		b, err := s.batch()
		if err != nil {
			return err
		}
		var ack Receipt
		if err = post(ctx, s.http, s.id.Origin+"/v1/batch", b, &ack); err != nil {
			return err
		}
		if len(b.Records) == 0 {
			return nil
		}
		if ack.Last != b.Records[len(b.Records)-1].Sequence {
			return errors.New("mismatched receipt")
		}
		if _, err = s.db.Exec("DELETE FROM outbox WHERE device=? AND seq<=?", s.id.ID, ack.Last); err != nil {
			return err
		}
		if b.Pending == len(b.Records) {
			return nil
		}
	}
}

func (s *Sender) Notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
func (s *Sender) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		s.failure.Store(s.Flush(ctx) != nil)
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-t.C:
		}
	}
}
func (s *Sender) Status() string {
	var count int
	var size, lost int64
	if s.db.QueryRow("SELECT count(*),coalesce(sum(length(payload)),0) FROM outbox WHERE device=?", s.id.ID).Scan(&count, &size) != nil {
		return "Queue unavailable"
	}
	if err := s.db.QueryRow("SELECT lostThrough FROM delivery WHERE device=?", s.id.ID).Scan(&lost); err != nil && err != sql.ErrNoRows {
		return "Delivery unavailable"
	}
	status := "Ready"
	if s.failure.Load() {
		status = "Retrying"
	}
	if size >= queueLimit*8/10 {
		status += " · queue above 80%"
	}
	if lost > 0 {
		status += fmt.Sprintf(" · eviction through %d", lost)
	}
	return fmt.Sprintf("%s · %d pending", status, count)
}
