package evidence

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

type Audit struct {
	Count       int
	First, Last time.Time
	SHA256      string
}

// AuditAll checks even records older than the dashboard window.
func AuditAll(db *sql.DB) (Audit, error) {
	var a Audit
	rows, err := db.Query("SELECT id,payload,digest FROM samples ORDER BY id")
	if err != nil {
		return a, err
	}
	defer rows.Close()
	h := sha256.New()
	var previous int64
	for rows.Next() {
		var id int64
		var b, d []byte
		if err := rows.Scan(&id, &b, &d); err != nil {
			return Audit{}, err
		}
		if a.Count > 0 && id != previous+1 {
			return Audit{}, fmt.Errorf("gap before %d", id)
		}
		previous = id
		if len(d) != 32 || sha256.Sum256(b) != [32]byte(d) {
			return Audit{}, fmt.Errorf("checksum mismatch in sample %d", id)
		}
		var s Sample
		if err := json.Unmarshal(b, &s); err != nil {
			return Audit{}, err
		}
		if a.Count == 0 {
			a.First = s.At
		}
		a.Last = s.At
		a.Count++
		fmt.Fprintf(h, "%d/%x\n", id, d)
	}
	if err := rows.Err(); err != nil {
		return Audit{}, err
	}
	if a.Count == 0 {
		return Audit{}, sql.ErrNoRows
	}
	a.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
	return a, nil
}
