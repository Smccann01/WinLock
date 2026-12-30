package telemetry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	_ "modernc.org/sqlite"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Receiver struct {
	DB *sql.DB
	ca authority
}

func Open(dir string) (*Receiver, error) {
	var r Receiver
	raw, err := os.ReadFile(filepath.Join(dir, "authority.json"))
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(raw, &r.ca) != nil || len(r.ca.Key) != ed25519.PrivateKeySize || len(r.ca.ServerKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid authority")
	}
	r.DB, err = sql.Open("sqlite", filepath.Join(dir, "fleet.db")+"?_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	r.DB.SetMaxOpenConns(1)
	_, err = r.DB.Exec(`PRAGMA journal_mode=WAL;
 CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,label TEXT,serial TEXT,peers INTEGER,fixture INTEGER,revoked INTEGER DEFAULT 0,heartbeat INTEGER DEFAULT 0,pending INTEGER DEFAULT 0,pressure INTEGER DEFAULT 0,lostFrom INTEGER DEFAULT 0,lostThrough INTEGER DEFAULT 0,high INTEGER DEFAULT 0);
 CREATE TABLE IF NOT EXISTS invites(hash BLOB PRIMARY KEY,device TEXT UNIQUE,expires INTEGER);
 CREATE TABLE IF NOT EXISTS records(device TEXT,seq INTEGER,received INTEGER,payload BLOB,PRIMARY KEY(device,seq));
 CREATE TABLE IF NOT EXISTS arrivals(device TEXT,seq INTEGER,received_ms INTEGER,PRIMARY KEY(device,seq));
 CREATE TABLE IF NOT EXISTS pulses(device TEXT,at INTEGER,PRIMARY KEY(device,at));
 CREATE INDEX IF NOT EXISTS pulse_age ON pulses(at);
 CREATE INDEX IF NOT EXISTS arrival_age ON arrivals(received_ms);
 CREATE INDEX IF NOT EXISTS age ON records(received);`)
	if err != nil {
		r.DB.Close()
		return nil, err
	}
	return &r, nil
}
func (r *Receiver) Invite(path, label, rotateID string, peers, fixture bool) (string, error) {
	tx, err := r.DB.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	id := rotateID
	if id == "" {
		if strings.TrimSpace(label) == "" || len(label) > 64 {
			return "", errors.New("supply a device label up to 64 bytes")
		}
		id = rand.Text()
		_, err = tx.Exec("INSERT INTO devices(id,label,peers,fixture) VALUES(?,?,?,?)", id, label, peers, fixture)
	} else {
		err = tx.QueryRow("SELECT label FROM devices WHERE id=? AND revoked=0 AND serial IS NOT NULL", id).Scan(&label)
	}
	if err != nil {
		return "", err
	}
	inv := Invitation{r.ca.Origin, rand.Text(), r.ca.CA}
	hash := sha256.Sum256([]byte(inv.Code))
	_, err = tx.Exec("INSERT OR REPLACE INTO invites VALUES(?,?,?)", hash[:], id, time.Now().Add(10*time.Minute).Unix())
	if err != nil {
		return "", err
	}
	if err = writePrivate(path, inv, false); err != nil {
		return "", err
	}
	return id, tx.Commit()
}
func (r *Receiver) Revoke(id string) error {
	var out string
	return r.DB.QueryRow("UPDATE devices SET revoked=1 WHERE id=? RETURNING id", id).Scan(&out)
}

func (r *Receiver) issue(c claim) (Identity, error) {
	var id Identity
	if len(c.Public) != ed25519.PublicKeySize {
		return id, errors.New("invalid public key")
	}
	tx, err := r.DB.Begin()
	if err != nil {
		return id, err
	}
	defer tx.Rollback()
	hash := sha256.Sum256([]byte(c.Code))
	now := time.Now()
	err = tx.QueryRow("DELETE FROM invites WHERE hash=? AND expires>? RETURNING device", hash[:], now.Unix()).Scan(&id.ID)
	if err != nil {
		return id, err
	}
	var active bool
	if err = tx.QueryRow("SELECT serial IS NOT NULL,fixture FROM devices WHERE id=?", id.ID).Scan(&active, &id.Fixture); err != nil {
		return id, err
	}
	if c.Fixture != id.Fixture || active != (c.Rotate != "") || (active && c.Rotate != id.ID) {
		return id, denied
	}
	root, err := x509.ParseCertificate(r.ca.CA)
	if err != nil {
		return id, err
	}
	leaf := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: id.ID}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(0, 0, 30), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	id.Cert, err = x509.CreateCertificate(rand.Reader, leaf, root, c.Public, r.ca.Key)
	if err != nil {
		return id, err
	}
	err = tx.QueryRow("UPDATE devices SET serial=? WHERE id=? AND revoked=0 RETURNING peers,fixture", leaf.SerialNumber.String(), id.ID).Scan(&id.Peers, &id.Fixture)
	if err != nil {
		return id, err
	}
	return id, tx.Commit()
}

var conflict = errors.New("sequence conflict")
var denied = errors.New("device denied")

func (r *Receiver) accept(cert *x509.Certificate, b Batch) (Receipt, error) {
	var ack Receipt
	tx, err := r.DB.Begin()
	if err != nil {
		return ack, err
	}
	defer tx.Rollback()
	var allowed bool
	var high int64
	id := cert.Subject.CommonName
	now := time.Now().UTC()
	if now.After(cert.NotAfter) || now.Before(cert.NotBefore) {
		return ack, denied
	}
	if err = tx.QueryRow("SELECT peers,high FROM devices WHERE id=? AND revoked=0 AND serial=?", id, cert.SerialNumber.String()).Scan(&allowed, &high); err != nil {
		return ack, denied
	}
	if err = b.validate(id, allowed, now); err != nil {
		return ack, denied
	}
	for _, record := range b.Records {
		raw := encode(record)
		if record.Sequence <= high {
			var old []byte
			if tx.QueryRow("SELECT payload FROM records WHERE device=? AND seq=?", id, record.Sequence).Scan(&old) != nil || !bytes.Equal(raw, old) {
				return ack, conflict
			}
		} else {
			if record.Sequence > high+1 && (b.LostFrom == 0 || b.LostFrom > high+1 || b.LostThrough < record.Sequence-1) {
				return ack, conflict
			}
			if _, err = tx.Exec("INSERT INTO records VALUES(?,?,?,?)", id, record.Sequence, now.Unix(), raw); err != nil {
				return ack, err
			}
			if _, err = tx.Exec("INSERT INTO arrivals VALUES(?,?,?)", id, record.Sequence, now.UnixMilli()); err != nil {
				return ack, err
			}
			high = record.Sequence
		}
		ack.Last = record.Sequence
	}
	_, err = tx.Exec("UPDATE devices SET heartbeat=?,pending=?,pressure=?,lostFrom=?,lostThrough=?,high=? WHERE id=?", now.Unix(), b.Pending-len(b.Records), b.Pressure, b.LostFrom, b.LostThrough, high, id)
	if err != nil {
		return ack, err
	}
	if _, err = tx.Exec("DELETE FROM records WHERE received<?", now.Add(-7*24*time.Hour).Unix()); err != nil {
		return ack, err
	}
	if _, err = tx.Exec("INSERT OR IGNORE INTO pulses VALUES(?,?)", id, now.Unix()); err != nil {
		return ack, err
	}
	cutoff := now.Add(-7 * 24 * time.Hour).Unix()
	if _, err = tx.Exec("DELETE FROM pulses WHERE at<?", cutoff); err != nil {
		return ack, err
	}
	if _, err = tx.Exec("DELETE FROM arrivals WHERE received_ms<?", cutoff*1000); err != nil {
		return ack, err
	}
	return ack, tx.Commit()
}
func (r *Receiver) Server() (*http.Server, error) {
	roots, err := pool(r.ca.CA)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{r.ca.Server}, PrivateKey: r.ca.ServerKey}}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	return &http.Server{Addr: strings.TrimPrefix(r.ca.Origin, "https://"), TLSConfig: cfg, Handler: r, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}, nil
}
func (r *Receiver) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if q.TLS == nil || q.Method != "POST" {
		http.NotFound(w, q)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, MaxBytes))
	decoder.DisallowUnknownFields()
	read := func(dst any) bool { return decoder.Decode(dst) == nil && decoder.Decode(new(any)) == io.EOF }
	var result any
	switch q.URL.Path {
	case "/v1/enroll":
		var c claim
		if !read(&c) {
			w.WriteHeader(400)
			return
		}
		id, err := r.issue(c)
		if err != nil {
			w.WriteHeader(403)
			return
		}
		result = id
	case "/v1/batch":
		if len(q.TLS.VerifiedChains) == 0 {
			w.WriteHeader(403)
			return
		}
		var b Batch
		if !read(&b) {
			w.WriteHeader(400)
			return
		}
		ack, err := r.accept(q.TLS.VerifiedChains[0][0], b)
		if err != nil {
			switch err {
			case conflict:
				w.WriteHeader(409)
			case denied:
				w.WriteHeader(403)
			default:
				w.WriteHeader(503)
			}
			return
		}
		result = ack
	default:
		http.NotFound(w, q)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

// Devices uses only the fleet database, never the CA key.
func Devices(db *sql.DB) ([]Device, error) {
	rows, err := db.Query(`SELECT id,label,fixture,revoked,heartbeat,pending,pressure,lostFrom,lostThrough,coalesce(received,0),payload FROM devices LEFT JOIN records ON device=id AND seq=high AND received>=? WHERE serial IS NOT NULL ORDER BY id LIMIT 100`, time.Now().Add(-7*24*time.Hour).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Device
	for rows.Next() {
		var d Device
		var h, t int64
		var raw []byte
		if err = rows.Scan(&d.ID, &d.Label, &d.Fixture, &d.Revoked, &h, &d.Pending, &d.Pressure, &d.LostFrom, &d.LostThrough, &t, &raw); err != nil {
			return nil, err
		}
		if h != 0 {
			d.Heartbeat = time.Unix(h, 0).UTC()
		}
		if t != 0 {
			d.Received = time.Unix(t, 0).UTC()
			if err = json.Unmarshal(raw, &d.Latest); err != nil {
				return nil, err
			}
		}
		list = append(list, d)
	}
	return list, rows.Err()
}
