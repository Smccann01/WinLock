package telemetry

import (
	"crypto/x509"
	"database/sql"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"winlock/internal/evidence"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func start(t *testing.T, dir string) (*Receiver, func()) {
	t.Helper()
	r, err := Open(dir)
	must(t, err)
	srv, err := r.Server()
	must(t, err)
	l, err := net.Listen("tcp4", srv.Addr)
	must(t, err)
	go srv.ServeTLS(l, "", "")
	close := func() { srv.Close(); r.DB.Close() }
	t.Cleanup(close)
	return r, close
}
func setup(t *testing.T) (string, *Receiver, func()) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	addr := l.Addr().String()
	l.Close()
	must(t, Init(dir, addr))
	r, stop := start(t, dir)
	return dir, r, stop
}
func enroll(t *testing.T, r *Receiver, peers bool) (string, Identity) {
	t.Helper()
	dir := t.TempDir()
	inv := filepath.Join(dir, "invite")
	path := filepath.Join(dir, "identity")
	_, err := r.Invite(inv, "lab", "", peers, false)
	must(t, err)
	must(t, Enroll(t.Context(), inv, path, false, false))
	if Enroll(t.Context(), inv, path+"2", false, false) == nil {
		t.Fatal("reused invitation")
	}
	id, err := ReadIdentity(path)
	must(t, err)
	return path, id
}

func TestIdentity(t *testing.T) {
	dir, r, stop := setup(t)
	path, id := enroll(t, r, false)
	_, other := enroll(t, r, false)
	ctx := t.Context()
	send := func(i Identity, b Batch) error {
		c, err := client(i)
		must(t, err)
		return post(ctx, c, id.Origin+"/v1/batch", b, &Receipt{})
	}
	b := Batch{Device: id.ID}
	must(t, send(id, b))
	cert, err := x509.ParseCertificate(id.Cert)
	must(t, err)
	cert.NotAfter = time.Now().Add(-time.Minute)
	if _, err := r.accept(cert, b); err != denied {
		t.Fatal("expired certificate accepted")
	}
	if send(other, b) == nil {
		t.Fatal("cross-device write")
	}
	other.CA = nil
	other.Cert = nil
	other.CA = id.CA
	if send(other, b) == nil {
		t.Fatal("anonymous write")
	}
	_, r2, _ := setup(t)
	wrong := id
	wrong.CA = r2.ca.CA
	if send(wrong, b) == nil {
		t.Fatal("untrusted receiver")
	}
	inv := path + ".rotate"
	_, err = r.Invite(inv, "", id.ID, false, false)
	must(t, err)
	must(t, Enroll(ctx, inv, path, true, false))
	rotated, err := ReadIdentity(path)
	must(t, err)
	if rotated.ID != id.ID || send(id, b) == nil {
		t.Fatal("rotation failed")
	}
	must(t, send(rotated, b))
	must(t, r.Revoke(id.ID))
	stop()
	_, _ = start(t, dir)
	if send(rotated, b) == nil {
		t.Fatal("revocation lost on restart")
	}
}

func TestDelivery(t *testing.T) {
	dir, r, stop := setup(t)
	_, id := enroll(t, r, true)
	path := filepath.Join(t.TempDir(), "observe.db")
	db, err := evidence.Open(path)
	must(t, err)
	sender, err := NewSender(db, id)
	must(t, err)
	sample := evidence.Sample{At: time.Now().UTC().Add(-30 * time.Minute), Host: "private-host", Issues: []string{"private-message"}, Processes: []evidence.Process{{PID: 12, Name: "example.exe"}}, Network: []evidence.Connection{{Remote: "203.0.113.42:443", PID: 12}}}
	for range 100 {
		must(t, evidence.SaveWith(db, sample, sender.Enqueue))
	}
	b, err := sender.batch()
	must(t, err)
	if len(b.Records) != 100 || strings.Contains(string(encode(b)), "private-") {
		t.Fatal("projection")
	}
	// Commit remotely but discard the receipt. The sender must retry unchanged.
	must(t, post(t.Context(), sender.http, id.Origin+"/v1/batch", b, &Receipt{}))
	stop()
	if sender.Flush(t.Context()) == nil {
		t.Fatal("unreachable collector accepted")
	}
	must(t, db.Close())
	r, _ = start(t, dir)
	db, err = evidence.Open(path)
	must(t, err)
	defer db.Close()
	sender, err = NewSender(db, id)
	must(t, err)
	must(t, sender.Flush(t.Context()))
	var n int
	must(t, r.DB.QueryRow("SELECT count(*) FROM records").Scan(&n))
	if n != 100 {
		t.Fatal(n)
	}
	devices, err := Devices(r.DB)
	must(t, err)
	d := devices[0]
	if d.Pending != 0 || d.Latest.Sequence != 100 || len(d.Latest.Peers) != 1 || d.Received.Sub(d.Latest.Observed) < 29*time.Minute {
		t.Fatal(d)
	}
	b.Records[0].Partial = false
	if post(t.Context(), sender.http, id.Origin+"/v1/batch", b, &Receipt{}) == nil {
		t.Fatal("conflicting duplicate accepted")
	}
	must(t, evidence.SaveWith(db, sample, sender.Enqueue))
	must(t, sender.Flush(t.Context()))
	must(t, r.DB.QueryRow("SELECT count(*) FROM records").Scan(&n))
	if n != 101 {
		t.Fatal(n)
	}
}

func TestExpiryAndBounds(t *testing.T) {
	_, r, _ := setup(t)
	inv := filepath.Join(t.TempDir(), "inv")
	_, err := r.Invite(inv, "lab", "", false, false)
	must(t, err)
	_, err = r.DB.Exec("UPDATE invites SET expires=0")
	must(t, err)
	if Enroll(t.Context(), inv, inv+".id", false, false) == nil {
		t.Fatal("expired invitation accepted")
	}
	_, id := enroll(t, r, false)
	db, err := evidence.Open(":memory:")
	must(t, err)
	defer db.Close()
	sender, err := NewSender(db, id)
	must(t, err)
	sample := evidence.Sample{At: time.Now().UTC(), Network: []evidence.Connection{{Remote: "203.0.113.42:443"}}}
	must(t, evidence.SaveWith(db, sample, sender.Enqueue))
	_, err = db.Exec("UPDATE outbox SET created=0")
	must(t, err)
	must(t, evidence.SaveWith(db, sample, sender.Enqueue))
	b, err := sender.batch()
	must(t, err)
	if b.LostFrom != 1 || b.LostThrough != 1 || len(b.Records) != 1 || len(b.Records[0].Peers) > 0 {
		t.Fatal(b)
	}
	b.Records[0].Version = 2
	if b.validate(id.ID, false, time.Now()) == nil {
		t.Fatal("version accepted")
	}
	b.Records[0].Version = 1
	b.Records[0].Peers = []Peer{{Remote: "203.0.113.42:443"}}
	if b.validate(id.ID, false, time.Now()) == nil {
		t.Fatal("unexpected peer data")
	}
	tx, err := db.Begin()
	must(t, err)
	must(t, prune(tx, id.ID, time.Now(), 1))
	must(t, tx.Commit())
	b, err = sender.batch()
	must(t, err)
	if b.Pending != 0 || b.LostThrough != 2 {
		t.Fatal(b)
	}
	err = evidence.SaveWith(db, sample, func(tx *sql.Tx, s evidence.Sample) error {
		must(t, sender.Enqueue(tx, s))
		return errors.New("rollback")
	})
	if err == nil {
		t.Fatal("expected rollback")
	}
	v, err := evidence.Read(db)
	must(t, err)
	if v.Latest.Sequence != 2 {
		t.Fatal("partial commit")
	}
}

func TestPilotMetrics(t *testing.T) {
	_, r, _ := setup(t)
	_, id := enroll(t, r, false)
	c, err := client(id)
	must(t, err)
	now := time.Now().UTC()
	s := evidence.Sample{At: now, Sequence: 1}
	if strings.Contains(string(encode(summarize(id, s))), "Pilot") {
		t.Fatal("unexpected metrics")
	}
	s.Pilot = &evidence.Pilot{Build: strings.Repeat("a", 64), WorkingBytes: 12345, IntervalMS: 60000, CPUMS: 650, DiskBytes: 832}
	b := Batch{Device: id.ID, Pending: 1, Records: []Record{summarize(id, s)}}
	send := func() error { return post(t.Context(), c, id.Origin+"/v1/batch", b, &Receipt{}) }
	must(t, send())
	var before, after int64
	must(t, r.DB.QueryRow("SELECT received_ms FROM arrivals").Scan(&before))
	must(t, send())
	must(t, r.DB.QueryRow("SELECT received_ms FROM arrivals").Scan(&after))
	if before != after || before < now.UnixMilli() {
		t.Fatal("receipt time replaced")
	}
	s.Pilot.Dropped = -1
	if send() == nil {
		t.Fatal("negative metric accepted")
	}
	devices, err := Devices(r.DB)
	must(t, err)
	if devices[0].Latest.Pilot.CPUMS != 650 {
		t.Fatal(devices)
	}
}
