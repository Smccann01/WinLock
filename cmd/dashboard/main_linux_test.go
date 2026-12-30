package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"winlock/internal/evidence"
	"winlock/internal/telemetry"
)

func TestBridge(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Honey-Token") != "test-only" || r.URL.Path != "/api/events" || r.Method != "GET" {
			t.Error("wrong events request")
		}
		w.Write([]byte(`[{"attacker":"203.0.113.42","timestamp":"2026-12-16T14:10:35Z","node":"EDGE-01","service":"SSH","type":"TRAP_HIT","payload":"never-return"}]`))
	}))
	defer source.Close()
	b := bridge{dir: t.TempDir(), origin: source.URL, token: "test-only"}
	for name, data := range map[string]string{"report.json": `{"Latest":{"Host":"ATLAS","At":"2026-12-16T14:11:00Z"}}`, "demo.json": `{"Synthetic":true,"Latest":{"Host":"FAKE","At":"2026-12-16T14:11:00Z"}}`} {
		if err := os.WriteFile(filepath.Join(b.dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for path, status := range map[string]int{"/k/data": 200, "/data": 404, "/k/../data": 404} {
		rec := httptest.NewRecorder()
		b.handler("local", "/k/").ServeHTTP(rec, httptest.NewRequest("GET", "http://local"+path, nil))
		if rec.Code != status {
			t.Fatal(rec.Code)
		}
		if status == 200 {
			body := rec.Body.String()
			if strings.Contains(body, "never-return") || strings.Contains(body, "test-only") || strings.Contains(body, "FAKE") || !strings.Contains(body, "EDGE-01") || !strings.Contains(body, "ATLAS") {
				t.Fatal(body)
			}
		}
	}
}

// Exercise real TLS enrollment and the console join entirely inside an isolated
// test directory. The Linux event and Windows observation are synthetic.
func TestPilotJoin(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	base := t.TempDir()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	defer listener.Close()
	dir := filepath.Join(base, "receiver")
	check(telemetry.Init(dir, listener.Addr().String()))
	receiver, err := telemetry.Open(dir)
	check(err)
	defer receiver.DB.Close()
	server, err := receiver.Server()
	check(err)
	defer server.Close()
	go server.ServeTLS(listener, "", "")
	invite, key := filepath.Join(base, "invite"), filepath.Join(base, "key")
	device, err := receiver.Invite(invite, "Test", "", true, false)
	check(err)
	check(telemetry.Enroll(t.Context(), invite, key, false, false))
	id, err := telemetry.ReadIdentity(key)
	check(err)
	db, err := evidence.Open(":memory:")
	check(err)
	defer db.Close()
	sender, err := telemetry.NewSender(db, id)
	check(err)
	observed := time.Now().UTC().Add(-time.Minute)
	sample := evidence.Sample{At: observed, Processes: []evidence.Process{{PID: 19, Name: "test.exe"}}, Network: []evidence.Connection{{PID: 19, Remote: "203.0.113.42:443"}}}
	check(evidence.SaveWith(db, sample, sender.Enqueue))
	check(sender.Flush(t.Context()))
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Honey-Token") != "lab" {
			w.WriteHeader(403)
			return
		}
		json.NewEncoder(w).Encode([]honeyEvent{{Timestamp: observed.Add(time.Second), Attacker: "203.0.113.42", Node: "test"}})
	}))
	defer source.Close()
	book, err := openCases(filepath.Join(base, "book.db"), "test")
	check(err)
	defer book.db.Close()
	b := bridge{origin: source.URL, token: "lab", fleet: receiver.DB, cases: book}
	o := b.read(t.Context())
	if len(o.Live) != 1 || o.Live[0].Device != device || o.Live[0].Peer.Image != "test.exe" {
		t.Fatal(o.Issues, o.Live)
	}
	raw, err := json.Marshal(edit{MatchID: o.Live[0].ID, Status: "Open"})
	check(err)
	req := httptest.NewRequest("POST", "http://local/k/cases", bytes.NewReader(raw))
	req.Header.Set("Origin", "http://local")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	b.handler("local", "/k/").ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	check(receiver.Revoke(device))
	if len(b.read(t.Context()).Live) != 0 {
		t.Fatal("revoked match remained live")
	}
	cases, err := book.list()
	check(err)
	if len(cases) != 1 || cases[0].Match.ID != o.Live[0].ID {
		t.Fatal("saved evidence missing")
	}
}
