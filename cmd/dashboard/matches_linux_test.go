package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"
	"winlock/internal/telemetry"
)

func TestLiveMatches(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`CREATE TABLE devices(id,label,revoked,fixture,peers,serial);CREATE TABLE records(device,seq,received,payload);
 INSERT INTO devices VALUES ('one','same',0,0,1,'a'),('two','same',0,0,1,'b'),('lab','same',0,1,1,'c'),('revoked','same',1,0,1,'d'),('hidden','same',0,0,0,'e')`)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	at := now.Add(-time.Hour)
	for _, id := range []string{"one", "two", "lab", "revoked", "hidden"} {
		r := telemetry.Record{Version: 1, Device: id, EventID: id + "/1", Observed: at, Peers: []telemetry.Peer{{Remote: "[::ffff:203.0.113.42]:443", PID: 12, Image: "sample.exe"}}}
		data, _ := json.Marshal(r)
		if _, err = db.Exec("INSERT INTO records VALUES(?,1,?,?)", id, now.Unix(), data); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		ip    string
		delta time.Duration
		want  int
	}{{"203.0.113.42", 5 * time.Minute, 2}, {"203.0.113.42", 301 * time.Second, 0}, {"203.0.113.43", time.Second, 0}, {"203.0.113.42", time.Hour, 0}} {
		rows, limited, err := liveMatches(t.Context(), db, []honeyEvent{{Attacker: tc.ip, Timestamp: at.Add(tc.delta)}}, now)
		if err != nil || limited || len(rows) != tc.want {
			t.Fatal(err, rows)
		}
		if tc.want > 0 && (rows[0].Device == rows[1].Device || rows[0].Received.Sub(rows[0].Observed) < 59*time.Minute) {
			t.Fatal("wrong identity or timestamps")
		}
	}
}

func TestPIDReuse(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`CREATE TABLE devices(id,label,revoked,fixture,peers,serial);CREATE TABLE records(device,seq,received,payload); INSERT INTO devices VALUES ('one','same',0,0,1,'a')`)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i, start := range []string{"first", "first", "second", "", ""} {
		r := telemetry.Record{Version: 1, Device: "one", EventID: fmt.Sprintf("one/%d", i), Observed: now, Peers: []telemetry.Peer{{Remote: "203.0.113.42:443", PID: 42, Started: start}}}
		data, _ := json.Marshal(r)
		if _, err = db.Exec("INSERT INTO records VALUES('one',?,?,?)", i, now.Unix(), data); err != nil {
			t.Fatal(err)
		}
	}
	matches, _, err := liveMatches(t.Context(), db, []honeyEvent{{Timestamp: now, Attacker: "203.0.113.42"}}, now)
	if err != nil || len(matches) != 4 {
		t.Fatal(matches, err)
	}
}
