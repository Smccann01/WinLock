package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"winlock/internal/telemetry"
)

func TestCases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "investigations.db")
	open := func(user string) *caseStore {
		c, err := openCases(path, user)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.db.Close() })
		return c
	}
	c := open("Pat")
	d := telemetry.Device{ID: "abc", Latest: &telemetry.Record{Device: "abc", EventID: "abc/77"}}
	doc, ok := resolve(overview{Devices: []telemetry.Device{d}}, edit{EventID: "abc/77"})
	if !ok {
		t.Fatal("record unavailable")
	}
	d.Revoked = true
	if _, ok = resolve(overview{Devices: []telemetry.Device{d}}, edit{EventID: "abc/77"}); ok {
		t.Fatal("revoked")
	}
	doc.History = []change{{Status: "Open", Analyst: "Pat"}}
	raw, _ := json.Marshal(doc)
	if _, err := c.db.Exec("INSERT INTO incidents VALUES(?,1,0,?)", doc.ID, raw); err != nil {
		t.Fatal(err)
	}
	c.db.Close()
	update := func(c *caseStore, origin string, want int) {
		data, _ := json.Marshal(edit{ID: doc.ID, Revision: 1, Owner: "Sam", Status: "Confirmed", Note: "checked"})
		req := httptest.NewRequest("POST", "http://local/k/cases", bytes.NewReader(data))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		bridge{cases: c}.handler("local", "/k/").ServeHTTP(w, req)
		if w.Code != want {
			t.Fatal(w.Code, want)
		}
	}
	reader := open("")
	update(reader, "http://local", 403)
	writer := open("Sam")
	update(writer, "http://elsewhere", 403)
	update(writer, "http://local", 200)
	update(writer, "http://local", 409)
	list, err := reader.list()
	if err != nil || len(list) != 1 || len(list[0].History) != 2 || list[0].History[1].Analyst != "Sam" {
		t.Fatal(list, err)
	}
	if _, err = writer.db.Exec("UPDATE incidents SET changed=1"); err != nil {
		t.Fatal(err)
	}
	if list, err = writer.list(); err != nil || len(list) != 0 {
		t.Fatal(list, err)
	}
}
