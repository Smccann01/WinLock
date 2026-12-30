package evidence

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "samples.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<1440) INSERT INTO samples(payload,digest) SELECT X'00',X'00' FROM n"); err != nil {
		t.Fatal(err)
	}
	s := Sample{Host: "host", Events: make([]Event, 201)}
	if err := Save(db, s); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = db.QueryRow("SELECT count(*) FROM samples").Scan(&count); err != nil || count != 1440 {
		t.Fatal(count, err)
	}
	view, err := Read(db)
	if err != nil || view.Latest.Host != "host" || len(view.Timeline) != 200 {
		t.Fatal(err)
	}
	if _, err = db.Exec("UPDATE samples SET payload=X'00' WHERE id=1441"); err != nil {
		t.Fatal(err)
	}
	if _, err = Read(db); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatal(err)
	}
}

func TestLog(t *testing.T) {
	record := func(id int) string {
		return fmt.Sprintf(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Café"/><EventID>45</EventID><Level>3</Level><EventRecordID>%d</EventRecordID><TimeCreated SystemTime="2026-12-01T00:00:00.0000000Z"/></System></Event>`, id)
	}
	data := func(body string) []byte {
		b, _ := binary.Append([]byte{255, 254}, binary.LittleEndian, utf16.Encode([]rune(`<?xml version="1.0" encoding="UTF-16"?><Events>`+body+"</Events>")))
		return b
	}
	out, cursor, err := System(data(record(1)), "")
	if err != nil || len(out) != 1 || out[0].Level != "Warning" || !strings.Contains(out[0].Detail, "Café") {
		t.Fatal(out, err)
	}
	out, next, err := System(data(record(2)+record(1)), cursor)
	if err != nil || len(out) != 1 || next == cursor {
		t.Fatal(out, err)
	}
	out, _, err = System(data(record(2)), next)
	if err != nil || len(out) != 0 {
		t.Fatal(out, err)
	}
	out, _, err = System(data(record(4)), next)
	if err != nil || len(out) != 2 || out[0].Source != "Collector" {
		t.Fatal(out, err)
	}
	if _, saved, err := System([]byte("bad XML"), next); err == nil || saved != next {
		t.Fatal(saved, err)
	}
}

func TestPolicy(t *testing.T) {
	if err := ValidatePolicy([]byte(`{"version":1,"mode":"OBSERVE"}`)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{}`, `{"version":1,"mode":"DEFEND"}`, `{"version":2,"mode":"OBSERVE"}`, `{"version":1,"mode":"OBSERVE","block":true}`} {
		if ValidatePolicy([]byte(bad)) == nil {
			t.Fatal(bad)
		}
	}
}

func TestProcessDiff(t *testing.T) {
	p := Process{1, 0, "a"}
	if changes := Changes([]Process{p}, []Process{p, {2, 1, "b"}}, time.Now()); len(changes) != 1 || !strings.Contains(changes[0].Detail, "parent 1") {
		t.Fatal(changes)
	}
}
