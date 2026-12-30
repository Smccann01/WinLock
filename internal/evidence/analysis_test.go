package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTCP(t *testing.T) {
	rows, err := TCP("Proto Local Remote State PID\r\n TCP [::]:445 [::]:0 LISTENING 4\n TCP 10.0.0.1:443 203.0.113.5:80 ESTABLISHED 32\n UDP [::]:53 *:* 4")
	if err != nil || len(rows) != 2 || rows[1].PID != 32 {
		t.Fatal(rows, err)
	}
	if _, err = TCP("TCP incomplete"); err == nil {
		t.Fatal("bad TCP row accepted")
	}
	s := Sample{Network: rows}
	Analyze(Sample{}, &s, nil)
	if !hasRule(s.Findings, "NET-01") {
		t.Fatal(s.Findings)
	}
}
func TestFeed(t *testing.T) {
	now := time.Now()
	b := []byte(`{"mergedFeed":[{"attackerIp":"203.0.113.1","confidence":81,"ttl":600},{"attackerIp":"192.168.0.1","confidence":99,"ttl":200},{"attackerIp":"203.0.113.3","confidence":99,"ttl":200,"status":"revoked"},{"attackerIp":"203.0.113.4","confidence":79,"ttl":200}]}`)
	feed, err := Feed(b, now, now)
	if err != nil || len(feed) != 1 || feed["203.0.113.1"] != 81 {
		t.Fatal(feed, err)
	}
	if feed, err = Feed(b, now, now.Add(5*time.Minute)); err != nil || len(feed) != 0 {
		t.Fatal(feed, err)
	}
	if _, err = Feed(b, now.Add(time.Minute), now); err == nil {
		t.Fatal("future feed")
	}
	if _, err = Feed([]byte("{}"), now, now); err == nil {
		t.Fatal("malformed feed")
	}
}

func TestSecurity(t *testing.T) {
	data := []byte(`<Events><Event><System><EventID>4625</EventID><EventRecordID>44</EventRecordID><TimeCreated SystemTime="2026-12-16T12:00:00Z"/></System><EventData><Data Name="TargetUserName">lab</Data><Data Name="LogonType">10</Data><Data Name="CommandLine">private</Data></EventData></Event></Events>`)
	events, cur, err := Security(data, "")
	if err != nil || len(events) != 1 || !strings.Contains(events[0].Detail, "lab") || !strings.Contains(events[0].Detail, "LogonType=10") || strings.Contains(events[0].Detail, "private") {
		t.Fatal(events, err)
	}
	if rows, _, err := Security(data, cur); err != nil || len(rows) != 0 {
		t.Fatal(rows, err)
	}
	at := events[0].Time
	s := Sample{At: at, Events: events}
	Analyze(Sample{FailedAt: []time.Time{at, at, at, at}}, &s, nil)
	if !hasRule(s.Findings, "ID-01") {
		t.Fatal(s)
	}
	next := Sample{At: at.Add(6 * time.Minute)}
	Analyze(s, &next, nil)
	if len(next.FailedAt) != 0 {
		t.Fatal("stale burst")
	}
}

func TestFilesAndAudit(t *testing.T) {
	file := filepath.Join(t.TempDir(), "canary")
	if value, err := Fingerprint(file); err != nil || value != "missing" {
		t.Fatal(value, err)
	}
	if err := os.WriteFile(file, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	value, err := Fingerprint(file)
	if err != nil || value != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal(value, err)
	}
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for range 3 {
		if err := Save(db, Sample{Events: make([]Event, 200)}); err != nil {
			t.Fatal(err)
		}
	}
	if a, err := AuditAll(db); err != nil || a.Count != 3 || len(a.SHA256) != 64 {
		t.Fatal(a, err)
	}
	if _, err = db.Exec("UPDATE samples SET digest=X'00' WHERE id=2"); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(db); err != nil {
		t.Fatal(err)
	}
	if _, err := AuditAll(db); err == nil {
		t.Fatal("missed corruption outside timeline")
	}
	if _, err = db.Exec("DELETE FROM samples WHERE id=2"); err != nil {
		t.Fatal(err)
	}
	if _, err := AuditAll(db); err == nil || !strings.Contains(err.Error(), "gap") {
		t.Fatal("missed journal gap", err)
	}
}

func TestConnectionAttribution(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	base := Sample{At: now.Add(-time.Minute), Baseline: Baseline{Samples: 4, Images: []string{"known.exe"}}}
	feed := map[string]float64{"203.0.113.8": 95}
	sample := func() Sample {
		return Sample{At: now, Processes: []Process{{PID: 5, Name: "known.exe"}, {PID: 6, Name: "new.exe"}}, Network: []Connection{{Local: "192.0.2.1:5000", Remote: "203.0.113.8:443", State: "ESTABLISHED", PID: 6}}, Started: map[uint32]time.Time{5: now.Add(-time.Hour), 6: now.Add(-time.Second)}, Images: map[uint32]Image{5: {Path: "C:/known.exe", Digest: strings.Repeat("a", 64)}, 6: {Path: "C:/new.exe", Digest: strings.Repeat("b", 64)}}}
	}
	for _, name := range []string{"unrelated", "missing", "reused", "changed", "closed", "expired"} {
		t.Run(name, func(t *testing.T) {
			prev := base
			s := sample()
			f := feed
			switch name {
			case "unrelated":
				s.Network[0].PID = 5
			case "missing":
				delete(s.Started, 6)
			case "reused":
				prev.Started = map[uint32]time.Time{6: now.Add(-time.Hour)}
			case "changed":
				s.Images[6] = s.Images[5]
			case "closed":
				s.Network[0].State = "CLOSE_WAIT"
			case "expired":
				f = nil
			}
			Analyze(prev, &s, f)
			if hasRule(s.Findings, "COR-01") || len(s.PeerLinks) != 0 {
				t.Fatal(s.Findings)
			}
			if name != "expired" && !hasRule(s.Findings, "COR-00") {
				t.Fatal("missing refusal", s.Findings)
			}
		})
	}
	a := sample()
	Analyze(base, &a, feed)
	if len(a.PeerLinks) != 1 || a.PeerLinks[0].Repeated {
		t.Fatal(a.PeerLinks)
	}
	b := sample()
	b.At = now.Add(time.Minute)
	b.Network = append(b.Network, b.Network[0])
	b.Network[1].PID = 5
	Analyze(a, &b, feed)
	if len(b.PeerLinks) != 1 || !b.PeerLinks[0].Repeated || !b.PeerLinks[0].Shared {
		t.Fatal(b.PeerLinks)
	}
	c := sample()
	c.At = b.At.Add(time.Minute)
	c.Images[6] = Image{Path: "C:/new.exe", Digest: strings.Repeat("c", 64)}
	Analyze(b, &c, feed)
	if len(c.PeerLinks) != 0 {
		t.Fatal("new digest inherited prior attribution")
	}
}

func TestFileBurst(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		age  time.Duration
		last string
		want bool
	}{{time.Minute, "updated", true}, {3 * time.Minute, "updated", false}, {time.Minute, "old", false}, {time.Minute, "", false}, {time.Minute, "missing", false}} {
		prev := Sample{At: now.Add(-tc.age), Files: map[string]string{"a": "old", "b": "old", "c": "old"}}
		s := Sample{At: now, Files: map[string]string{"a": "new", "b": "new", "c": tc.last, "d": "added"}}
		Analyze(prev, &s, nil)
		if hasRule(s.Findings, "FIM-02") != tc.want {
			t.Fatal(tc, s.Findings)
		}
	}
}
