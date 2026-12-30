// Command lab builds a self-contained, offline dashboard from synthetic samples.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"time"
	"winlock/internal/evidence"
)

func scenario(host string, kind int) ([]evidence.View, error) {
	db, err := evidence.Open(":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var frames []evidence.View
	var prev evidence.Sample
	start := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	for i := 0; i < 12; i++ {
		at := start.Add(time.Duration(i) * time.Minute)
		s := evidence.Sample{Host: host, At: at, OS: "Windows 11 · Build 26100 · amd64", Files: map[string]string{"hosts": "fixture-original", "policy.json": "fixture-policy", "canary.txt": "fixture-canary"}, Drivers: map[string]string{"disk": "Start 0 · disk.sys", "tcpip": "Start 0 · tcpip.sys"}}
		for j, name := range []string{"System", "services.exe", "svchost.exe", "explorer.exe", "msedge.exe", "OneDrive.exe", "SearchHost.exe", "agent.exe", "MsMpEng.exe", "spoolsv.exe", "dwm.exe", "RuntimeBroker.exe"} {
			s.Processes = append(s.Processes, evidence.Process{PID: uint32((j + 1) * 100), Parent: uint32(j / 3 * 100), Name: name})
		}
		s.Network = []evidence.Connection{{Local: "10.0.0.8:51660", Remote: "192.0.2.1:443", State: "ESTABLISHED", PID: 500}, {Local: "127.0.0.1:5900", Remote: "0.0.0.0:0", State: "LISTENING", PID: 300}}
		for j := 0; j < 1+(i*7+kind)%5; j++ {
			s.Events = append(s.Events, evidence.Event{Time: at.Add(-time.Duration(j) * time.Second), Source: "System", Detail: fmt.Sprintf("Service Control Manager · Event 7036 · Record %d", 500+i*10+j), Level: "Info"})
		}
		s.Activity = evidence.Activity{Security: "Simulated", Directory: "Simulated", Events: []evidence.Event{
			{Time: at.Add(-3 * time.Second), Source: "Process", Level: "Info", Detail: "Started · preview.exe · PID 4210"},
			{Time: at.Add(-2 * time.Second), Source: "TCP", Level: "Info", Detail: "TCP allowed · preview.exe · PID 4210 · Dest 192.0.2.1:443"},
			{Time: at.Add(-time.Second), Source: "Process", Level: "Info", Detail: "Exited · preview.exe · PID 4210"},
		}}
		if i == 7 {
			s.Activity.Dropped = 4
			s.Activity.Gaps = 1
			s.Issues = append(s.Issues, "Simulated collector overflow")
		}
		if kind == 0 && i == 5 {
			for n := 0; n < 7; n++ {
				s.Events = append(s.Events, evidence.Event{Time: at, Source: "Identity", Detail: fmt.Sprintf("4625 · Record %d · TargetUserName=lab-user", 900+n), Level: "Warning"})
			}
		}
		if kind == 0 && i >= 10 {
			s.Network = append(s.Network, evidence.Connection{Local: "0.0.0.0:3389", Remote: "0.0.0.0:0", State: "LISTENING", PID: 300})
		}
		if kind == 0 && i == 11 {
			s.Processes = append(s.Processes, evidence.Process{PID: 2840, Parent: 400, Name: "sync-helper.exe"})
			s.Network = append(s.Network, evidence.Connection{Local: "10.0.0.8:55123", Remote: "203.0.113.42:443", State: "ESTABLISHED", PID: 2840})
			s.Files["canary.txt"] = "fixture-modified"
		}
		if kind == 1 && i == 11 {
			s.Drivers["printlab"] = "Start 3 · printlab.sys"
		}
		if i > 0 {
			s.Events = append(evidence.Changes(prev.Processes, s.Processes, at), s.Events...)
		}
		feed, err := evidence.Feed([]byte(`{"mergedFeed":[{"attackerIp":"203.0.113.42","confidence":96,"ttl":300}]}`), at, at)
		if err != nil {
			return nil, err
		}
		s.FeedSize = len(feed)
		evidence.Analyze(prev, &s, feed)
		if err = evidence.Save(db, s); err != nil {
			return nil, err
		}
		v, err := evidence.Read(db)
		if err != nil {
			return nil, err
		}
		frames = append(frames, v)
		prev = v.Latest
	}
	_, err = evidence.AuditAll(db)
	return frames, err
}
func main() {
	var fleet [][]evidence.View
	for i, name := range []string{"ATLAS-07", "NOVA-02", "ORBIT-11"} {
		views, err := scenario(name, i)
		if err != nil {
			panic(err)
		}
		fleet = append(fleet, views)
	}
	data, err := json.Marshal(fleet)
	if err != nil {
		panic(err)
	}
	read := func(file string) []byte {
		b, err := os.ReadFile("cmd/dashboard/dist/app." + file)
		if err != nil {
			panic(err)
		}
		return b
	}
	var page bytes.Buffer
	page.WriteString(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WinLock · Replay lab</title><style>`)
	page.Write(read("css"))
	page.WriteString(`</style><div id="root"></div><script>window.replay=`)
	page.Write(data)
	page.WriteString(`;window.signals=[
 {"timestamp":"2026-12-16T14:10:35Z","node":"EDGE-01","attacker":"203.0.113.42","type":"TRAP_HIT","service":"SSH"},
 {"timestamp":"2026-12-16T14:09:48Z","node":"VAULT-02","attacker":"198.51.100.12","type":"WATCHDOG","service":"HTTPS"},
 {"timestamp":"2026-12-16T14:08:09Z","node":"EDGE-01","attacker":"192.0.2.70","type":"PORT_SCAN","service":"SMB"},
 {"timestamp":"2026-12-16T14:07:52Z","node":"VAULT-02","attacker":"198.51.100.37","type":"TRAP_HIT","service":"SSH"},
 {"timestamp":"2026-12-16T14:03:00Z","node":"EDGE-01","attacker":"192.0.2.1","type":"WATCHDOG","service":"HTTP"}
 ];</script><script>`)
	page.Write(bytes.ReplaceAll(read("js"), []byte("</script"), []byte(`<\/script`)))
	page.WriteString("</script></html>")
	if err = os.WriteFile("bin/WinLock-Lab.html", page.Bytes(), 0644); err != nil {
		panic(err)
	}
}
