package main

import (
	"encoding/json"
	"os"
	"time"

	"winlock/internal/evidence"
)

// Each case starts from the same warmed baseline. Values are invented and no
// process, login, network or filesystem operation is performed by the scenarios.
func evaluate() error {
	type result struct {
		Scenario           string
		Expected, Observed []string
	}
	now := time.Now().UTC()
	sample := func() evidence.Sample {
		return evidence.Sample{At: now, Processes: []evidence.Process{{Name: "viewer.exe", PID: 9}},
			Network: []evidence.Connection{{Local: "10.0.0.7:51234", Remote: "192.0.2.2:443", PID: 9}},
			Files:   map[string]string{"canary": "original"}, Drivers: map[string]string{"built-in": "v1"}}
	}
	base := sample()
	base.Baseline = evidence.Baseline{Samples: 4, Images: []string{"viewer.exe"}}
	var rows []result
	check := func(label string, s evidence.Sample, want ...string) {
		evidence.Analyze(base, &s, map[string]float64{"203.0.113.8": 98})
		r := result{Scenario: label, Expected: want}
		for _, finding := range s.Findings {
			r.Observed = append(r.Observed, finding.Rule)
		}
		rows = append(rows, r)
	}
	check("Stable inventory", sample())
	s := sample()
	s.Network[0].Remote = "203.0.113.9:443"
	check("Adjacent unmatched address", s)
	s = sample()
	s.Network[0].Remote = "127.0.0.1:0"
	s.Network[0].Local = "127.0.0.1:3389"
	check("Loopback listener", s)
	s = sample()
	for range 4 {
		s.Events = append(s.Events, evidence.Event{Time: now, Source: "Identity", Detail: "4625 fixture"})
	}
	check("Four failed sign-ins", s)
	s.Events = append(s.Events, evidence.Event{Time: now, Source: "Identity", Detail: "4625 fixture"})
	check("Five failed sign-ins", s, "ID-01")
	s = sample()
	s.Files["canary"] = "changed"
	check("Canary changed", s, "FIM-01")
	s = sample()
	s.Drivers["built-in"] = "v2"
	check("Driver changed", s, "DRV-01")
	s = sample()
	delete(s.Drivers, "built-in")
	check("Driver removed", s, "DRV-02")
	s = sample()
	s.Network[0].Remote = "0.0.0.0:0"
	s.Network[0].Local = "0.0.0.0:3389"
	check("Exposed listener", s, "NET-01")
	s = sample()
	s.Network[0].Remote = "203.0.113.8:443"
	check("Exact peer match", s, "HM-01")
	s.Processes[0].Name = "new.exe"
	check("Unverified new image and matched peer", s, "BL-01", "HM-01", "COR-00")
	s = sample()
	s.Events = []evidence.Event{{Time: now, Source: "Identity", Detail: "4720 fixture"}}
	check("Account creation", s, "ID-02")
	return json.NewEncoder(os.Stdout).Encode(rows)
}
