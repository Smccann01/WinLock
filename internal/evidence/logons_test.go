package evidence

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestGroupedLogons(t *testing.T) {
	now := time.Now().UTC()
	for _, mode := range []string{"multiple", "one user", "duplicate", "local", "gap", "stale", "missing"} {
		t.Run(mode, func(t *testing.T) {
			s := Sample{At: now, SecurityRead: "Available"}
			var xml strings.Builder
			xml.WriteString("<Events>")
			for i := 1; i <= 5; i++ {
				name, id, kind, at, ip := i, i, 3, now, "::ffff:192.0.2.1"
				switch mode {
				case "one user":
					name = 1
				case "duplicate":
					id = 1
				case "local":
					kind = 2
				case "gap":
					s.SecurityRead = "Log gap"
				case "stale":
					at = now.Add(-5 * time.Minute)
				case "missing":
					ip = "-"
				}
				fmt.Fprintf(&xml, `<Event><System><EventID>4625</EventID><EventRecordID>%d</EventRecordID><TimeCreated SystemTime="%s"/></System><EventData><Data Name="IpAddress">%s</Data><Data Name="LogonType">%d</Data><Data Name="TargetUserName">user%d</Data></EventData></Event>`, id, at.Format(time.RFC3339Nano), ip, kind, name)
			}
			xml.WriteString("</Events>")
			if _, _, e := SecuritySample([]byte(xml.String()), "", &s); e != nil {
				t.Fatal(e)
			}
			groupLogons(Sample{}, &s)
			if hasRule(s.Findings, "ID-03") != (mode == "multiple") {
				t.Fatal(s.Findings)
			}
			next := Sample{At: now.Add(time.Minute), SecurityRead: "Available"}
			groupLogons(s, &next)
			if len(next.Findings) != 0 {
				t.Fatal("repeated without new evidence")
			}
		})
	}
}
