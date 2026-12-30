package evidence

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func securityWindow(newest, limit int) []byte {
	var b strings.Builder
	b.WriteString("<Events>")
	for i := newest; i > 0 && i > newest-limit; i-- {
		fmt.Fprintf(&b, `<Event><System><EventID>4625</EventID><EventRecordID>%d</EventRecordID><TimeCreated SystemTime="2026-12-18T17:35:41Z"/></System><EventData><Data Name="LogonType">3</Data><Data Name="IpAddress">192.0.2.1</Data><Data Name="TargetUserName">lab</Data></EventData></Event>`, i)
	}
	b.WriteString("</Events>")
	return []byte(b.String())
}

func TestSecurityWindow(t *testing.T) {
	_, cursor, err := Security(securityWindow(1, 1), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		n, calls int
		status   string
	}{
		{0, 1, "Available"}, {99, 1, "Available"}, {100, 2, "Available"}, {126, 2, "Available"}, {511, 2, "Available"}, {512, 2, "Log gap"},
	} {
		t.Run(fmt.Sprint(tc.n), func(t *testing.T) {
			calls := 0
			s := Sample{Events: []Event{{Source: "System"}}}
			err := ReadSecurity(func(limit int) ([]byte, error) {
				if limit != []int{100, 512}[calls] {
					t.Fatal(limit)
				}
				calls++
				return securityWindow(tc.n+1, limit), nil
			}, cursor, &s)
			want := 1 + tc.n
			if tc.status == "Log gap" {
				want++
			}
			if err != nil || s.SecurityRead != tc.status || len(s.Events) != want || len(s.Logons) != tc.n || calls != tc.calls || s.Events[0].Source != "System" {
				t.Fatal(err, s.SecurityRead, len(s.Events), len(s.Logons), calls)
			}
		})
	}
	for _, fail := range []int{100, 512} {
		var s Sample
		err := ReadSecurity(func(limit int) ([]byte, error) {
			if limit == fail {
				return nil, errors.New("query failed")
			}
			return securityWindow(127, limit), nil
		}, cursor, &s)
		if err == nil || (fail == 100 && (s.SecurityCursor != cursor || s.SecurityRead != "Unavailable")) || (fail == 512 && (len(s.Logons) != 100 || s.SecurityRead != "Log gap")) {
			t.Fatal(fail, err, s.SecurityRead)
		}
	}
	var s Sample
	if err := ReadSecurity(func(int) ([]byte, error) { return securityWindow(0, 0), nil }, cursor, &s); err == nil || s.SecurityCursor != cursor {
		t.Fatal("cleared log must not look healthy")
	}
}
