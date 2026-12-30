package evidence

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
)

func Security(data []byte, cursor string) ([]Event, string, error) {
	return records(data, cursor, true, nil)
}

// wevtutil /rd:true returns newest first. Keep the previous cursor on query failure.
func System(data []byte, cursor string) ([]Event, string, error) {
	return records(data, cursor, false, nil)
}
func SecuritySample(data []byte, cursor string, s *Sample) ([]Event, string, error) {
	var failures []LogonFailure
	events, next, e := records(data, cursor, true, &failures)
	if e == nil {
		s.Logons = failures
	}
	return events, next, e
}

// ReadSecurity retries a missing cursor once under the caller's original deadline.
// Never merge overlapping pages or count a failed logon twice. If the larger
// query fails, keep the first page and its explicit gap warning.
func ReadSecurity(query func(int) ([]byte, error), cursor string, s *Sample) error {
	s.SecurityCursor = cursor
	s.SecurityRead = "Unavailable"
	s.Logons = nil
	base := len(s.Events)
	for _, limit := range []int{100, 512} {
		data, err := query(limit)
		if err != nil {
			return err
		}
		events, next, err := SecuritySample(data, cursor, s)
		if err != nil {
			return err
		}
		gap := len(events) > 0 && events[0].Source == "Collector"
		s.SecurityCursor = next
		s.Events = append(s.Events[:base], events...)
		if !gap {
			s.SecurityRead = "Available"
			return nil
		}
		s.SecurityRead = "Log gap"
	}
	return nil
}

func records(data []byte, cursor string, audit bool, failures *[]LogonFailure) ([]Event, string, error) {
	// wevtutil /uni:true emits UTF-16LE, with or without a BOM.
	wide := bytes.HasPrefix(data, []byte{0xff, 0xfe}) || (len(data) > 1 && data[1] == 0)
	if wide {
		data = bytes.TrimPrefix(data, []byte{0xff, 0xfe})
		if len(data)%2 != 0 {
			return nil, cursor, fmt.Errorf("incomplete UTF-16")
		}
		words := make([]uint16, len(data)/2)
		for i := range words {
			words[i] = binary.LittleEndian.Uint16(data[2*i:])
		}
		data = bytes.TrimRight([]byte(string(utf16.Decode(words))), "\x00")
	}
	var doc struct {
		XMLName xml.Name `xml:"Events"`
		Items   []struct {
			Provider struct {
				Name string `xml:"Name,attr"`
			} `xml:"System>Provider"`
			Fields []struct {
				Name  string `xml:"Name,attr"`
				Value string `xml:",chardata"`
			} `xml:"EventData>Data"`
			ID      int    `xml:"System>EventID"`
			Record  uint64 `xml:"System>EventRecordID"`
			Level   int    `xml:"System>Level"`
			Created struct {
				At time.Time `xml:"SystemTime,attr"`
			} `xml:"System>TimeCreated"`
		} `xml:"Event"`
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	if wide {
		decoder.CharsetReader = func(label string, r io.Reader) (io.Reader, error) {
			if strings.EqualFold(label, "utf-16") || strings.EqualFold(label, "utf-16le") {
				return r, nil
			}
			return nil, fmt.Errorf("unexpected encoding %s", label)
		}
	}
	if err := decoder.Decode(&doc); err != nil {
		return nil, cursor, err
	}
	if audit && cursor != "" && len(doc.Items) == 0 {
		return nil, cursor, fmt.Errorf("empty Security log after previous observation")
	}
	var out []Event
	next := cursor
	for i, r := range doc.Items {
		if r.Created.At.IsZero() || r.Record == 0 {
			return nil, cursor, fmt.Errorf("invalid System record")
		}
		key := fmt.Sprintf("%d/%s", r.Record, r.Created.At.UTC().Format(time.RFC3339Nano))
		if i == 0 {
			next = key
		}
		if key == cursor {
			return out, next, nil
		}
		level := "Info"
		if r.Level == 1 || r.Level == 2 {
			level = "Error"
		} else if r.Level == 3 {
			level = "Warning"
		}
		if audit {
			source := "Identity"
			detail := fmt.Sprintf("%d · Record %d", r.ID, r.Record)
			if r.ID == 4688 || r.ID == 4689 {
				source = "Process"
			}
			if r.ID == 4625 || r.ID == 4740 {
				level = "Warning"
			}
			var address, user, domain, kind string
			for _, field := range r.Fields {
				switch field.Name {
				case "IpAddress":
					address = field.Value
				case "TargetUserName":
					user = field.Value
				case "TargetDomainName":
					domain = field.Value
				case "LogonType":
					kind = field.Value
				}
				switch field.Name {
				case "LogonType", "ClientAddress", "AccountName", "TargetUserName", "IpAddress", "NewProcessName", "NewProcessId", "ProcessName", "ParentProcessName", "MemberSid":
					detail += " · " + field.Name + "=" + field.Value
				}
			}
			if failures != nil && r.ID == 4625 && (kind == "3" || kind == "10") {
				if f, ok := logonFailure(key, address, user, domain, r.Created.At); ok {
					*failures = append(*failures, f)
				}
			}
			out = append(out, Event{r.Created.At, source, detail, level})
			continue
		}
		out = append(out, Event{r.Created.At, "System", fmt.Sprintf("%s · Event %d · Record %d", r.Provider.Name, r.ID, r.Record), level})
	}
	if cursor != "" && len(out) > 0 {
		out = slices.Insert(out, 0, Event{out[0].Time, "Collector", "Previous log record missing from query window. Timeline may have a gap.", "Warning"})
	}
	return out, next, nil
}
