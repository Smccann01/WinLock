// Package activity keeps bounded, local-only activity between inventory snapshots.
package activity

import (
	"encoding/xml"
	"fmt"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"winlock/internal/evidence"
)

// Bound memory per inventory interval while accommodating short audit bursts.
const eventLimit = 512

type Stream struct {
	mu    sync.Mutex
	state evidence.Activity
}

func (s *Stream) status(audit bool, status string, gap bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if audit {
		s.state.Security = status
	} else {
		s.state.Directory = status
	}
	if gap {
		s.state.Gaps++
	}
}
func (s *Stream) add(e evidence.Event, bookmark string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if bookmark != "" {
		s.state.Bookmark = bookmark
	}
	if e.Source == "" {
		return
	}
	if len(s.state.Events) >= eventLimit {
		s.state.Dropped++
		return
	}
	s.state.Events = append(s.state.Events, e)
}
func (s *Stream) Read(drain bool) evidence.Activity {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.state
	if drain {
		s.state.Events = nil
		s.state.Dropped = 0
		s.state.Gaps = 0
	}
	return a
}
func (s *Stream) files(done <-chan struct{}, dir string) {
	w, err := fsnotify.NewWatcher()
	if err == nil {
		defer w.Close()
		err = w.Add(dir)
	}
	if err != nil {
		s.status(false, "Unavailable", true)
		return
	}
	s.status(false, "Watching", false)
	for {
		select {
		case <-done:
			return
		case e, ok := <-w.Events:
			if !ok {
				s.status(false, "Stopped", true)
				return
			}
			s.add(evidence.Event{Time: time.Now().UTC(), Source: "File", Level: "Info", Detail: e.Op.String() + " · " + base(e.Name)}, "")
		case _, ok := <-w.Errors:
			if !ok {
				s.status(false, "Stopped", true)
				return
			}
			s.status(false, "Watching", true)
		}
	}
}
func base(v string) string { return path.Base(strings.ReplaceAll(v, "\\", "/")) }

// Select only the basename, PID and TCP tuple. Never retain command lines or raw XML.
func parse(data []byte) (evidence.Event, error) {
	var x struct {
		ID      int `xml:"System>EventID"`
		Created struct {
			At time.Time `xml:"SystemTime,attr"`
		} `xml:"System>TimeCreated"`
		Fields []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"EventData>Data"`
	}
	var e evidence.Event
	if err := xml.Unmarshal(data, &x); err != nil {
		return e, err
	}
	f := map[string]string{}
	for _, d := range x.Fields {
		f[d.Name] = d.Value
	}
	label, image, id := "Exited", f["ProcessName"], f["ProcessId"]
	switch x.ID {
	case 4688:
		label, image, id = "Started", f["NewProcessName"], f["NewProcessId"]
	case 4689:
	case 5156:
		if f["Protocol"] != "6" {
			return e, nil
		}
		label, image, id = "TCP allowed", f["Application"], f["ProcessID"]
	default:
		return e, fmt.Errorf("unexpected event")
	}
	pid, err := strconv.ParseUint(id, 0, 32)
	if err != nil || x.Created.At.IsZero() || image == "" {
		return e, fmt.Errorf("invalid audit event")
	}
	e = evidence.Event{Time: x.Created.At.UTC(), Source: "Process", Level: "Info", Detail: fmt.Sprintf("%s · %s · PID %d", label, base(image), pid)}
	if x.ID == 5156 {
		e.Source = "TCP"
		for _, key := range []string{"Source", "Dest"} {
			ip, err := netip.ParseAddr(f[key+"Address"])
			port, pErr := strconv.ParseUint(f[key+"Port"], 10, 16)
			if err != nil || pErr != nil {
				return evidence.Event{}, fmt.Errorf("invalid tuple")
			}
			e.Detail += " · " + key + " " + netip.AddrPortFrom(ip, uint16(port)).String()
		}
	}
	return e, nil
}
