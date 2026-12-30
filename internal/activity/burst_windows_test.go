package activity

import (
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// Historical replay of process and connection events only. The live directory
// stream and the timing of subscription delivery are outside this test.
func TestActivityReplay(t *testing.T) {
	start := os.Getenv("WINLOCK_ACTIVITY_START")
	if start == "" {
		t.Skip("requires a retained Security burst")
	}
	at, err := time.Parse(time.RFC3339, start)
	if err != nil {
		t.Fatal(err)
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	q := fmt.Sprintf("/q:*[System[(EventID=4688 or EventID=4689 or EventID=5156) and TimeCreated[@SystemTime>='%s' and @SystemTime<'%s']]]", at.UTC().Format(time.RFC3339), at.UTC().Add(time.Minute).Format(time.RFC3339))
	raw, err := exec.CommandContext(t.Context(), filepath.Join(sys, "wevtutil.exe"), "qe", "Security", q, "/c:513", "/rd:false", "/f:xml", "/e:Events", "/uni:true").Output()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Items []struct {
			Body string `xml:",innerxml"`
		} `xml:"Event"`
	}
	if err = xml.Unmarshal(decodeWide(raw), &doc); err != nil {
		t.Fatal(err)
	}
	s := new(Stream)
	n := 0
	for _, item := range doc.Items {
		event, err := parse([]byte("<Event>" + item.Body + "</Event>"))
		if err != nil {
			t.Fatal(err)
		}
		if event.Source != "" {
			n++
		}
		s.add(event, "")
	}
	a := s.Read(true)
	t.Logf("Security records %d, eligible %d, saved %d, dropped %d", len(doc.Items), n, len(a.Events), a.Dropped)
	if len(doc.Items) > 512 || n <= 256 || len(a.Events) != n || a.Dropped != 0 {
		t.Fatal("incomplete burst proof")
	}
}

func decodeWide(data []byte) []byte {
	var words []uint16
	for len(data) >= 2 {
		words = append(words, binary.LittleEndian.Uint16(data))
		data = data[2:]
	}
	text := strings.Trim(string(utf16.Decode(words)), "\ufeff\x00")
	if i := strings.Index(text, "<Events"); i >= 0 {
		text = text[i:]
	}
	return []byte(text)
}
