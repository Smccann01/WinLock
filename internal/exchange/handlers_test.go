package exchange

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"winlock/internal/evidence"
)

func TestExchangeHandlers(t *testing.T) {
	root := os.Getenv("WINLOCK_EXCHANGE_TEST_ROOT")
	if root == "" {
		t.Skip("requires local HoneyMesh Exchange checkout with dependencies")
	}
	file, err := filepath.Abs("testdata/handlers.cjs")
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "test.db")
	var enc *json.Encoder
	var dec *json.Decoder
	var stop func()
	start := func() {
		cmd := exec.CommandContext(t.Context(), "node", file)
		cmd.Dir = root
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "DATABASE_URL=file:" + db}
		cmd.Stderr = os.Stderr
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		output, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		stop = func() {
			input.Close()
			if err := cmd.Wait(); err != nil {
				t.Error(err)
			}
			stop = nil
		}
		enc, dec = json.NewEncoder(input), json.NewDecoder(output)
	}
	start()
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	call := func(v any) *http.Response {
		if err := enc.Encode(v); err != nil {
			t.Fatal(err)
		}
		var out struct {
			Status  int
			Headers map[string]string
			Body    string
		}
		if err := dec.Decode(&out); err != nil {
			t.Fatal(err)
		}
		h := http.Header{}
		for k, v := range out.Headers {
			h.Set(k, v)
		}
		return &http.Response{StatusCode: out.Status, Header: h, Body: io.NopCloser(strings.NewReader(out.Body))}
	}
	action := func(name string) { call(map[string]string{"action": name}) }
	client := hostedClient()
	client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		var body []byte
		if r.Body != nil {
			body, _ = io.ReadAll(r.Body)
		}
		h := map[string]string{}
		for k := range r.Header {
			h[k] = r.Header.Get(k)
		}
		return call(map[string]any{"path": r.URL.RequestURI(), "headers": h, "method": r.Method, "body": string(body)}), nil
	})
	ctx := t.Context()
	enroll := func() string {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "secrets"), 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := membershipRequest(ctx, dir, "checkout", client); err != nil {
			t.Fatal(err)
		}
		if _, err := membershipRequest(ctx, dir, "activate", client); !errors.Is(err, errUnpaid) {
			t.Fatal(err)
		}
		action("pay")
		if _, err := membershipRequest(ctx, dir, "activate", client); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	publisher, receiver := enroll(), enroll()
	const ip = "11.22.33.44"
	data := fmt.Sprintf(`{"at":%q,"action":"installed WinLock %s local-only"}`, time.Now().UTC().Format(time.RFC3339), ip)
	if err := os.WriteFile(filepath.Join(publisher, "response.jsonl"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"pending", "duplicate"} {
		if got, err := share(ctx, publisher, ip, true, client); err != nil || got != want {
			t.Fatal(got, err)
		}
	}
	var sample evidence.Sample
	check := func(dir string, n int, fail bool) {
		t.Helper()
		c, err := LoadHosted(dir)
		if err != nil {
			t.Fatal(err)
		}
		feed, err := c.snapshot(ctx, client.Transport, &sample)
		reviewed := sample.ReviewedBans
		if n == 1 && !sample.ReviewedUntil[ip].After(time.Now()) {
			t.Fatal("missing TTL")
		}
		if (err != nil) != fail || len(reviewed) != n || n == 1 && reviewed[0] != ip || len(feed) != 0 {
			t.Fatal(err, reviewed, feed)
		}
	}
	check(receiver, 0, false)
	action("approve")
	check(publisher, 0, false)
	check(receiver, 1, false)
	action("disable")
	check(receiver, 0, true)
	action("enable")
	action("expire")
	check(receiver, 0, false)
	action("renew")
	check(receiver, 1, false)
	action("retract")
	check(receiver, 0, false)
	stop()
	start()
	check(receiver, 0, false)
	action("cancel")
	check(receiver, 0, true)
	if _, err := share(ctx, publisher, ip, true, client); !errors.Is(err, errUnpaid) {
		t.Fatal(err)
	}
}
