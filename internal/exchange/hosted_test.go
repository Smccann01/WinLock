package exchange

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHostedMembershipAndSharing(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "secrets"), 0700); err != nil {
		t.Fatal(err)
	}
	paid := false
	published := 0
	secret := strings.Repeat("s", 40)
	var deviceKey string
	client := hostedClient()
	client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "honeymesh.io" || r.URL.Scheme != "https" {
			t.Fatal(r.URL)
		}
		body, _ := io.ReadAll(r.Body)
		response := func(code int, text string) *http.Response {
			h := make(http.Header)
			stamp := time.Now().UTC().Format(time.RFC3339Nano)
			digest := hash([]byte(text))
			h.Set("X-HM-Response-Timestamp", stamp)
			h.Set("X-HM-Response-Body-SHA256", digest)
			h.Set("X-HM-Response-Signature", sign(secret, "response", fmt.Sprint(code), stamp, digest))
			return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(text))}
		}
		if r.URL.String() == membership {
			var p struct {
				Key, Action, Signature, Nonce string
				Time                          int64
			}
			if err := json.Unmarshal(body, &p); err != nil {
				t.Fatal(err)
			}
			pk, _ := hex.DecodeString(p.Key)
			sig, _ := hex.DecodeString(p.Signature)
			message := strings.Join([]string{"winlock-v1", membership, p.Action, p.Key, fmt.Sprint(p.Time), p.Nonce}, "\n")
			if !ed25519.Verify(pk, []byte(message), sig) || deviceKey != "" && deviceKey != p.Key {
				t.Fatal("invalid proof")
			}
			deviceKey = p.Key
			switch p.Action {
			case "checkout":
				return response(200, `{"url":"https://checkout.stripe.com/c/pay/test"}`), nil
			case "manage":
				return response(200, `{"url":"https://billing.stripe.com.invalid/test"}`), nil
			}
			if !paid {
				return response(402, "{}"), nil
			}
			return response(200, fmt.Sprintf(`{"nodeId":"wl-%s","secret":%q}`, hash([]byte(p.Key)), secret)), nil
		}
		h := r.Header
		if h.Get("X-HM-Signature") != sign(secret, r.Method, r.URL.RequestURI(), h.Get("X-HM-Timestamp"), h.Get("X-HM-Nonce"), string(body)) || h.Get("X-HM-Body-SHA256") != hash(body) {
			t.Fatal("wrong request signature")
		}
		if r.URL.Path == "/api/hm/config" {
			if !paid {
				return response(402, "{}"), nil
			}
			return response(200, `{"sharingEnabled":true,"exchangeKillSwitch":false,"licenseStatus":"active","winlockSeat":true}`), nil
		}
		if r.URL.Path != "/api/hm/publish-ban" || r.Method != "POST" || bytes.Contains(body, []byte("private-log-reference")) || !bytes.Contains(body, []byte(`"payloadShared":false`)) {
			t.Fatal("unexpected outgoing data")
		}
		published++
		return response(201, `{"status":"pending"}`), nil
	})
	ctx := t.Context()
	if _, err := membershipRequest(ctx, dir, "checkout", client); err != nil {
		t.Fatal(err)
	}
	if _, err := membershipRequest(ctx, dir, "activate", client); !errors.Is(err, errUnpaid) {
		t.Fatal(err)
	}
	if _, err := LoadHosted(dir); !os.IsNotExist(err) {
		t.Fatal("unpaid credential")
	}
	paid = true
	if _, err := membershipRequest(ctx, dir, "activate", client); err != nil {
		t.Fatal(err)
	}
	if _, err := membershipRequest(ctx, dir, "manage", client); err == nil {
		t.Fatal("unsafe redirect")
	}
	data := fmt.Sprintf(`{"at":%q,"action":"installed WinLock 11.22.33.44 private-log-reference"}`, time.Now().UTC().Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(dir, "response.jsonl"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"10.0.0.1", "203.0.113.42", "11.22.33.45"} {
		if _, err := share(ctx, dir, ip, true, client); err == nil {
			t.Fatal(ip)
		}
	}
	if _, err := share(ctx, dir, "11.22.33.44", false, client); err != nil || published != 0 {
		t.Fatal(err)
	}
	if value, err := share(ctx, dir, "11.22.33.44", true, client); err != nil || value != "pending" || published != 1 {
		t.Fatal(err, value)
	}
	paid = false
	if _, err := share(ctx, dir, "11.22.33.44", true, client); !errors.Is(err, errUnpaid) || published != 1 {
		t.Fatal("expired seat", err)
	}
}
