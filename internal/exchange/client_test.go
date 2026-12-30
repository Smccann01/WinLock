package exchange

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProtocolVector(t *testing.T) {
	secret := "hm-protocol-v1-test-secret-not-production"
	stamp := "2026-11-05T08:00:00.000Z"
	body := `{"attackerIp":"203.0.113.7","ttl":120}`
	if sign(secret, "POST", "/api/hm/publish-ban?sample=1", stamp, "fixture-nonce-001", body) != "c6a80cc213d54ac15618634c9ca4a2c798cbb71ad1f526297a0c331c79f5eaed" || sign(secret, "response", "200", stamp, hash([]byte(body))) != "eeee4b1733fa1cf824fbf046675c4b269ef500428e9288483801ad587d8f7952" {
		t.Fatal("HoneyMesh v1 signature drift")
	}
}

func TestPull(t *testing.T) {
	for _, mode := range []string{"ok", "kill", "stale", "tamper", "incomplete", "redirect", "retracted"} {
		t.Run(mode, func(t *testing.T) {
			const secret = "test-only"
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h := r.Header
				nonce := h.Get("X-HM-Nonce")
				if len(nonce) != 32 || r.Method != "GET" || h.Get("X-HM-Node-Id") != "test" || h.Get("X-HM-Body-SHA256") != hash(nil) || h.Get("X-HM-Signature") != sign(secret, "GET", r.RequestURI, h.Get("X-HM-Timestamp"), nonce, "") {
					t.Error("request signature")
					return
				}
				at := time.Now().UTC()
				if mode == "stale" {
					at = at.Add(-6 * time.Minute)
				}
				ts := at.Format(time.RFC3339Nano)
				var body string
				switch r.RequestURI {
				case "/api/hm/config":
					if mode == "redirect" {
						http.Redirect(w, r, "/not-allowed", 302)
						return
					}
					body = fmt.Sprintf(`{"sharingEnabled":true,"exchangeKillSwitch":%t,"licenseStatus":"active"}`, mode == "kill")
				case "/api/hm/attack-snapshot?trustThreshold=80":
					if mode == "kill" || mode == "stale" {
						t.Error("policy ignored")
					}
					records := `[{"attackerIp":"203.0.113.42","status":"approved","confidence":96,"ttl":90},{"attackerIp":"203.0.113.43","status":"pending","confidence":95,"ttl":90}]`
					if mode == "retracted" {
						records = "[]"
					}
					body = fmt.Sprintf(`{"complete":%t,"asOf":%q,"records":%s}`, mode != "incomplete", ts, records)
				default:
					t.Error("unexpected request")
					return
				}
				digest := hash([]byte(body))
				w.Header().Set("X-HM-Response-Timestamp", ts)
				w.Header().Set("X-HM-Response-Body-SHA256", digest)
				w.Header().Set("X-HM-Response-Signature", sign(secret, "response", "200", ts, digest))
				if mode == "tamper" {
					body += " "
				}
				fmt.Fprint(w, body)
			}))
			defer srv.Close()
			feed, err := (Config{srv.URL, "test", secret}).pull(context.Background(), srv.Client().Transport)
			if mode == "ok" {
				if err != nil || len(feed) != 1 || feed["203.0.113.42"] != 96 {
					t.Fatal(err, feed)
				}
			} else if mode == "retracted" {
				if err != nil || len(feed) != 0 {
					t.Fatal(err, feed)
				}
			} else if err == nil {
				t.Fatal("unexpected success")
			}
		})
	}
}
