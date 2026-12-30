// Package exchange implements the HoneyMesh machine API v1.
package exchange

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"winlock/internal/evidence"
)

type Config struct {
	Origin, NodeID, Secret string
}

func ValidOrigin(origin string) bool {
	u, err := url.Parse(origin)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && origin == "https://"+u.Host
}

func sign(secret string, parts ...string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	io.WriteString(mac, strings.Join(parts, "\n"))
	return hex.EncodeToString(mac.Sum(nil))
}
func hash(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func (c Config) request(ctx context.Context, client *http.Client, path string, body []byte, out any) error {
	method := "GET"
	if body != nil {
		method = "POST"
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Origin+path, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid Exchange request")
	}
	var salt [16]byte
	rand.Read(salt[:])
	nonce := hex.EncodeToString(salt[:])
	stamp := time.Now().UTC().Format(time.RFC3339)
	req.Header.Set("X-HM-Node-Id", c.NodeID)
	req.Header.Set("X-HM-Timestamp", stamp)
	req.Header.Set("X-HM-Nonce", nonce)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-HM-Body-SHA256", hash(body))
	req.Header.Set("X-HM-Signature", sign(c.Secret, method, path, stamp, nonce, string(body)))
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("Exchange connection failed")
	}
	defer resp.Body.Close()
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) > limit {
		return errors.New("invalid Exchange body size")
	}
	ts := resp.Header.Get("X-HM-Response-Timestamp")
	at, err := time.Parse(time.RFC3339, ts)
	if err != nil || time.Since(at).Abs() > 5*time.Minute {
		return errors.New("missing or stale Exchange timestamp")
	}
	digest := hash(data)
	mac := sign(c.Secret, "response", fmt.Sprint(resp.StatusCode), ts, digest)
	if digest != resp.Header.Get("X-HM-Response-Body-SHA256") || !hmac.Equal([]byte(mac), []byte(resp.Header.Get("X-HM-Response-Signature"))) {
		return errors.New("Exchange signature verification failed")
	}
	if resp.StatusCode == 402 {
		return errUnpaid
	}
	if (body == nil && resp.StatusCode != 200) || (body != nil && resp.StatusCode != 201 && resp.StatusCode != 202) {
		return fmt.Errorf("Exchange returned %d", resp.StatusCode)
	}
	if json.Unmarshal(data, out) != nil {
		return errors.New("invalid Exchange JSON")
	}
	return nil
}

func (c Config) Pull(ctx context.Context) (map[string]float64, error) {
	return c.pull(ctx, http.DefaultTransport)
}

func (c Config) pull(ctx context.Context, transport http.RoundTripper) (map[string]float64, error) {
	return c.snapshot(ctx, transport, nil)
}
func (c Config) PullReviewed(ctx context.Context, reviewed *evidence.Sample) (map[string]float64, error) {
	return c.snapshot(ctx, http.DefaultTransport, reviewed)
}
func (c Config) snapshot(ctx context.Context, transport http.RoundTripper, reviewed *evidence.Sample) (map[string]float64, error) {
	if reviewed != nil {
		reviewed.ReviewedBans = nil
		reviewed.ReviewedUntil = nil
	}
	if !ValidOrigin(c.Origin) || strings.TrimSpace(c.NodeID) == "" || strings.TrimSpace(c.Secret) == "" {
		return nil, errors.New("invalid Exchange settings")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if err := c.allowed(ctx, client); err != nil {
		return nil, err
	}
	var snap struct {
		ReviewedBans []evidence.Indicator
		Complete     bool
		Records      []evidence.Indicator
		AsOf         time.Time
	}
	if err := c.request(ctx, client, "/api/hm/attack-snapshot?trustThreshold=80", nil, &snap); err != nil {
		return nil, err
	}
	now := time.Now()
	if !snap.Complete || snap.Records == nil || len(snap.Records) > 2500 || snap.AsOf.After(now) || now.Sub(snap.AsOf) > 5*time.Minute {
		return nil, errors.New("stale or incomplete Exchange snapshot")
	}
	approved := make([]evidence.Indicator, 0, len(snap.Records))
	for _, r := range snap.Records {
		if r.Status == "approved" {
			approved = append(approved, r)
		}
	}
	if reviewed != nil && c.Origin == Hosted {
		reviewed.ReviewedUntil = map[string]time.Time{}
		for _, r := range snap.ReviewedBans {
			ip, err := netip.ParseAddr(r.IP)
			if err == nil && publicIP(ip) && r.Status == "approved" && r.TTL > 0 && r.TTL <= 60 && now.Before(snap.AsOf.Add(time.Duration(r.TTL)*time.Second)) {
				reviewed.ReviewedBans = append(reviewed.ReviewedBans, ip.String())
				reviewed.ReviewedUntil[ip.String()] = snap.AsOf.Add(time.Duration(r.TTL) * time.Second)
			}
		}
	}
	return evidence.MatchForSample(approved, snap.AsOf, now, reviewed), nil
}

func (c Config) allowed(ctx context.Context, client *http.Client) error {
	var policy struct {
		SharingEnabled     bool
		ExchangeKillSwitch *bool
		LicenseStatus      string
		WinlockSeat        bool
	}
	if err := c.request(ctx, client, "/api/hm/config", nil, &policy); err != nil {
		return err
	}
	if !policy.SharingEnabled || policy.ExchangeKillSwitch == nil || *policy.ExchangeKillSwitch || policy.LicenseStatus != "active" {
		return errors.New("Exchange sharing unavailable")
	}
	if c.Origin == Hosted && !policy.WinlockSeat {
		return errUnpaid
	}
	return nil
}
