package exchange

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const Hosted = "https://honeymesh.io"
const Subscribe = Hosted + "/subscribe"
const membership = Hosted + "/api/hm/winlock"

var errUnpaid = errors.New("HoneyMesh Exchange membership required or payment still pending")

func hostedClient() *http.Client {
	return &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func LoadHosted(dir string) (Config, error) {
	b, err := os.ReadFile(filepath.Join(dir, "secrets", "hosted.json"))
	if err != nil {
		return Config{}, err
	}
	var c Config
	if json.Unmarshal(b, &c) != nil || c.Origin != Hosted || !strings.HasPrefix(c.NodeID, "wl-") || c.Secret == "" {
		return Config{}, errors.New("invalid hosted credential")
	}
	return c, nil
}

func Membership(ctx context.Context, dir, action string) (string, error) {
	return membershipRequest(ctx, dir, action, hostedClient())
}
func membershipRequest(ctx context.Context, dir, action string, client *http.Client) (string, error) {
	if action != "checkout" && action != "manage" && action != "activate" {
		return "", errors.New("invalid membership action")
	}
	folder := filepath.Join(dir, "secrets")
	file := filepath.Join(folder, "membership.key")
	seed, err := os.ReadFile(file)
	if os.IsNotExist(err) && action == "checkout" {
		seed = make([]byte, ed25519.SeedSize)
		rand.Read(seed)
		f, e := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return "", e
		}
		_, e = f.Write(seed)
		err = errors.Join(e, f.Sync(), f.Close())
	}
	if err != nil || len(seed) != ed25519.SeedSize {
		return "", errors.New("membership key unavailable. Start with Subscribe on this installation")
	}
	private := ed25519.NewKeyFromSeed(seed)
	key := hex.EncodeToString(private.Public().(ed25519.PublicKey))
	salt := make([]byte, 16)
	rand.Read(salt)
	nonce := hex.EncodeToString(salt)
	now := time.Now().Unix()
	message := strings.Join([]string{"winlock-v1", membership, action, key, fmt.Sprint(now), nonce}, "\n")
	signature := hex.EncodeToString(ed25519.Sign(private, []byte(message)))
	raw, err := json.Marshal(map[string]any{"action": action, "key": key, "time": now, "nonce": nonce, "signature": signature})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", membership, bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("cannot reach HoneyMesh Exchange")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 402:
		return "", errUnpaid
	case 409:
		return "", errors.New("membership may already be active. Select Activate")
	case 404, 503:
		return "", errors.New("hosted WinLock enrollment unavailable. Local monitoring remains free")
	case 200:
	default:
		return "", fmt.Errorf("membership request failed (%d)", resp.StatusCode)
	}
	var result struct{ URL, NodeID, Secret string }
	if json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&result) != nil {
		return "", errors.New("invalid membership reply")
	}
	if action != "activate" {
		host := "checkout.stripe.com"
		if action == "manage" {
			host = "billing.stripe.com"
		}
		u, err := url.Parse(result.URL)
		if err != nil || u.Scheme != "https" || u.Host != host || u.User != nil || u.Path == "" {
			return "", errors.New("unexpected billing URL")
		}
		return result.URL, nil
	}
	if result.NodeID != "wl-"+hash([]byte(key)) || len(result.Secret) < 32 {
		return "", errors.New("invalid enrollment credential")
	}
	c := Config{Hosted, result.NodeID, result.Secret}
	if err = c.allowed(ctx, client); err != nil {
		return "", err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(folder, ".membership-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return "", err
	}
	return "", os.Rename(tmp.Name(), filepath.Join(folder, "hosted.json"))
}

func publicIP(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, block := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32"} {
		if netip.MustParsePrefix(block).Contains(ip) {
			return false
		}
	}
	return true
}

// A correlation or imported report is never evidence of a locally installed ban.
func Share(ctx context.Context, dir, ip string, approve bool) (string, error) {
	return share(ctx, dir, ip, approve, hostedClient())
}
func share(ctx context.Context, dir, target string, approve bool, client *http.Client) (string, error) {
	ip, err := netip.ParseAddr(target)
	if err != nil || !publicIP(ip) {
		return "", errors.New("only a public IP can be submitted")
	}
	f, err := os.Open(filepath.Join(dir, "response.jsonl"))
	if err != nil {
		return "", errors.New("no local ban history")
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	var evidenceID string
	for scan.Scan() {
		var entry struct {
			At     time.Time
			Action string
		}
		if json.Unmarshal(scan.Bytes(), &entry) != nil {
			continue
		}
		age := time.Since(entry.At)
		if age >= 0 && age <= 5*time.Minute && strings.HasPrefix(entry.Action, "installed WinLock "+ip.String()+" ") {
			evidenceID = hash(scan.Bytes())
		}
	}
	if err = scan.Err(); err != nil {
		return "", err
	}
	if evidenceID == "" {
		return "", errors.New("no matching WinLock restriction installed in the past five minutes")
	}
	if !approve {
		return "Submit " + ip.String() + " as a 60-second temporary ban for moderation with a hashed reference. No raw logs or process data.", nil
	}
	c, err := LoadHosted(dir)
	if err != nil {
		return "", errUnpaid
	}
	if err = c.allowed(ctx, client); err != nil {
		return "", err
	}
	body, err := json.Marshal(map[string]any{"attackerIp": ip.StringExpanded(), "attackType": "ADMIN_RESTRICTION", "port": 0, "service": "WinLock", "confidence": 60, "ttl": 60, "reason": "Administrator-reviewed local restriction", "actionTaken": "temporary_ban", "mode": "suggested", "evidence": map[string]any{"evidenceLevel": "sanitized", "payloadShared": false, "evidenceHash": evidenceID}})
	if err != nil {
		return "", err
	}
	var result struct{ Status string }
	if err = c.request(ctx, client, "/api/hm/publish-ban", body, &result); err != nil {
		return "", err
	}
	switch result.Status {
	case "approved", "pending", "quarantined", "duplicate":
		return result.Status, nil
	}
	return "", errors.New("unexpected moderation status")
}
