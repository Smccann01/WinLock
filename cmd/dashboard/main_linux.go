// The Linux console keeps all HoneyMesh credentials on the Go side.
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"winlock/internal/evidence"
	"winlock/internal/exchange"
	"winlock/internal/telemetry"
)

//go:embed dist
var assets embed.FS

type honeyEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Attacker  string    `json:"attacker"`
	Node      string    `json:"node"`
	Service   string    `json:"service"`
	Type      string    `json:"type"`
}
type bridge struct {
	cases              *caseStore
	dir, origin, token string
	fleet              *sql.DB
}
type overview struct {
	Cases   bool
	Live    []liveMatch
	Devices []telemetry.Device
	Reports []evidence.View
	Events  []honeyEvent
	Issues  []string
}

func (b bridge) events(ctx context.Context) ([]honeyEvent, error) {
	if b.origin == "" {
		return nil, nil
	}
	if !exchange.ValidOrigin(b.origin) && !localHTTP(b.origin) {
		return nil, errors.New("invalid HoneyMesh origin")
	}
	if b.token == "" {
		return nil, errors.New("HM_ADMIN_TOKEN missing")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", b.origin+"/api/events", nil)
	if err != nil {
		return nil, errors.New("invalid events URL")
	}
	req.Header.Set("X-Honey-Token", b.token)
	client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("HoneyMesh connection failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HoneyMesh events returned %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (8<<20)+1))
	var rows []honeyEvent
	if err != nil || len(data) > 8<<20 || json.Unmarshal(data, &rows) != nil || len(rows) > 500 {
		return nil, errors.New("invalid HoneyMesh events response")
	}
	for i, r := range rows {
		ip, err := netip.ParseAddr(r.Attacker)
		if err != nil || r.Timestamp.IsZero() || len(r.Node)+len(r.Service)+len(r.Type) > 2048 {
			return nil, errors.New("invalid HoneyMesh event metadata")
		}
		rows[i].Attacker = ip.Unmap().String()
	}
	return rows, nil
}
func localHTTP(origin string) bool {
	addr, err := netip.ParseAddrPort(strings.TrimPrefix(origin, "http://"))
	return err == nil && addr.Addr().IsLoopback() && origin == "http://"+addr.String()
}
func (b bridge) read(ctx context.Context) overview {
	var o overview
	o.Cases = b.cases != nil
	if b.fleet != nil {
		devices, err := telemetry.Devices(b.fleet)
		if err != nil {
			o.Issues = append(o.Issues, "Cannot read telemetry database")
		} else {
			o.Devices = devices
		}
	}
	rows, err := b.events(ctx)
	if err != nil {
		o.Issues = append(o.Issues, err.Error())
	}
	o.Events = rows
	if b.fleet != nil {
		matches, limited, e := liveMatches(ctx, b.fleet, rows, time.Now().UTC())
		if e != nil {
			o.Issues = append(o.Issues, "Cannot correlate receiver records")
		} else {
			o.Live = matches
		}
		if limited {
			o.Issues = append(o.Issues, "Live matches limited to 500 recent samples and 100 results")
		}
	}
	if b.dir == "" {
		return o
	}
	entries, err := os.ReadDir(b.dir)
	if err != nil {
		o.Issues = append(o.Issues, "Cannot read report directory")
		return o
	}
	budget := int64(32 << 20)
	for _, item := range entries {
		if !strings.HasSuffix(item.Name(), ".json") || !item.Type().IsRegular() {
			continue
		}
		info, err := item.Info()
		if err != nil || info.Size() > budget || len(o.Reports) >= 30 {
			o.Issues = append(o.Issues, "Report limits reached")
			break
		}
		budget -= info.Size()
		data, err := os.ReadFile(filepath.Join(b.dir, item.Name()))
		var doc struct {
			evidence.View
			Synthetic bool
			Snapshot  *evidence.View
		}
		if err != nil || json.Unmarshal(data, &doc) != nil || doc.Synthetic {
			o.Issues = append(o.Issues, "Rejected report "+item.Name())
			continue
		}
		if doc.Snapshot != nil {
			doc.View = *doc.Snapshot
		}
		if doc.Latest.Host == "" || doc.Latest.At.IsZero() {
			o.Issues = append(o.Issues, "Invalid report "+item.Name())
			continue
		}
		o.Reports = append(o.Reports, doc.View)
	}
	return o
}
func (b bridge) handler(host, key string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; style-src 'self' 'unsafe-inline'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Host == host && r.Method == "POST" && r.URL.Path == key+"cases" {
			b.writeCase(w, r)
			return
		}
		if r.Host != host || r.Method != "GET" || !strings.HasPrefix(r.URL.Path, key) {
			http.NotFound(w, r)
			return
		}
		switch name := strings.TrimPrefix(r.URL.Path, key); name {
		case "cases":
			if b.cases == nil {
				http.NotFound(w, r)
				return
			}
			list, err := b.cases.list()
			if err != nil {
				w.WriteHeader(503)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"Analyst": b.cases.analyst, "Items": list})
		case "data":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(b.read(r.Context()))
		case "", "app.js", "app.css":
			if name == "" {
				name = "index.html"
			}
			data, err := assets.ReadFile("dist/" + name)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			if name == "index.html" {
				data = []byte(strings.Replace(string(data), "<html ", "<html data-bridge='true' ", 1))
			}
			w.Header().Set("Content-Type", map[string]string{"index.html": "text/html; charset=utf-8", "app.js": "text/javascript", "app.css": "text/css"}[name])
			w.Write(data)
		default:
			http.NotFound(w, r)
		}
	})
}
func main() {
	var b bridge
	flag.StringVar(&b.dir, "reports", "", "directory of WinLock JSON reports")
	flag.StringVar(&b.origin, "honey", "", "HoneyMesh dashboard origin (uses HM_ADMIN_TOKEN)")
	fleet := flag.String("fleet", "", "read-only path to a local receiver fleet.db")
	cases := flag.String("cases", "", "private SQLite case file (read only unless -analyst is provided)")
	analyst := flag.String("analyst", "", "operator name for case writes")
	flag.Parse()
	if *cases != "" {
		var err error
		b.cases, err = openCases(*cases, strings.TrimSpace(*analyst))
		if err != nil {
			log.Fatal(err)
		}
		defer b.cases.db.Close()
	}
	if *fleet != "" {
		path, err := filepath.Abs(*fleet)
		if err != nil {
			log.Fatal(err)
		}
		uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=busy_timeout(3000)"}
		b.fleet, err = sql.Open("sqlite", uri.String())
		if err != nil {
			log.Fatal(err)
		}
		if err = b.fleet.Ping(); err != nil {
			log.Fatal(err)
		}
		defer b.fleet.Close()
	}
	if b.dir == "" && b.origin == "" && b.fleet == nil && b.cases == nil {
		flag.Usage()
		return
	}
	b.token = os.Getenv("HM_ADMIN_TOKEN")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	host := listener.Addr().String()
	key := "/" + rand.Text() + "/"
	fmt.Printf("Open http://%s%s locally. Keep this URL private. Ctrl+C stops the console.\n", host, key)
	server := http.Server{Handler: b.handler(host, key), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second}
	log.Fatal(server.Serve(listener))
}
