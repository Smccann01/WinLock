package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"
	"winlock/internal/layout"
	"winlock/internal/telemetry"

	"winlock/internal/evidence"
)

var version = "development"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 1 && args[0] == "version" {
		fmt.Println(version)
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir, err := layout.State(filepath.Dir(exe))
	if err != nil {
		return err
	}
	if len(args) > 0 && args[0] == "live" {
		return live(dir, args[1:])
	}
	if len(args) == 1 && args[0] == "verify-rollback" {
		return verifyLast(dir)
	}
	if len(args) == 2 && (args[0] == "enroll" || args[0] == "rotate") {
		return telemetry.Enroll(context.Background(), args[1], filepath.Join(dir, "secrets", "device.json"), args[0] == "rotate", false)
	}
	if len(args) == 2 && args[0] == "repair-policy" && args[1] == "--approve" {
		return repair(dir)
	}
	if len(args) < 1 {
		return errors.New("expected enroll FILE, rotate FILE, audit, export, verify-rollback, restrict IP [--approve], or repair-policy --approve")
	}
	path := filepath.Join(dir, "data", "observe.db")
	if _, err := os.Stat(path); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err = db.Exec("PRAGMA query_only=1"); err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	switch args[0] {
	case "audit":
		a, err := evidence.AuditAll(db)
		if err != nil {
			return err
		}
		return enc.Encode(a)
	case "export", "restrict":
		v, err := evidence.Read(db)
		if err != nil {
			return err
		}
		if args[0] == "export" {
			return enc.Encode(v)
		}
		if len(args) != 2 && (len(args) != 3 || args[2] != "--approve" && args[2] != "--approve-pipe") {
			return errors.New("restrict IP [--approve]")
		}
		ip, err := plan(v.Latest, args[1], time.Now())
		if err != nil {
			return err
		}
		safe, err := loadSafety(dir)
		if err != nil {
			return err
		}
		if err = safe.check(ip, v.Latest.Network, nil); err != nil {
			return err
		}
		if err = preflight(dir, ip, safe); err != nil {
			return err
		}
		fmt.Printf("Recovery endpoint %s. Approval checks connectivity before, during and after the restriction.\n", safe.Recovery)
		fmt.Printf("Block new outbound connections to %s across all applications for 60 seconds. Ctrl+C releases early. Evidence from %s.\n", ip, v.Latest.At)
		if len(args) == 2 {
			return nil
		}
		return restrict(dir, ip, v.Latest.At, safe, args[2] == "--approve-pipe")
	}
	return errors.New("unknown command")
}

func plan(s evidence.Sample, target string, now time.Time) (netip.Addr, error) {
	ip, err := netip.ParseAddr(target)
	if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" || now.Before(s.At) || now.Sub(s.At) > 2*time.Minute {
		return netip.Addr{}, errors.New("requires a recent snapshot and one non-private unicast IP")
	}
	for _, row := range s.Network {
		remote, err := netip.ParseAddrPort(row.Remote)
		if err == nil && remote.Port() != 0 && remote.Addr() == ip {
			return ip, nil
		}
	}
	return netip.Addr{}, errors.New("IP absent from latest TCP peers")
}

func audit(dir, action string) error {
	f, err := os.OpenFile(filepath.Join(dir, "response.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = json.NewEncoder(f).Encode(map[string]string{"at": time.Now().UTC().Format(time.RFC3339), "action": action}); err != nil {
		return err
	}
	return f.Sync()
}

func repair(dir string) error {
	path := filepath.Join(dir, "policy.json")
	old, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if evidence.ValidatePolicy(old) == nil {
		return errors.New("policy already valid")
	}
	if err == nil {
		backup, err := os.CreateTemp(dir, "policy-backup-*.json")
		if err != nil {
			return err
		}
		_, writeErr := backup.Write(old)
		if err = errors.Join(writeErr, backup.Close()); err != nil {
			return err
		}
		fmt.Println("Backup", backup.Name())
	}
	if err = audit(dir, "approved restore of OBSERVE policy"); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "repair-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString("{\"version\":1,\"mode\":\"OBSERVE\"}\n")
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err = evidence.ValidatePolicy(data); err != nil {
		return err
	}
	return audit(dir, "verified OBSERVE policy")
}
