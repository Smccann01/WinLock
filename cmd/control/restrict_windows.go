package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"time"
	"unsafe"
	"winlock/internal/records"
	"winlock/internal/response"

	"golang.org/x/sys/windows"
	"inet.af/wf"
)

// Look up only our GUID in a separate engine session. Enumeration of unrelated
// providers and filters is unnecessary and could fail on unfamiliar rule types.
var fwpm = windows.NewLazySystemDLL("fwpuclnt.dll")

func absent(id windows.GUID) (result error) {
	var engine windows.Handle
	rc, _, _ := fwpm.NewProc("FwpmEngineOpen0").Call(0, 10, 0, 0, uintptr(unsafe.Pointer(&engine)))
	if rc != 0 {
		return fmt.Errorf("open verification session: %#x", rc)
	}
	defer func() {
		if rc, _, _ := fwpm.NewProc("FwpmEngineClose0").Call(uintptr(engine)); rc != 0 {
			result = errors.Join(result, fmt.Errorf("close verification session: %#x", rc))
		}
	}()
	for _, item := range []struct {
		method  string
		missing windows.Handle
	}{
		{"FwpmFilterGetByKey0", windows.FWP_E_FILTER_NOT_FOUND},
		{"FwpmSubLayerGetByKey0", windows.FWP_E_SUBLAYER_NOT_FOUND},
	} {
		var obj uintptr
		rc, _, _ := fwpm.NewProc(item.method).Call(uintptr(engine), uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&obj)))
		if rc == 0 {
			fwpm.NewProc("FwpmFreeMemory0").Call(uintptr(unsafe.Pointer(&obj)))
			return fmt.Errorf("%s still present: %s", item.method, id.String())
		}
		if uint32(rc) != uint32(item.missing) {
			return fmt.Errorf("%s verification error: %#x", item.method, rc)
		}
	}
	return nil
}

type dynamicRule struct {
	tcpOnly   bool
	app       string
	id        windows.GUID
	ip        netip.Addr
	session   *wf.Session
	sub, rule bool
}

func (r *dynamicRule) name() string { return "WinLock " + r.ip.String() + " " + r.id.String() }
func (r *dynamicRule) Install() error {
	session, err := wf.New(&wf.Options{Name: r.name(), Dynamic: true, TransactionStartTimeout: 2 * time.Second})
	if err != nil {
		return err
	}
	r.session = session
	sub := wf.SublayerID(r.id)
	if err = session.AddSublayer(&wf.Sublayer{ID: sub, Name: r.name(), Weight: 100}); err != nil {
		return err
	}
	r.sub = true
	layer := wf.LayerALEAuthConnectV4
	if r.ip.Is6() {
		layer = wf.LayerALEAuthConnectV6
	}
	conditions := []*wf.Match{{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: r.ip}}
	if r.tcpOnly {
		conditions = append(conditions, &wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: wf.IPProtoTCP})
	}
	if r.app != "" {
		appID, e := wf.AppID(r.app)
		if e != nil || appID == "" {
			return errors.New("WFP application identity unavailable")
		}
		conditions = append(conditions, &wf.Match{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: appID})
	}
	err = session.AddRule(&wf.Rule{ID: wf.RuleID(r.id), Name: r.name(), Sublayer: sub, Layer: layer, Action: wf.ActionBlock, Weight: 100,
		Conditions: conditions})
	r.rule = err == nil
	if err == nil && r.tcpOnly {
		return r.readBack()
	}
	return err
}
func (r *dynamicRule) Release() error {
	if r.session == nil {
		return nil
	}
	var err error
	if r.rule {
		err = r.session.DeleteRule(wf.RuleID(r.id))
	}
	if r.sub {
		err = errors.Join(err, r.session.DeleteSublayer(wf.SublayerID(r.id)))
	}
	return errors.Join(err, r.session.Close())
}
func (r *dynamicRule) Verify() error { return absent(r.id) }

type receipt struct {
	ArmID                                          string `json:",omitempty"`
	Scope, Operator, Decision, Application, Effect string
	Deadline                                       time.Time
	Verified                                       bool
	ID                                             string
	Target                                         netip.Addr
	Recovery                                       netip.AddrPort
	At                                             time.Time
}

func receiptPath(dir string) string { return filepath.Join(dir, "secrets", "last-response.json") }
func persist(dir string, r receipt) error {
	dest := receiptPath(dir)
	f, err := os.CreateTemp(filepath.Dir(dest), ".response-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(r)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return records.Replace(f.Name(), dest)
}
func previous(dir string) (receipt, error) {
	var last receipt
	data, err := os.ReadFile(receiptPath(dir))
	if err != nil {
		return last, err
	}
	if json.Unmarshal(data, &last) != nil || !last.Target.IsValid() || !last.Recovery.IsValid() || last.At.IsZero() {
		return last, errors.New("invalid rollback receipt")
	}
	id, err := windows.GUIDFromString(last.ID)
	if err != nil {
		return last, err
	}
	return last, absent(id)
}
func exclusive(dir string) (*os.File, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil, errors.New("administrator required")
	}
	file, err := os.OpenFile(filepath.Join(dir, "secrets", "response.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{}); err != nil {
		file.Close()
		return nil, fmt.Errorf("cannot acquire exclusive response lock: %w", err)
	}
	return file, nil
}
func verifyLast(dir string) error {
	lock, err := exclusive(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	last, err := previous(dir)
	if err != nil {
		return err
	}
	safe, err := loadSafety(dir)
	if err != nil {
		return err
	}
	if safe.Recovery != last.Recovery {
		return errors.New("recovery endpoint changed since this restriction")
	}
	if err = response.Probe(context.Background(), safe.Recovery); err != nil {
		return err
	}
	msg := fmt.Sprintf("verified filter and sublayer absent for %s %s, recovery TCP reachable", last.Target, last.ID)
	if err := audit(dir, msg); err != nil {
		return err
	}
	last.Verified = true
	if err := persist(dir, last); err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}
func restrict(dir string, ip netip.Addr, at time.Time, safe safeguards, watchPipe bool) error {
	lock, err := exclusive(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	currentSafety, readErr := loadSafety(dir)
	if readErr != nil || !reflect.DeepEqual(currentSafety, safe) {
		return errors.New("response settings changed during approval")
	}

	last, err := previous(dir)
	if err == nil && !last.Verified {
		return errors.New("previous response needs independent verification: run control.exe verify-rollback")
	}
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("previous rollback unresolved: %w", err)
	}
	id, err := windows.GenerateGUID()
	if err != nil {
		return err
	}
	rule := &dynamicRule{id: id, ip: ip}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	// Closing the dashboard or requesting release closes the parent end.
	// Cancel through the lease so cleanup and verification still run.
	if watchPipe {
		go func() { var b [1]byte; _, _ = os.Stdin.Read(b[:]); stop() }()
	}
	health := func(ctx context.Context) error { return response.Probe(ctx, safe.Recovery) }
	current := receipt{ID: id.String(), Target: ip, Recovery: safe.Recovery, At: time.Now().UTC()}
	record := func(action string) error {
		msg := action + " " + rule.name()
		if action == "approved" {
			if age := time.Since(at); age < 0 || age > 2*time.Minute {
				return errors.New("sample expired during preflight")
			}
			if err := persist(dir, current); err != nil {
				return err
			}
			msg += " for 60s based on " + at.String()
		}
		if action == "installed" {
			current.Deadline = current.At.Add(time.Minute)
			current.Effect = "Filter installed, traffic effect unverified"
			if err := persist(dir, current); err != nil {
				return err
			}
		}
		if err := audit(dir, msg); err != nil {
			return err
		}
		if action == "rollback verified" {
			current.Verified = true
			if err := persist(dir, current); err != nil {
				return err
			}
		}
		if action != "installed" {
			fmt.Println(msg)
		}
		return nil
	}
	return response.Run(ctx, rule, health, record, time.Minute, 5*time.Second)
}
