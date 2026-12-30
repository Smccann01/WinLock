package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"
	"winlock/internal/layout"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"winlock/internal/activity"
	"winlock/internal/evidence"
	"winlock/internal/inbox"
	"winlock/internal/telemetry"
)

func processes() ([]evidence.Process, error) {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	var p windows.ProcessEntry32
	p.Size = uint32(unsafe.Sizeof(p))
	var list []evidence.Process
	for err = windows.Process32First(h, &p); err == nil; err = windows.Process32Next(h, &p) {
		list = append(list, evidence.Process{PID: p.ProcessID, Parent: p.ParentProcessID, Name: windows.UTF16ToString(p.ExeFile[:])})
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return list, nil
}

func collect(ctx context.Context, prev evidence.Sample, sys, dir string) evidence.Sample {
	ver := windows.RtlGetVersion()
	s := evidence.Sample{At: time.Now().UTC(), OS: fmt.Sprintf("Windows %d.%d · Build %d · %s", ver.MajorVersion, ver.MinorVersion, ver.BuildNumber, runtime.GOARCH), Cursor: prev.Cursor}
	var err error
	if s.Host, err = os.Hostname(); err != nil {
		s.Issues = append(s.Issues, err.Error())
	}
	if s.Processes, err = processes(); err != nil {
		s.Issues = append(s.Issues, "Process inventory: "+err.Error())
	} else if prev.Processes != nil {
		s.Events = evidence.Changes(prev.Processes, s.Processes, s.At)
	} else {
		s.Events = append(s.Events, evidence.Event{Time: s.At, Source: "Collector", Level: "Info", Detail: fmt.Sprintf("Inventory started with %d processes", len(s.Processes))})
	}
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(sys, "wevtutil.exe"), "qe", "System", "/c:100", "/rd:true", "/f:xml", "/e:Events", "/uni:true")
	data, err := cmd.Output()
	if err == nil {
		var records []evidence.Event
		records, s.Cursor, err = evidence.System(data, s.Cursor)
		s.Events = append(s.Events, records...)
	}
	if err != nil {
		s.Issues = append(s.Issues, "System log: "+err.Error())
	}
	visibility(ctx, prev, &s, sys, dir)
	for _, issue := range s.Issues {
		s.Events = append([]evidence.Event{{Time: s.At, Source: "Collector", Level: "Warning", Detail: issue}}, s.Events...)
	}
	return s
}

func serve(l net.Listener, latest *atomic.Pointer[evidence.View], stream *activity.Stream) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		c.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if v := latest.Load(); v != nil {
			copy := *v
			copy.Pending = stream.Read(false)
			json.NewEncoder(c).Encode(copy)
		} else {
			json.NewEncoder(c).Encode(nil)
		}
		c.Close()
	}
}

func run(ctx context.Context) error {
	path, err := os.Executable()
	if err != nil {
		return err
	}
	dir, err := layout.State(filepath.Dir(path))
	if err != nil {
		return err
	}
	policy, err := os.ReadFile(filepath.Join(dir, "policy.json"))
	if err != nil {
		return err
	}
	if err = evidence.ValidatePolicy(policy); err != nil {
		return err
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	db, err := evidence.Open(filepath.Join(dir, "data", "observe.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	v, err := evidence.Read(db)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	l, err := winio.ListenPipe(layout.Pipe, &winio.PipeConfig{SecurityDescriptor: "D:P(D;;GA;;;NU)(A;;GA;;;LS)(A;;GA;;;SY)(A;;GR;;;BA)"})
	if err != nil {
		return err
	}
	defer l.Close()
	var sender *telemetry.Sender
	var enqueue func(*sql.Tx, evidence.Sample) error
	forwarding := "Disabled"
	identity, loadErr := telemetry.ReadIdentity(filepath.Join(dir, "secrets", "device.json"))
	if loadErr == nil && !identity.Fixture {
		sender, loadErr = telemetry.NewSender(db, identity)
		if loadErr == nil {
			enqueue = sender.Enqueue
			worker, stop := context.WithCancel(ctx)
			stopped := make(chan struct{})
			go func() { defer close(stopped); sender.Run(worker) }()
			defer func() { stop(); <-stopped }()
		}
	}
	if identity.Fixture || loadErr != nil && !os.IsNotExist(loadErr) {
		forwarding = "Unavailable · check device enrollment"
	}
	var latest atomic.Pointer[evidence.View]
	failed := make(chan error, 1)
	stream := activity.Start(ctx, dir, v.Latest.Activity.Bookmark)
	go func() { failed <- serve(l, &latest, stream) }()
	meter, metricErr := pilotMeter(dir)
	// Attempt recovery before the next observation can rotate an old sample.
	inbox.Refresh(ctx, db, dir, &v)
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		s := collect(ctx, v.Latest, sys, dir)
		if ctx.Err() != nil {
			return nil
		}
		s.Activity = stream.Read(true)
		if s.Activity.Gaps+s.Activity.Dropped > 0 || s.Activity.Security != "Subscribed" || s.Activity.Directory != "Watching" {
			s.Issues = append(s.Issues, "Live activity coverage incomplete · check collector status")
		}
		if metricErr != nil {
			s.Issues = append(s.Issues, "Pilot metrics configuration unavailable")
		} else if meter != nil && sender != nil {
			meter.sample(dir, &s)
		}
		evidence.ApplyDecisions(filepath.Join(dir, "secrets", "decisions.json"), v.Latest, &s)
		evidence.ApplyAlerts(filepath.Join(dir, "secrets", "alerts.json"), v.Latest, &s)
		if err = evidence.SaveWith(db, s, enqueue); err != nil {
			if sender == nil {
				return fmt.Errorf("commit observation: %w", err)
			}
			s.Issues = append(s.Issues, "Forwarding queue failed · local sample only")
			if err = evidence.Save(db, s); err != nil {
				return fmt.Errorf("commit local fallback: %w", err)
			}
		} else if sender != nil {
			sender.Notify()
		}
		v, err = evidence.Read(db)
		if err != nil {
			return fmt.Errorf("read committed observation: %w", err)
		}
		snapshot := v
		inbox.Refresh(ctx, db, dir, &snapshot)
		snapshot.Forwarding = forwarding
		if sender != nil {
			snapshot.Forwarding = sender.Status()
		}
		latest.Store(&snapshot)
		select {
		case <-ctx.Done():
			return nil
		case err := <-failed:
			return err
		case <-tick.C:
		}
	}
}

type service struct{}

func (service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				log.Print(err)
				recordServiceFailure(err)
				if layout.Store {
					switch {
					case strings.Contains(err.Error(), "invalid Store executable location"):
						return true, 101
					case strings.Contains(err.Error(), "unexpected permissions"):
						return true, 102
					case errors.Is(err, os.ErrPermission):
						return true, 103
					case errors.Is(err, os.ErrNotExist):
						return true, 104
					}
				}
				return true, 1
			}
			return false, 0
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				status <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}
func main() {
	isService, err := svc.IsWindowsService()
	if err != nil {
		log.Fatal(err)
	}
	if isService {
		err = svc.Run(layout.Service, service{})
	} else {
		if layout.Store {
			log.Fatal("Start the packaged monitoring service from WinLock Control Center")
		}
		err = run(context.Background())
	}
	if err != nil {
		log.Fatal(err)
	}
}

// Keep one bounded local diagnostic. Never copy event contents, credentials
// or arbitrary exception text into the service failure file.
func recordServiceFailure(err error) {
	exe, e := os.Executable()
	if e != nil {
		return
	}
	stage := "service"
	for _, name := range []string{"commit observation", "commit local fallback", "read committed observation"} {
		if strings.HasPrefix(err.Error(), name+": ") {
			stage = name
			break
		}
	}
	var dbError interface{ Code() int }
	code := 0
	if errors.As(err, &dbError) {
		code = dbError.Code()
	}
	root, e := layout.State(filepath.Dir(exe))
	if e != nil {
		return
	}
	dir := filepath.Join(root, "data")
	f, e := os.CreateTemp(dir, "failure-*.tmp")
	if e != nil {
		return
	}
	defer os.Remove(f.Name())
	_, e = fmt.Fprintf(f, "%s stage=%s sqlite_code=%d\n", time.Now().UTC().Format(time.RFC3339), stage, code)
	if errors.Join(e, f.Close()) == nil {
		_ = os.Rename(f.Name(), filepath.Join(dir, "last-service-failure.txt"))
	}
}
