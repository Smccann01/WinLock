// Command fixture exercises the same outbox as the service with synthetic data.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
	"winlock/internal/evidence"
	"winlock/internal/telemetry"
)

func main() {
	dir := flag.String("state", "winlock-fixture", "private fixture directory")
	invite := flag.String("enroll", "", "fixture invitation")
	rotate := flag.Bool("rotate", false, "replace credential using a rotation invitation")
	count := flag.Int("samples", 0, "number of synthetic samples to queue")
	offline := flag.Bool("offline", false, "queue only")
	demo := flag.Bool("demo", false, "run an ephemeral loopback pilot with the local console")
	drill := flag.Bool("response-demo", false, "simulate timed response and recovery failure on loopback")
	evaluateRules := flag.Bool("evaluate", false, "score labeled synthetic detection scenarios")
	flag.Parse()
	if *evaluateRules {
		if err := evaluate(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *drill {
		if err := responseDemo(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *demo {
		if err := runDemo(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *count < 0 || *count > 10000 {
		log.Fatal("invalid count")
	}
	if err := os.MkdirAll(*dir, 0700); err != nil {
		log.Fatal(err)
	}
	path := filepath.Join(*dir, "device.json")
	ctx := context.Background()
	if *invite != "" {
		if err := telemetry.Enroll(ctx, *invite, path, *rotate, true); err != nil {
			log.Fatal(err)
		}
	}
	id, err := telemetry.ReadIdentity(path)
	if err != nil || !id.Fixture {
		log.Fatal("a fixture identity is required")
	}
	db, err := evidence.Open(filepath.Join(*dir, "fixture.db"))
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	sender, err := telemetry.NewSender(db, id)
	if err != nil {
		log.Fatal(err)
	}
	for i := 0; i < *count; i++ {
		sample := fixtureSample()
		if err = evidence.SaveWith(db, sample, sender.Enqueue); err != nil {
			log.Fatal(err)
		}
	}
	if !*offline {
		if err = sender.Flush(ctx); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Println(id.ID, sender.Status())
}

func fixtureSample() evidence.Sample {
	now := time.Now().UTC()
	return evidence.Sample{At: now, Started: map[uint32]time.Time{2840: now.Truncate(time.Hour)}, Host: "Fixture", Processes: []evidence.Process{{PID: 2840, Name: "fixture.exe"}}, Network: []evidence.Connection{{Remote: "203.0.113.42:443", PID: 2840}}, Findings: []evidence.Finding{{Rule: "LAB-01", Severity: "Review"}}}
}

func runDemo() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	base, err := os.MkdirTemp("", "winlock-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(base)
	dir := filepath.Join(base, "receiver")
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	if err = telemetry.Init(dir, l.Addr().String()); err != nil {
		return err
	}
	receiver, err := telemetry.Open(dir)
	if err != nil {
		return err
	}
	defer receiver.DB.Close()
	srv, err := receiver.Server()
	if err != nil {
		return err
	}
	defer srv.Close()
	go srv.ServeTLS(l, "", "")
	invite, path := filepath.Join(base, "lab.invite"), filepath.Join(base, "device.json")
	if _, err = receiver.Invite(invite, "Ubuntu lab", "", true, true); err != nil {
		return err
	}
	if err = telemetry.Enroll(ctx, invite, path, false, true); err != nil {
		return err
	}
	id, err := telemetry.ReadIdentity(path)
	if err != nil {
		return err
	}
	db, err := evidence.Open(filepath.Join(base, "lab.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	sender, err := telemetry.NewSender(db, id)
	if err != nil {
		return err
	}
	send := func() error {
		if err := evidence.SaveWith(db, fixtureSample(), sender.Enqueue); err != nil {
			return err
		}
		return sender.Flush(ctx)
	}
	if err = send(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	proc := exec.CommandContext(ctx, filepath.Join(filepath.Dir(exe), "winlock-console"), "-fleet", filepath.Join(dir, "fleet.db"), "-cases", filepath.Join(dir, "cases.db"), "-analyst", "Lab")
	proc.Stdout = os.Stdout
	proc.Stderr = os.Stderr
	fmt.Println("Synthetic loopback demo · a fresh sample every 15 seconds")
	if err = proc.Start(); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- proc.Wait() }()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case err := <-exited:
			if ctx.Err() != nil {
				return nil
			}
			return err
		case <-ctx.Done():
			<-exited
			return nil
		case <-ticker.C:
			if err = send(); err != nil {
				stop()
				<-exited
				return err
			}
		}
	}
}
