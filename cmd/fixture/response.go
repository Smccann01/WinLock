package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
	"winlock/internal/response"
)

type simulatedRule struct{ active bool }

func (r *simulatedRule) Install() error { r.active = true; return nil }
func (r *simulatedRule) Release() error { r.active = false; return nil }
func (r *simulatedRule) Verify() error {
	if r.active {
		return errors.New("simulated filter still active")
	}
	return nil
}

func responseDemo() error {
	fmt.Println("Simulation only · loopback TCP recovery checks · no firewall changes")
	for _, mode := range []string{"timeout", "cancel", "recovery outage"} {
		if err := scenario(mode); err != nil {
			return err
		}
	}
	return nil
}
func scenario(mode string) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr).AddrPort()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rule := new(simulatedRule)
	count := 0
	health := func(c context.Context) error {
		count++
		return response.Probe(c, addr)
	}
	installed := false
	record := func(stage string) error {
		fmt.Printf("%-16s %s\n", mode, stage)
		if stage == "installed" {
			installed = true
			switch mode {
			case "cancel":
				cancel()
			case "recovery outage":
				return listener.Close()
			}
		}
		return nil
	}
	err = response.Run(ctx, rule, health, record, time.Second, 200*time.Millisecond)
	if !installed || rule.active || count < 3 {
		return errors.New("response simulation incomplete")
	}
	if mode == "recovery outage" {
		if err == nil {
			return errors.New("lost recovery path was missed")
		}
		fmt.Println("Expected outage detected · simulated filter removed · recovery remains unavailable")
		return nil
	}
	return err
}
