package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"winlock/internal/exchange"
	"winlock/internal/layout"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

type Membership struct{ ctx context.Context }

func (m *Membership) Open(action string) error {
	if action == "details" {
		runtime.BrowserOpenURL(m.ctx, exchange.Subscribe)
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	root, err := layout.State(filepath.Dir(exe))
	if err != nil {
		return err
	}
	url, err := exchange.Membership(m.ctx, root, action)
	if err != nil {
		return err
	}
	if url != "" {
		runtime.BrowserOpenURL(m.ctx, url)
	}
	return nil
}
func (m *Membership) Share(target string, approve bool) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", errors.New("cannot locate WinLock")
	}
	root, err := layout.State(filepath.Dir(exe))
	if err != nil {
		return "", err
	}
	return exchange.Share(m.ctx, root, target, approve)
}
