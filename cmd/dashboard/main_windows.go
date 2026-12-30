package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"io"
	"winlock/internal/layout"

	"net"
	"sync/atomic"
	"time"
	"winlock/internal/operations"

	"github.com/Microsoft/go-winio"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"winlock/internal/evidence"
)

//go:embed dist
var assets embed.FS

type Console struct{}

var launched = time.Now()
var firstUI, firstPipe, firstSample atomic.Int64

func markLaunch(stage *atomic.Int64) {
	stage.CompareAndSwap(0, max(int64(1), time.Since(launched).Milliseconds()))
}

func (*Console) Snapshot() (*evidence.View, error) {
	markLaunch(&firstUI)
	v, e := readSnapshot(snapshotOnce)
	if e == nil && v != nil {
		markLaunch(&firstSample)
		v.Launch = fmt.Sprintf("Startup ms · WebView bridge %d · Pipe %d · First sample %d", firstUI.Load(), firstPipe.Load(), firstSample.Load())
	}
	return v, e
}

// The first read after agent startup can time out. Reconnect only once,
// after closing the old handle, and never mask data or permission errors.
func readSnapshot(read func() (*evidence.View, error)) (*evidence.View, error) {
	v, err := read()
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return read()
	}
	return v, err
}

func snapshotOnce() (*evidence.View, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := winio.DialPipeAccess(ctx, layout.Pipe, windows.GENERIC_READ)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if layout.Store {
		if err = checkObserver(conn); err != nil {
			return nil, err
		}
	}
	markLaunch(&firstPipe)
	conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	var v *evidence.View
	if err = json.NewDecoder(io.LimitReader(conn, 16<<20)).Decode(&v); err != nil {
		return nil, err
	}
	if v == nil {
		return nil, fmt.Errorf("Waiting for first sample")
	}
	return v, nil
}

var version = "development"

func main() {
	if relaunchInstalled() {
		return
	}
	if layout.Store {
		if err := layout.Prepare(); err != nil {
			startupError("Cannot initialize protected Store storage. " + err.Error())
			return
		}
		root, err := managedRoot()
		if err != nil {
			startupError(err.Error())
			return
		}
		state, err := serviceAction(root, "status")
		if err != nil {
			startupError("Cannot verify the packaged observer. " + err.Error())
			return
		}
		if state == "Stopped" {
			answer, _ := windows.MessageBox(0, nativeText("Start the WinLock Store monitoring service? It records local activity and continues after you close the dashboard. No blocking is enabled by startup. Choose No to keep it stopped."), nativeText("WinLock Control Center"), windows.MB_YESNO|windows.MB_DEFBUTTON2)
			if answer == 6 { // IDYES
				if _, err = serviceAction(root, "start"); err != nil {
					startupError(err.Error())
				}
			}
		}
	}
	desktop := &Desktop{}
	admin := &Admin{}
	// Reconcile before accepting any proposal. A failed startup check must be
	// visible, and must never start an action.
	if root, e := managedRoot(); e == nil {
		if _, e = operations.Recovery(root, time.Now(), "Startup", "", 0); e != nil {
			admin.reconciliation = e.Error()
		}
	} else {
		admin.reconciliation = e.Error()
	}
	membership := &Membership{}
	title := "WinLock " + version
	if layout.Store {
		title = "WinLock Control Center " + version
	}
	err := wails.Run(&options.App{Title: title, Width: 1180, Height: 800, MinWidth: 800, MinHeight: 560, AssetServer: &assetserver.Options{Assets: assets}, OnStartup: func(ctx context.Context) { membership.ctx = ctx; desktop.ctx = ctx; admin.ctx = ctx }, Bind: []interface{}{&Console{}, desktop, membership, admin, &Desk{}}})
	if err != nil {
		startupError("Could not open WinLock. Check the Microsoft Edge WebView2 runtime.\n\n" + err.Error())
	}
}
