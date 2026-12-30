package activity

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	api       = windows.NewLazySystemDLL("wevtapi.dll")
	subscribe = api.NewProc("EvtSubscribe")
	closeEvt  = api.NewProc("EvtClose")
	next      = api.NewProc("EvtNext")
	render    = api.NewProc("EvtRender")
	bookmark  = api.NewProc("EvtCreateBookmark")
	update    = api.NewProc("EvtUpdateBookmark")
)

func Start(ctx context.Context, dir, previous string) *Stream {
	s := new(Stream)
	s.state.Bookmark = previous
	go s.files(ctx.Done(), dir)
	go func() {
		for ctx.Err() == nil {
			if errors.Is(s.listen(ctx), windows.ERROR_EVT_QUERY_RESULT_STALE) {
				s.mu.Lock()
				s.state.Bookmark = ""
				s.mu.Unlock()
			}
			if ctx.Err() != nil {
				return
			}
			s.status(true, "Unavailable · retrying", true)
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
		}
	}()
	return s
}
func xmlText(h, flag uintptr) (string, error) {
	var used, count uint32
	buf := make([]uint16, 32768)
	ok, _, err := render.Call(0, h, flag, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
	if ok == 0 {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}
func (s *Stream) listen(ctx context.Context) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	signal, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer windows.CloseHandle(signal)
	var ptr *uint16
	flags := uintptr(1) // future events
	if prev := s.Read(false).Bookmark; prev != "" {
		ptr, err = windows.UTF16PtrFromString(prev)
		if err != nil {
			return fmt.Errorf("listen: %w", err)
		}
		flags = 3 | 0x10000 // start after bookmark, strict
	}
	mark, _, err := bookmark.Call(uintptr(unsafe.Pointer(ptr)))
	if mark == 0 {
		return fmt.Errorf("bookmark: %w", err)
	}
	defer closeEvt.Call(mark)
	var start uintptr
	if ptr != nil {
		start = mark
	}
	channel, _ := windows.UTF16PtrFromString("Security")
	query, _ := windows.UTF16PtrFromString("*[System[EventID=4688 or EventID=4689 or EventID=5156]]")
	sub, _, err := subscribe.Call(0, uintptr(signal), uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(query)), start, 0, 0, flags)
	if sub == 0 {
		if err == windows.ERROR_NOT_FOUND && start != 0 {
			return windows.ERROR_EVT_QUERY_RESULT_STALE
		}
		return fmt.Errorf("listen: %w", err)
	}
	defer closeEvt.Call(sub)
	s.status(true, "Subscribed", false)
	for ctx.Err() == nil {
		// Start signaled so EvtNext can begin the pull subscription. Drain
		// each batch before resetting the manual-reset notification.
		wait, err := windows.WaitForSingleObject(signal, 500)
		if err != nil {
			return err
		}
		if wait == uint32(windows.WAIT_TIMEOUT) {
			continue
		}
		for ctx.Err() == nil {
			var event uintptr
			var n uint32
			ok, _, err := next.Call(sub, 1, uintptr(unsafe.Pointer(&event)), windows.INFINITE, 0, uintptr(unsafe.Pointer(&n)))
			if ok == 0 {
				if err != windows.ERROR_NO_MORE_ITEMS {
					return fmt.Errorf("next: %w", err)
				}
				if err := windows.ResetEvent(signal); err != nil {
					return err
				}
				break
			}
			raw, readErr := xmlText(event, 1)
			ok, _, err = update.Call(mark, event)
			closeEvt.Call(event)
			if ok == 0 {
				return fmt.Errorf("update: %w", err)
			}
			current, err := xmlText(mark, 2)
			if err != nil {
				return fmt.Errorf("render bookmark: %w", err)
			}
			e, err := parse([]byte(raw))
			if err != nil || readErr != nil {
				s.status(true, "Subscribed", true)
			}
			s.add(e, current)
		}
	}
	return nil
}
