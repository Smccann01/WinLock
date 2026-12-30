package activity

import (
	"context"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecuritySubscription(t *testing.T) {
	if os.Getenv("WINLOCK_REQUIRE_AUDIT") != "1" {
		t.Skip("requires process creation auditing and Security log access")
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var stream Stream
	done := make(chan error, 1)
	go func() { done <- stream.listen(ctx) }()
	wait := func(ready func() bool) {
		t.Helper()
		for !ready() {
			select {
			case err := <-done:
				t.Fatalf("subscription stopped early: %v", err)
			case <-ctx.Done():
				t.Fatal("timed out waiting for Security events")
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	wait(func() bool { return stream.Read(false).Security == "Subscribed" })
	// Require a later batch too. Receiving only the initial events hid a
	// subscription failure on Windows Server 2025.
	for i := 0; i < 2; i++ {
		if i != 0 {
			time.Sleep(3 * time.Second)
		}
		child := exec.CommandContext(ctx, filepath.Join(sys, "whoami.exe"))
		if err := child.Run(); err != nil {
			t.Fatal(err)
		}
		expected := fmt.Sprintf("Started · whoami.exe · PID %d", child.Process.Pid)
		wait(func() bool {
			a := stream.Read(false)
			for _, e := range a.Events {
				if a.Bookmark != "" && strings.EqualFold(e.Detail, expected) {
					return true
				}
			}
			return false
		})
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("subscription did not stop")
	}
}
