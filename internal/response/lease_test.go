package response

import (
	"context"
	"testing"
	"time"
)

type slowInstall struct{ active bool }

func (s *slowInstall) Install() error { s.active = true; time.Sleep(15 * time.Millisecond); return nil }
func (s *slowInstall) Release() error { s.active = false; return nil }
func (s *slowInstall) Verify() error  { return nil }
func TestExpiredLeaseStillVerifiesRecovery(t *testing.T) {
	s := new(slowInstall)
	calls := 0
	health := func(ctx context.Context) error {
		if s.active || ctx.Err() != nil {
			t.Error("probe after expiry")
		}
		calls++
		return nil
	}
	var last string
	err := Run(t.Context(), s, health, func(stage string) error { last = stage; return nil }, 5*time.Millisecond, time.Millisecond)
	if err != nil || calls != 2 || s.active || last != "rollback verified" {
		t.Fatal(err, calls, last)
	}
}
