// Package response manages short-lived administrator-approved restrictions.
package response

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

func Probe(ctx context.Context, addr netip.AddrPort) error {
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return fmt.Errorf("recovery TCP check failed: %w", err)
	}
	return c.Close()
}

// A single owner controls cleanup. Verify after closing even on partial setup,
// failed audit writes, cancellation or loss of the independent recovery path.
type Lease interface {
	Install() error
	Release() error
	Verify() error
}

func Run(ctx context.Context, l Lease, health func(context.Context) error, record func(string) error, duration, interval time.Duration) (result error) {
	if err := health(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := record("approved"); err != nil {
		return err
	}
	defer func() {
		releaseErr := l.Release()
		verifyErr := l.Verify()
		recoveryErr := health(context.Background())
		result = errors.Join(result, releaseErr, verifyErr, recoveryErr)
		outcome := "rollback verified"
		if releaseErr != nil || verifyErr != nil || recoveryErr != nil {
			outcome = "rollback check failed"
		}
		result = errors.Join(result, record(outcome))
	}()
	limit, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	if err := limit.Err(); err != nil {
		return err
	}
	if err := l.Install(); err != nil {
		return err
	}
	if err := record("installed"); err != nil {
		return err
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	deadline, _ := limit.Deadline()
	for {
		// The last tick can coincide with expiry before Done is closed.
		// Never start another dial with an already expired deadline.
		if !time.Now().Before(deadline) {
			return nil
		}
		if err := health(limit); err != nil && limit.Err() == nil {
			return err
		}
		select {
		case <-limit.Done():
			return nil
		case <-tick.C:
		}
	}
}
