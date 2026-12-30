// Package records reads immutable local controller snapshots and replaces
// them atomically. Callers must serialize writers with their existing lock.
package records

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// Concurrent readers may briefly deny replacement. Retry the same staged
// snapshot only. Never remove a destination, replay an action or reset expiry.
func Replace(stage, path string) error {
	return replace(stage, path, os.Rename, time.Sleep)
}
func replace(stage, path string, rename func(string, string) error, sleep func(time.Duration)) error {
	e := rename(stage, path)
	for _, ms := range []time.Duration{10, 20, 40, 80, 160, 200} {
		if !errors.Is(e, windows.ERROR_ACCESS_DENIED) && !errors.Is(e, windows.ERROR_SHARING_VIOLATION) {
			break
		}
		sleep(ms * time.Millisecond)
		e = rename(stage, path)
	}
	return e
}
