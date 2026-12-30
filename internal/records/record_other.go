//go:build !windows

package records

import "os"

func Replace(stage, path string) error { return os.Rename(stage, path) }
