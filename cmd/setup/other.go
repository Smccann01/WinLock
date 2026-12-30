//go:build !windows

package main

import "errors"

func platform(bundle, []string) error { return errors.New("installation requires Windows x64") }
