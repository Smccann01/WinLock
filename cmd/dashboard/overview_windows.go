package main

import (
	"encoding/json"
	"errors"
	"golang.org/x/sys/windows"
	"os"
)

// No service changes, approval tickets or history writes on dashboard refresh.
type DefenseSnapshot struct {
	Host, Service, Failure string
	Elevated               bool
	Controller             json.RawMessage
}

func (a *Admin) DefenseStatus() (DefenseSnapshot, error) {
	var result DefenseSnapshot
	result.Host, _ = os.Hostname()
	result.Elevated = windows.GetCurrentProcessToken().IsElevated()
	if !result.Elevated {
		return result, nil
	}
	root, err := managedRoot()
	if err != nil {
		return result, err
	}
	result.Service, err = serviceAction(root, "status")
	if err != nil {
		result.Service = "Unavailable"
	}
	result.Failure = lastFailure(root)
	raw, err := a.controller(root, "live", "status")
	if err != nil || !json.Valid([]byte(raw)) {
		return result, errors.New("cannot verify controller status")
	}
	result.Controller = json.RawMessage(raw)
	return result, nil
}
