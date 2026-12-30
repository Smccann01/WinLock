package main

import (
	"errors"
	"golang.org/x/sys/windows"
	"time"
	"winlock/internal/operations"
)

// Control of simulation state is independent of the evidence reader and
// manual firewall controller. Neither a pause nor a release grants authority.
func (a *Admin) SimulationState() (operations.Safety, error) {
	root, e := managedRoot()
	if e != nil {
		return operations.Safety{}, e
	}
	if a.reconciliation != "" {
		return operations.Safety{}, errors.New("restart required after recovery error: " + a.reconciliation)
	}
	return operations.Recovery(root, time.Now(), "Status", "", 0)
}
func (a *Admin) SimulationControl(action string, generation int64) (operations.Safety, error) {
	var empty operations.Safety
	if !a.busy.TryLock() {
		return empty, errors.New("finish the current action first")
	}
	defer a.busy.Unlock()
	root, e := managedRoot()
	if e != nil {
		return empty, e
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return empty, e
	}
	switch action {
	case "Pause", "Release":
	case "Resume":
		title, _ := windows.UTF16PtrFromString("WinLock · Protect")
		msg, _ := windows.UTF16PtrFromString("Allow new simulations? Every proposal still requires fresh approval. This does not enable containment.")
		answer, err := windows.MessageBox(0, msg, title, windows.MB_YESNO|windows.MB_DEFBUTTON2|windows.MB_ICONWARNING|windows.MB_SETFOREGROUND)
		if err != nil || answer != 6 {
			return empty, errors.New("resume declined")
		}
	default:
		return empty, errors.New("unknown simulation control")
	}
	return operations.Recovery(root, time.Now(), action, user.User.Sid.String(), generation)
}
