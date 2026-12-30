//go:build winlockstore

// Package layout keeps executable lookup independent of all writable state.
package layout

import (
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const Store = true
const Service = "WinLockStoreObserver"
const Pipe = `\\.\pipe\WinLock.ControlCenter.Observe.v1`
const Family = "StevenMcCann.WinLockControlCenter_38me16k2e6kdt"

func packageString(api string) (string, error) {
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc(api)
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	code, _, _ := proc.Call(uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0])))
	if code != 0 {
		return "", fmt.Errorf("%s: %w", api, syscall.Errno(code))
	}
	return windows.UTF16ToString(buf), nil
}

func Package() (string, error) {
	family, e := packageString("GetCurrentPackageFamilyName")
	if e != nil || family != Family {
		return "", errors.New("open the installed WinLock Control Center package")
	}
	p, e := packageString("GetCurrentPackagePath")
	exe, err := os.Executable()
	if e != nil || err != nil || !filepath.IsAbs(p) || !strings.EqualFold(filepath.Dir(exe), p) {
		return "", errors.New("unexpected WinLock package location")
	}
	return p, nil
}

// Every Store executable verifies its package before reaching a launch site.
// Never use PATH or a writable state directory for a privileged child.
func Binaries(_ string) string {
	p, err := Package()
	if err != nil {
		panic(err)
	}
	return p
}

func statePath() (string, error) {
	base, e := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if e != nil {
		return "", e
	}
	return filepath.Join(base, Family), nil
}

// The root and children are created with their final DACL. Do not take over
// pre-existing, user-owned ProgramData paths or follow a junction.
func directory(path, extra string, create bool) error {
	want, err := windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + extra)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if create {
		sa := windows.SecurityAttributes{SecurityDescriptor: want}
		sa.Length = uint32(unsafe.Sizeof(sa))
		if err = windows.CreateDirectory(p, &sa); err != nil && err != windows.ERROR_ALREADY_EXISTS {
			return err
		}
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("unsafe Store state directory")
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if sd.String() == "" || sd.String() != want.String() {
		return fmt.Errorf("unexpected permissions on %s", filepath.Base(path))
	}
	return nil
}

func check(root string, create bool) error {
	for _, d := range []struct{ name, extra string }{
		{"", "(A;OICI;FRFX;;;LS)"}, {"secrets", "(A;OICI;FRFX;;;LS)"},
		{"data", "(A;;FRFWFX;;;LS)(A;OICIIO;0x1301bf;;;LS)"},
		{"releases", ""},
	} {
		if !create && d.name == "releases" {
			// The observer cannot read the admin-only release directory.
			user, err := windows.GetCurrentProcessToken().GetTokenUser()
			if err != nil {
				return err
			}
			if user.User.Sid.IsWellKnown(windows.WinLocalServiceSid) {
				continue
			}
		}
		if err := directory(filepath.Join(root, d.name), d.extra, create); err != nil {
			return err
		}
	}
	return nil
}

func State(binaryDir string) (string, error) {
	p, err := Package()
	if err != nil || !strings.EqualFold(binaryDir, p) {
		return "", errors.New("invalid Store executable location")
	}
	root, err := statePath()
	if err != nil {
		return "", err
	}
	return root, check(root, false)
}

func Prepare() error {
	p, err := Package()
	if err != nil {
		return err
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("administrator approval required")
	}
	root, err := statePath()
	if err != nil {
		return err
	}
	if err = check(root, true); err != nil {
		return err
	}
	for _, name := range []string{"policy.json", "canary.txt"} {
		dest := filepath.Join(root, name)
		if info, e := os.Lstat(dest); e == nil {
			if !info.Mode().IsRegular() {
				return errors.New("unsafe Store configuration file")
			}
			continue
		} else if !os.IsNotExist(e) {
			return e
		}
		b, e := os.ReadFile(filepath.Join(p, name))
		if e != nil {
			return e
		}
		f, e := os.CreateTemp(root, "initial-*")
		if e != nil {
			return e
		}
		_, e = f.Write(b)
		if e = errors.Join(e, f.Close()); e == nil {
			from, _ := windows.UTF16PtrFromString(f.Name())
			to, _ := windows.UTF16PtrFromString(dest)
			e = windows.MoveFile(from, to) // no replacement, even on simultaneous first launch
		}
		if e != nil {
			os.Remove(f.Name())
			return e
		}
	}
	return nil
}
