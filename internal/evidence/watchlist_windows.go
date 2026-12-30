package evidence

import (
	"encoding/json"
	"errors"
	"golang.org/x/sys/windows"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

const MaxCustomFiles = 16

func validCustom(path string) bool {
	return len(path) <= 260 && filepath.IsAbs(path) && len(filepath.VolumeName(path)) == 2 && filepath.Clean(path) == path && !strings.Contains(path[2:], ":") && strings.IndexFunc(path, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
func CustomFiles(root string) ([]string, error) {
	f, e := os.Open(filepath.Join(root, "secrets", "watches.json"))
	if os.IsNotExist(e) {
		return []string{}, nil
	}
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 16385))
	var files []string
	if e != nil || len(b) > 16384 || json.Unmarshal(b, &files) != nil || files == nil || len(files) > MaxCustomFiles {
		return nil, errors.New("invalid monitored file list")
	}
	seen := map[string]bool{}
	for _, v := range files {
		if !validCustom(v) || seen[strings.ToLower(v)] {
			return nil, errors.New("invalid or duplicate monitored path")
		}
		seen[strings.ToLower(v)] = true
	}
	return files, nil
}
func LocalFingerprint(path string) (string, error) {
	if !validCustom(path) {
		return "", errors.New("choose a normal local file path")
	}
	base := filepath.VolumeName(path) + "\\"
	ptr, e := windows.UTF16PtrFromString(base)
	if e != nil || windows.GetDriveType(ptr) != windows.DRIVE_FIXED {
		return "", errors.New("fixed local disk required")
	}
	for _, part := range strings.Split(path[len(base):], "\\") {
		base = filepath.Join(base, part)
		ptr, e := windows.UTF16PtrFromString(base)
		if e != nil {
			return "", e
		}
		flags, e := windows.GetFileAttributes(ptr)
		if os.IsNotExist(e) {
			return "missing", nil
		}
		if e != nil {
			return "", e
		}
		if flags&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return "", errors.New("linked paths are excluded")
		}
	}
	return Fingerprint(path)
}
