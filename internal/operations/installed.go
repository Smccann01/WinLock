package operations

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"winlock/internal/layout"
)

// The setup cache is an administrator-owned local baseline, not a publisher signature.
func Installed(root string) (string, error) {
	if layout.Store {
		p, e := layout.Package()
		if e != nil {
			return "", e
		}
		state, e := layout.State(p)
		if e != nil || state != root {
			return "", errors.New("unexpected package state")
		}
		b, e := os.ReadFile(filepath.Join(p, "manifest.json"))
		if e != nil {
			return "", e
		}
		return verifyFiles(p, b)
	}
	dir := filepath.Join(root, "releases")
	var state struct {
		Schema           int
		Current, Pending string
		Removing         bool
	}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil || json.Unmarshal(b, &state) != nil || state.Schema != 1 || state.Pending != "" || state.Removing || len(state.Current) != 64 {
		return "", errors.New("missing or incomplete installation state")
	}
	if _, err = hex.DecodeString(state.Current); err != nil {
		return "", errors.New("invalid release ID")
	}
	b, err = os.ReadFile(filepath.Join(dir, state.Current, "manifest.json"))
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != state.Current {
		return "", errors.New("release manifest mismatch")
	}
	return verifyFiles(root, b)
}

func verifyFiles(root string, b []byte) (string, error) {
	var manifest struct {
		Schema  int
		Version string
		Files   map[string]string
	}
	if json.Unmarshal(b, &manifest) != nil || manifest.Schema != 1 || manifest.Version == "" {
		return "", errors.New("release manifest mismatch")
	}
	for _, name := range []string{"agent.exe", "control.exe", "dashboard.exe"} {
		f, err := os.Open(filepath.Join(root, name))
		if err != nil {
			return "", err
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		f.Close()
		if err != nil || n == 0 || hex.EncodeToString(h.Sum(nil)) != manifest.Files[name] {
			return "", fmt.Errorf("installed file mismatch: %s", name)
		}
	}
	return manifest.Version, nil
}
