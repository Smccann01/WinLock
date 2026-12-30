// The installer owns only the three programs, release cache and service.
// Configuration, evidence, credentials and audit logs stay in place.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var programs = []string{"agent.exe", "dashboard.exe", "control.exe"}
var defaults = []string{"policy.json", "canary.txt"}
var validID = regexp.MustCompile("^[0-9a-f]{64}$")
var versionRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

type manifest struct {
	Schema  int
	Version string
	Files   map[string]string
}
type bundle struct {
	meta manifest
	data map[string][]byte
	id   string
}

func decode(source fs.FS, id string) (bundle, error) {
	var b bundle
	raw, err := fs.ReadFile(source, "manifest.json")
	if err != nil {
		return b, err
	}
	if digest(raw) != id || json.Unmarshal(raw, &b.meta) != nil || b.meta.Schema != 1 || !versionRE.MatchString(b.meta.Version) || len(b.meta.Files) != 5 {
		return b, errors.New("invalid release manifest")
	}
	b.id = id
	b.data = map[string][]byte{"manifest.json": raw}
	for _, name := range append(programs, defaults...) {
		data, err := fs.ReadFile(source, name)
		if err != nil || len(data) == 0 || digest(data) != b.meta.Files[name] {
			return bundle{}, fmt.Errorf("release integrity check failed for %s", name)
		}
		b.data[name] = data
	}
	return b, nil
}
func compare(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range x {
		u, _ := strconv.Atoi(x[i])
		v, _ := strconv.Atoi(y[i])
		if u != v {
			return u - v
		}
	}
	return 0
}
func replace(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".setup-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	// Windows can report STOPPED slightly before releasing the image.
	for retry := 0; ; retry++ {
		err = os.Rename(f.Name(), path)
		if err == nil || runtime.GOOS != "windows" || retry == 20 {
			return err
		}
		time.Sleep(150 * time.Millisecond)
	}
}

type service interface {
	stop() error
	start() error
	remove() error
}
type manager struct {
	root string
	svc  service
}
type state struct {
	Schema                     int
	Current, Previous, Pending string
	Removing                   bool
}

func (m manager) dir() string { return filepath.Join(m.root, "releases") }
func (m manager) read() (state, error) {
	var s state
	data, err := os.ReadFile(filepath.Join(m.dir(), "state.json"))
	if os.IsNotExist(err) {
		return state{Schema: 1}, nil
	}
	if err != nil || json.Unmarshal(data, &s) != nil || s.Schema != 1 {
		return s, errors.New("unrecognized deployment state")
	}
	for _, id := range []string{s.Current, s.Previous, s.Pending} {
		if id != "" && !validID.MatchString(id) {
			return s, errors.New("invalid deployment ID")
		}
	}
	return s, nil
}
func (m manager) save(s state) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return replace(filepath.Join(m.dir(), "state.json"), data)
}
func (m manager) load(id string) (bundle, error) {
	if !validID.MatchString(id) {
		return bundle{}, errors.New("no saved release")
	}
	dir, err := os.OpenRoot(filepath.Join(m.dir(), id))
	if err != nil {
		return bundle{}, err
	}
	defer dir.Close()
	return decode(dir.FS(), id)
}
func (m manager) cache(b bundle) error {
	path := filepath.Join(m.dir(), b.id)
	if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	for name, data := range b.data {
		if err := replace(filepath.Join(path, name), data); err != nil {
			return err
		}
	}
	_, err := m.load(b.id)
	return err
}
func (m manager) verify(b bundle) error {
	for _, name := range programs {
		raw, err := os.ReadFile(filepath.Join(m.root, name))
		if err != nil || digest(raw) != b.meta.Files[name] {
			return fmt.Errorf("installed file mismatch: %s", name)
		}
	}
	return nil
}
func (m manager) activate(b bundle) error {
	if err := m.svc.stop(); err != nil {
		return err
	}
	for _, name := range programs {
		path := filepath.Join(m.root, name)
		if data, err := os.ReadFile(path); err == nil && digest(data) == b.meta.Files[name] {
			continue
		}
		if err := replace(path, b.data[name]); err != nil {
			return err
		}
	}
	if err := m.verify(b); err != nil {
		return err
	}
	return m.svc.start()
}
func (m manager) recover(s state) error {
	if s.Removing {
		return m.remove(s)
	}
	if s.Pending == "" {
		return errors.New("no interrupted operation")
	}
	id := s.Current
	if id == "" {
		id = s.Pending
	}
	b, err := m.load(id)
	if err != nil {
		return err
	}
	if err = m.activate(b); err != nil {
		return err
	}
	return m.save(state{Schema: 1, Current: id, Previous: s.Previous})
}
func (m manager) remove(s state) error {
	if _, err := os.Lstat(filepath.Join(m.root, "secrets", "audit-settings.json")); err == nil || !os.IsNotExist(err) {
		return fmt.Errorf("check audit settings and run Set-WinLockAudit.ps1 -Action Restore before removal")
	}
	if s.Current == "" && s.Pending == "" {
		return errors.New("no managed installation")
	}
	s.Removing = true
	if err := m.save(s); err != nil {
		return err
	}
	if err := m.svc.stop(); err != nil {
		return err
	}
	if err := m.svc.remove(); err != nil {
		return err
	}
	for _, name := range programs {
		if err := os.Remove(filepath.Join(m.root, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := m.prune(state{}); err != nil {
		return err
	}
	return m.save(state{Schema: 1})
}
func (m manager) prune(s state) error {
	entries, err := os.ReadDir(m.dir())
	if err != nil {
		return err
	}
	for _, e := range entries {
		id := e.Name()
		if e.IsDir() && validID.MatchString(id) && id != s.Current && id != s.Previous && id != s.Pending {
			dir := filepath.Join(m.dir(), id)
			for _, name := range append(append([]string{"manifest.json"}, programs...), defaults...) {
				if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
					return err
				}
			}
			// Leave unrelated files untouched.
			if contents, err := os.ReadDir(dir); err != nil {
				return err
			} else if len(contents) == 0 {
				if err = os.Remove(dir); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Adopt an existing unversioned pilot only after the Windows adapter has
// validated its service path and identity. Preserve exact prior bytes.
func (m manager) legacy() (bundle, error) {
	b := bundle{meta: manifest{1, "0.0.0", map[string]string{}}, data: map[string][]byte{}}
	for _, name := range append(programs, defaults...) {
		data, err := os.ReadFile(filepath.Join(m.root, name))
		if err != nil || len(data) == 0 {
			return bundle{}, fmt.Errorf("missing legacy file %s", name)
		}
		b.data[name] = data
		b.meta.Files[name] = digest(data)
	}
	raw, err := json.Marshal(b.meta)
	b.data["manifest.json"] = raw
	b.id = digest(raw)
	return b, err
}
func (m manager) run(action string, incoming bundle, registered bool) error {
	s, err := m.read()
	if err != nil {
		return err
	}
	if action == "recover" {
		return m.recover(s)
	}
	if action == "remove" {
		return m.remove(s)
	}
	if s.Pending != "" || s.Removing {
		return errors.New("interrupted operation: run recover")
	}
	if s.Current == "" && registered && action == "install" {
		old, err := m.legacy()
		if err != nil {
			return err
		}
		if err = m.cache(old); err != nil {
			return err
		}
		s.Current = old.id
		if err = m.save(s); err != nil {
			return err
		}
	}
	var old bundle
	if s.Current != "" {
		old, err = m.load(s.Current)
		if err != nil {
			return err
		}
		if err = m.verify(old); err != nil {
			return err
		}
		if !registered {
			return errors.New("expected service missing")
		}
		fmt.Println("Installed WinLock", old.meta.Version)
	}
	switch action {
	case "verify":
		if s.Current == "" {
			return errors.New("no managed installation")
		}
		return nil
	case "rollback":
		incoming, err = m.load(s.Previous)
		if err != nil {
			return err
		}
	case "install":
		if s.Current != "" && compare(incoming.meta.Version, old.meta.Version) <= 0 {
			return errors.New("upgrade requires a newer version")
		}
		if s.Current == "" {
			for _, name := range programs {
				if _, err = os.Lstat(filepath.Join(m.root, name)); !os.IsNotExist(err) {
					return errors.New("unmanaged programs found")
				}
			}
			for _, name := range defaults {
				path := filepath.Join(m.root, name)
				if _, err = os.Stat(path); os.IsNotExist(err) {
					if err = replace(path, incoming.data[name]); err != nil {
						return err
					}
				} else if err != nil {
					return err
				}
			}
		}
		if err = m.cache(incoming); err != nil {
			return err
		}
	default:
		return errors.New("unknown operation")
	}
	s.Pending = incoming.id
	if err = m.save(s); err != nil {
		return err
	}
	fmt.Println("Activating WinLock", incoming.meta.Version)
	err = m.activate(incoming)
	committed := state{Schema: 1, Current: incoming.id, Previous: s.Current}
	if err == nil {
		err = m.save(committed)
	}
	if err != nil {
		if s.Current == "" {
			return fmt.Errorf("install incomplete, run recover or remove: %w", err)
		}
		if restore := m.recover(s); restore != nil {
			return errors.Join(err, fmt.Errorf("run recover: %w", restore))
		}
		return fmt.Errorf("previous release restored: %w", err)
	}
	return m.prune(committed)
}
