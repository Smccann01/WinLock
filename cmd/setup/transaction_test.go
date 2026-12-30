package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

type fakeService struct {
	running, fail bool
	stops         int
}

func (s *fakeService) stop() error { s.running = false; s.stops++; return nil }
func (s *fakeService) start() error {
	if s.fail {
		s.fail = false
		return errors.New("health failure")
	}
	s.running = true
	return nil
}
func (s *fakeService) remove() error { return nil }
func fixture(t *testing.T) (manager, *fakeService) {
	t.Helper()
	svc := new(fakeService)
	m := manager{t.TempDir(), svc}
	for _, dir := range []string{"releases", "data", "secrets"} {
		must(t, os.Mkdir(filepath.Join(m.root, dir), 0700))
	}
	return m, svc
}
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func pack(t *testing.T, v string) bundle {
	t.Helper()
	source := fstest.MapFS{}
	meta := manifest{1, v, map[string]string{}}
	for _, name := range append(programs, defaults...) {
		data := []byte(name + "-" + v)
		source[name] = &fstest.MapFile{Data: data}
		meta.Files[name] = digest(data)
	}
	raw, err := json.Marshal(meta)
	must(t, err)
	source["manifest.json"] = &fstest.MapFile{Data: raw}
	b, err := decode(source, digest(raw))
	must(t, err)
	source["agent.exe"].Data = []byte("altered")
	if _, err = decode(source, digest(raw)); err == nil {
		t.Fatal("tampered payload accepted")
	}
	if _, err = decode(source, digest(nil)); err == nil {
		t.Fatal("wrong manifest accepted")
	}
	return b
}
func TestLifecycle(t *testing.T) {
	m, svc := fixture(t)
	a, b := pack(t, "0.9.0"), pack(t, "0.20.0")
	must(t, m.run("install", a, false))
	keep := []string{"policy.json", "canary.txt", "data/observe.db", "secrets/device.json", "secrets/membership.key", "response.jsonl"}
	for _, p := range keep {
		must(t, os.WriteFile(filepath.Join(m.root, p), []byte("retain"), 0600))
	}
	assertKept := func() {
		for _, p := range keep {
			data, err := os.ReadFile(filepath.Join(m.root, p))
			must(t, err)
			if string(data) != "retain" {
				t.Fatal(p)
			}
		}
	}
	must(t, m.run("install", b, true))
	must(t, m.verify(b))
	if err := m.run("install", a, true); err == nil {
		t.Fatal("silent downgrade")
	}
	must(t, m.run("rollback", b, true))
	must(t, m.verify(a))
	assertKept()
	svc.fail = true
	if err := m.run("install", b, true); err == nil || !svc.running {
		t.Fatal("expected automatic restoration", err)
	}
	must(t, m.verify(a))
	// Simulate termination between the first and second file replacement.
	st, err := m.read()
	must(t, err)
	st.Pending = b.id
	must(t, m.save(st))
	must(t, replace(filepath.Join(m.root, "agent.exe"), b.data["agent.exe"]))
	if err = m.run("install", b, true); err == nil {
		t.Fatal("ignored pending transaction")
	}
	must(t, m.run("recover", b, true))
	must(t, m.verify(a))
	assertKept()
	must(t, m.run("remove", b, true))
	assertKept()
	if svc.running {
		t.Fatal("service still running")
	}
	for _, p := range programs {
		if _, err = os.Stat(filepath.Join(m.root, p)); !os.IsNotExist(err) {
			t.Fatal(p)
		}
	}
	must(t, m.run("install", b, false))
	assertKept()
}
func TestCorruption(t *testing.T) {
	m, svc := fixture(t)
	a, b := pack(t, "1.0.0"), pack(t, "1.0.1")
	must(t, m.run("install", a, false))
	must(t, m.run("install", b, true))
	stops := svc.stops
	must(t, replace(filepath.Join(m.dir(), a.id, "agent.exe"), []byte("bad")))
	if m.run("rollback", b, true) == nil || svc.stops != stops {
		t.Fatal("corrupt backup not rejected before stop")
	}
	must(t, replace(filepath.Join(m.root, "control.exe"), []byte("bad")))
	if m.run("verify", b, true) == nil {
		t.Fatal("modified install accepted")
	}
}
func TestFirstInstallRecoveryAndLegacy(t *testing.T) {
	m, svc := fixture(t)
	b := pack(t, "1.0.0")
	svc.fail = true
	if m.run("install", b, false) == nil {
		t.Fatal("expected failed install")
	}
	must(t, m.run("recover", b, true))
	must(t, m.verify(b))
	legacy, _ := fixture(t)
	for _, name := range append(programs, defaults...) {
		must(t, replace(filepath.Join(legacy.root, name), []byte("legacy")))
	}
	must(t, legacy.run("install", b, true))
	must(t, legacy.run("rollback", b, true))
	for _, name := range programs {
		data, err := os.ReadFile(filepath.Join(legacy.root, name))
		must(t, err)
		if string(data) != "legacy" {
			t.Fatal(name)
		}
	}
}
func TestInterruptedRemoval(t *testing.T) {
	m, svc := fixture(t)
	a := pack(t, "0.20.0")
	must(t, m.run("install", a, false))
	s, err := m.read()
	must(t, err)
	s.Removing = true
	must(t, m.save(s))
	must(t, os.Remove(filepath.Join(m.root, "agent.exe")))
	extra := filepath.Join(m.dir(), s.Current, "personal.txt")
	must(t, os.WriteFile(extra, []byte("retain"), 0600))
	must(t, m.run("recover", a, true))
	if svc.running {
		t.Fatal("service remained active")
	}
	if _, err = os.Stat(extra); err != nil {
		t.Fatal(err)
	}
}

func TestRemoveRequiresAuditRestore(t *testing.T) {
	m, svc := fixture(t)
	svc.running = true
	must(t, os.WriteFile(filepath.Join(m.root, "secrets", "audit-settings.json"), []byte("{}"), 0600))
	if err := m.remove(state{Current: "0.28.0"}); err == nil || !svc.running || svc.stops != 0 {
		t.Fatal("uninstall proceeded with pending restoration", err)
	}
}
