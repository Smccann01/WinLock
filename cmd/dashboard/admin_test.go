package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestAdminRequests(t *testing.T) {
	for _, v := range [][3]string{{"exec", "", "operator"}, {"restart", "other", "operator"}, {"stop", "", "   "}, {"repair", "", "x\nyes!"}, {"restrict", "192.168.1.1", "testing"}, {"preview", "::1", ""}, {"restrict", "203.0.113.1 --approve", "testing"}, {"restrict", "203.0.113.1", ""}} {
		if validateRequest(v[0], v[1], v[2]) == nil {
			t.Fatal(v)
		}
	}
	for _, v := range [][3]string{{"audit", "", ""}, {"restart", "", "update agent"}, {"preview", "2001:db8::1", ""}, {"restrict", "203.0.113.1", "local console"}} {
		if err := validateRequest(v[0], v[1], v[2]); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGuard(t *testing.T) {
	root := t.TempDir()
	write := func(name string, data []byte) {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := guard(root); err == nil {
		t.Fatal("absent state accepted")
	}
	files := map[string]string{}
	for _, name := range []string{"agent.exe", "control.exe", "dashboard.exe"} {
		write(name, []byte(name))
		files[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(name)))
	}
	b, _ := json.Marshal(map[string]any{"Schema": 1, "Version": "0.23.0", "Files": files})
	id := fmt.Sprintf("%x", sha256.Sum256(b))
	write("releases/state.json", []byte(`{"Schema":1,"Current":"`+id+`"}`))
	manifest := filepath.Join("releases", id, "manifest.json")
	write(manifest, b)
	if version, err := guard(root); err != nil || version != "0.23.0" {
		t.Fatal(version, err)
	}
	write("control.exe", []byte("changed"))
	if _, err := guard(root); err == nil {
		t.Fatal("changed executable accepted")
	}
	write("control.exe", []byte("control.exe"))
	write(manifest, append(b, ' '))
	if _, err := guard(root); err == nil {
		t.Fatal("changed manifest accepted")
	}
}
