package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLastFailure(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	if got := lastFailure(root); got != "" {
		t.Fatal(got)
	}
	const ok = "2026-12-18T21:15:05Z stage=commit observation sqlite_code=5\n"
	for _, tc := range []struct{ in, want string }{
		{ok, "2026-12-18 21:15:05 UTC · commit observation · SQLite 5"},
		{strings.Replace(ok, "=5", "=0", 1), "2026-12-18 21:15:05 UTC · commit observation"},
		{ok + "extra", "Service failure record unavailable"},
		{strings.Replace(ok, "observation", "secret", 1), "Service failure record unavailable"},
		{strings.Replace(ok, "-18T", "-38T", 1), "Service failure record unavailable"},
		{strings.Repeat("x", 1024), "Service failure record unavailable"},
	} {
		if err := os.WriteFile(filepath.Join(root, "data", "last-service-failure.txt"), []byte(tc.in), 0600); err != nil {
			t.Fatal(err)
		}
		if got := lastFailure(root); got != tc.want {
			t.Errorf("got %q want %q", got, tc.want)
		}
	}
}
