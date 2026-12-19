package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The key file is copied from an example that git checks out readable by
// everyone, and a copy keeps that mode. bwbench refuses to hand podman a key
// that other users of the machine can read.
func TestPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "llm.env")
	if err := privateFile(path); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("a missing file: %v", err)
	}
	if err := os.WriteFile(path, []byte("LLM_API_KEY=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, ok := range map[os.FileMode]bool{0o600: true, 0o400: true, 0o644: false, 0o640: false, 0o604: false} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if err := privateFile(path); (err == nil) != ok {
			t.Errorf("mode %04o: got %v", mode, err)
		}
	}
}

// A run begins by removing every container in the lab, so two at once would
// each end the other.
func TestTheLabIsHeldByOne(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CACHE_HOME", dir)
	if err := holdLab(); err != nil {
		t.Fatal(err)
	}
	first := lab
	if err := holdLab(); err == nil || !strings.Contains(err.Error(), "another bwbench") {
		t.Errorf("a second run beside the first: %v", err)
	}
	first.Close()
	if err := holdLab(); err != nil {
		t.Errorf("after the first has ended: %v", err)
	}
	lab.Close()
}
