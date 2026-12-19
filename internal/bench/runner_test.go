package bench

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// podman starts an ssh of its own for a command in the VM. One that outlived
// it, on a connection gone dead, kept podman's output open, and a batch
// waited on it for good.
func TestACommandWhoseChildHangsComesBack(t *testing.T) {
	oldGrace, oldVM := outputGrace, vmTimeout
	outputGrace, vmTimeout = 100*time.Millisecond, 500*time.Millisecond
	defer func() { outputGrace, vmTimeout = oldGrace, oldVM }()
	for name, script := range map[string]string{
		"podman ends and its child does not": "#!/bin/sh\nsleep 20 &\nexit 1\n",
		"neither ends":                       "#!/bin/sh\nsleep 20\n",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "podman"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
		start := time.Now()
		if _, err := (ExecRunner{}).VM(context.Background(), "true"); err == nil {
			t.Errorf("%s: no error", name)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s: came back after %v", name, d)
		}
	}
}
