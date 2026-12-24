//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// TestLiveChild is not a test: it is baitwire in the pseudo-terminal that
// TestLiveOnATerminal opens.
func TestLiveChild(t *testing.T) {
	how := os.Getenv("BAITWIRE_LIVE_CHILD")
	if how == "" {
		t.Skip("run by TestLiveOnATerminal")
	}
	if how != "panic" {
		if err := run(strings.Split(how, "\n"), os.Stdout); err != nil {
			t.Fatal(err)
		}
		return
	}
	feed := make(chan news)
	go func() {
		defer teller(t.Context(), feed).fell()
		panic("what reads the log fell")
	}()
	newLive(os.Stdout, "").onScreen(context.Background(), feed, "watch")
}

// The live screen takes a terminal and gives it back as it was, however it
// ends.
func TestLiveOnATerminal(t *testing.T) {
	file := filepath.Join(t.TempDir(), "alerts.jsonl")
	if err := os.WriteFile(file, []byte(strings.Join(visitLines(), "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	watched := "watch\n--live\n--alert-log\n" + file
	for name, c := range map[string]struct {
		how  string
		key  string
		sig  syscall.Signal
		says string // after the screen is gone
		asks bool   // what feeds the pipe asks for a password first
	}{
		"q":       {how: watched, key: "jq"},
		"Ctrl-C":  {how: watched, key: "\x03"},
		"SIGTERM": {how: watched, sig: syscall.SIGTERM},
		"SIGHUP":  {how: watched, sig: syscall.SIGHUP},
		"pipe":    {how: "watch\n--live\n--alert-log\n-", key: "q", asks: true},
		"panic":   {how: "panic", says: "what reads the log fell"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			master, slave := openPTY(t)
			resize(t, master, 100, 31)
			var before, after syscall.Termios
			if err := ioctl(int(slave.Fd()), getTermios, unsafe.Pointer(&before)); err != nil {
				t.Fatal(err)
			}
			// A shell owns the terminal, as it does at a desk: on macOS it is
			// gone with the process that owns it.
			script := `trap : INT TERM HUP; "$0" "$@"; echo "ended with $?"; while :; do sleep 1; done`
			if c.asks {
				script = strings.Replace(script, `"$0"`, `cat "$FEED" | "$0"`, 1)
				silent := before
				silent.Lflag &^= syscall.ECHO
				if err := ioctl(int(slave.Fd()), setTermios, unsafe.Pointer(&silent)); err != nil {
					t.Fatal(err)
				}
			}
			child := exec.Command("sh", "-c", script, os.Args[0], "-test.run=^TestLiveChild$")
			child.Env = append(os.Environ(), "BAITWIRE_LIVE_CHILD="+c.how, "FEED="+file, "TERM=xterm-256color", "CI=", "NO_COLOR=")
			child.Stdin, child.Stdout, child.Stderr = slave, slave, slave
			child.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			group := -child.Process.Pid
			defer child.Wait()
			defer syscall.Kill(group, syscall.SIGKILL)
			out := &shared{}
			go io.Copy(out, master)
			if c.asks {
				time.Sleep(2 * time.Second)
				if out.String() != "" {
					t.Errorf("it took the terminal while a password was asked for: %q", out)
				}
				if err := ioctl(int(slave.Fd()), setTermios, unsafe.Pointer(&before)); err != nil {
					t.Fatal(err)
				}
			}
			until(t, out, "\x1b[?1049h")
			if c.how == watched {
				until(t, out, "Proof: that value was made for this client alone.")
				resize(t, master, 60, 10)
				until(t, out, "The live screen needs 80 columns")
			}
			if c.key != "" {
				master.WriteString(c.key)
			}
			if c.sig != 0 {
				syscall.Kill(group, c.sig)
			}
			if until(t, out, "ended with "); strings.Contains(out.String(), "ended with 0") == (c.how == "panic") {
				t.Errorf("it did not end as it should:\n%q", out)
			}
			if err := ioctl(int(slave.Fd()), getTermios, unsafe.Pointer(&after)); err != nil {
				t.Fatal(err)
			}
			if after.Lflag&^syscall.PENDIN != before.Lflag&^syscall.PENDIN || after.Iflag != before.Iflag || after.Cc != before.Cc {
				t.Errorf("the terminal is not as it was: %+v, was %+v", after, before)
			}
			until(t, out, "\x1b[?25h\x1b[?1049l")
			_, rest, _ := bytes.Cut([]byte(out.String()), []byte("\x1b[?1049l"))
			if c.says != "" {
				until(t, out, c.says)
			} else if bytes.Contains(rest, []byte("\x1b[")) {
				t.Errorf("something was drawn after the screen was gone: %q", rest)
			}
		})
	}
}

func resize(t *testing.T, master *os.File, w, h uint16) {
	t.Helper()
	size := struct{ rows, cols, x, y uint16 }{h, w, 0, 0}
	if err := ioctl(int(master.Fd()), syscall.TIOCSWINSZ, unsafe.Pointer(&size)); err != nil {
		t.Fatal(err)
	}
}

// openPTY opens a pseudo-terminal, or skips the test where there is none.
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal here: %v", err)
	}
	name, err := ptyName(int(master.Fd()))
	if err != nil {
		t.Skipf("no pseudo-terminal here: %v", err)
	}
	if slave, err = os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0); err != nil {
		t.Fatal(fmt.Errorf("the other end of the pseudo-terminal: %w", err))
	}
	t.Cleanup(func() { slave.Close(); master.Close() })
	return master, slave
}
