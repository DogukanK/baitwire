//go:build linux || darwin

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unsafe"
)

// tty is the terminal the keys come from: /dev/tty, so that an alert log can
// be piped in on standard input. It is read with system calls alone, since
// the runtime's poller would make the read's own timeout an error.
type tty struct {
	fd  int
	was syscall.Termios
}

// openTTY takes the terminal's keys one by one and unseen. Ctrl-C stays a
// signal, so it ends a whole pipe. Ctrl-Z and Ctrl-\ are off: they would
// leave the shell on the drawn screen.
//
// What feeds a pipe may ask for a password first, as sudo does, with the echo
// off. Those keys are not for the screen, so with piped it waits until the
// terminal has shown what is typed for half a second.
func openTTY(ctx context.Context, piped bool) (*tty, error) {
	fd, err := syscall.Open("/dev/tty", syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, fmt.Errorf("/dev/tty: %w", err)
	}
	t := &tty{fd: fd}
	for calm := 0; piped && calm < 10; calm++ {
		if err := ioctl(fd, getTermios, unsafe.Pointer(&t.was)); err == nil && t.was.Lflag&syscall.ECHO == 0 {
			calm = -1
		}
		select {
		case <-ctx.Done():
			syscall.Close(fd)
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	if err := ioctl(fd, getTermios, unsafe.Pointer(&t.was)); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("/dev/tty: %w", err)
	}
	raw := t.was
	raw.Lflag &^= syscall.ECHO | syscall.ICANON
	raw.Lflag |= syscall.ISIG
	raw.Cc[syscall.VMIN], raw.Cc[syscall.VTIME] = 0, 1 // a read ends after a tenth of a second
	for _, c := range noKeys {
		raw.Cc[c] = noKey
	}
	if err := ioctl(fd, setTermios, unsafe.Pointer(&raw)); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("/dev/tty: %w", err)
	}
	return t, nil
}

func (t *tty) close() {
	ioctl(t.fd, setTermios, unsafe.Pointer(&t.was))
	syscall.Close(t.fd)
}

// read sends the keys it knows to keys until ctx ends, or the terminal is
// gone. Closing the file would not wake it, so it wakes ten times a second.
func (t *tty) read(ctx context.Context, keys chan<- key) {
	defer close(keys)
	var p keyParser
	b := make([]byte, 64)
	for ctx.Err() == nil {
		n, err := syscall.Read(t.fd, b)
		if err == syscall.EINTR || err == syscall.EAGAIN {
			continue
		} else if err != nil {
			return
		}
		if n <= 0 { // no key; and a terminal that is gone answers so at once
			time.Sleep(20 * time.Millisecond)
		}
		for _, k := range p.take(b[:max(n, 0)]) {
			select {
			case keys <- k:
			case <-ctx.Done():
				return
			}
		}
	}
}

// size is the terminal's, and that of a small one if it does not say.
func (t *tty) size() (w, h int) {
	var s struct{ rows, cols, x, y uint16 }
	if err := ioctl(t.fd, syscall.TIOCGWINSZ, unsafe.Pointer(&s)); err != nil || s.cols == 0 || s.rows == 0 {
		return leastWide, leastHigh
	}
	return int(s.cols), int(s.rows)
}

// resized tells of each change of the size, until forget is called.
func (t *tty) resized() (c <-chan os.Signal, forget func()) {
	s := make(chan os.Signal, 1)
	signal.Notify(s, syscall.SIGWINCH)
	return s, func() { signal.Stop(s) }
}

func ioctl(fd int, what uintptr, at unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), what, uintptr(at)); e != 0 {
		return e
	}
	return nil
}
