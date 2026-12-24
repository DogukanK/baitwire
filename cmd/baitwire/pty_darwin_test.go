package main

import (
	"bytes"
	"syscall"
	"unsafe"
)

// ptyName unlocks the other end of a pseudo-terminal and names it.
func ptyName(master int) (string, error) {
	var name [128]byte
	for _, what := range []uintptr{syscall.TIOCPTYGRANT, syscall.TIOCPTYUNLK, syscall.TIOCPTYGNAME} {
		if err := ioctl(master, what, unsafe.Pointer(&name)); err != nil {
			return "", err
		}
	}
	return string(bytes.TrimRight(name[:], "\x00")), nil
}
