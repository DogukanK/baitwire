package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

// ptyName unlocks the other end of a pseudo-terminal and names it.
func ptyName(master int) (string, error) {
	var locked, n int32
	if err := ioctl(master, syscall.TIOCSPTLCK, unsafe.Pointer(&locked)); err != nil {
		return "", err
	}
	err := ioctl(master, syscall.TIOCGPTN, unsafe.Pointer(&n))
	return fmt.Sprintf("/dev/pts/%d", n), err
}
