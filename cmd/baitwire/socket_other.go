//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package main

import (
	"errors"
	"net"
)

// A socket file's owner, group and mode are what keep other users from
// the admin listener, and this system has none of them to give it.
func listenOwnSocket(string) (net.Listener, error) {
	return nil, errors.New("the admin listener on a socket is not for this system: use 127.0.0.1:PORT here")
}
