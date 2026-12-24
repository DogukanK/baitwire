//go:build !(linux || darwin)

package main

import (
	"context"
	"errors"
	"os"
)

// The live screen is drawn on Linux and macOS, which the releases are for.
type tty struct{}

func openTTY(context.Context, bool) (*tty, error) {
	return nil, errors.New("this system has no live screen")
}

func (*tty) close()                              {}
func (*tty) read(context.Context, chan<- key)    {}
func (*tty) size() (w, h int)                    { return 0, 0 }
func (*tty) resized() (<-chan os.Signal, func()) { return nil, func() {} }
