package main

import "syscall"

const (
	getTermios = syscall.TIOCGETA
	setTermios = syscall.TIOCSETA
	noKey      = 0xff // the character that turns a key of the terminal off
)

var noKeys = []int{syscall.VSUSP, syscall.VDSUSP, syscall.VQUIT}
