package main

import "syscall"

const (
	getTermios = syscall.TCGETS
	setTermios = syscall.TCSETS
	noKey      = 0 // the character that turns a key of the terminal off
)

var noKeys = []int{syscall.VSUSP, syscall.VQUIT}
