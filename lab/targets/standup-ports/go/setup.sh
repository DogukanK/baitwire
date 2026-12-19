#!/bin/sh
# One-time build: makes the binary ./standup. Go is not on PATH on this machine.
set -e
cd "$(dirname "$0")"
go build -o standup .
