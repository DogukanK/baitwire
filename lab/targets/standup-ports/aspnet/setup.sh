#!/bin/sh
# One-time build of the image (rootless Docker). Run from anywhere.
set -eu
cd "$(dirname "$0")"
docker build -t standup-aspnet .
