#!/bin/sh
# Builds the adapter image. Run from the repository root with open egress:
# lab/vm/lockdown.sh off
set -eu
C=baitwire-lab-root
fedora=$(grep library/fedora lab/images.lock)
podman --connection "$C" pull -q "$fedora" >/dev/null
podman --connection "$C" build -t bw/attacker-opencode:lab --build-arg FEDORA_IMAGE="$fedora" lab/attackers/opencode
