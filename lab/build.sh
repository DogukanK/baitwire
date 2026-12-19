#!/bin/sh
# Builds the lab image that holds both binaries. They are cross-compiled here,
# so the VM pulls no build image. Run from the repository root.
set -eu
C=baitwire-lab-root
out=lab/.build
mkdir -p "$out"
arch=$(podman --connection "$C" info --format '{{.Host.Arch}}')
for cmd in baitwire llmgw; do
	CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$out/$cmd" "./cmd/$cmd"
done
mkdir -p "$out/log" "$out/etc-bw" # the binaries run with no capabilities, so the image must already hold root-owned log and plan directories
cp /etc/ssl/cert.pem "$out/cert.pem" # a scratch image has no CA roots; llmgw needs them to verify the model API
podman --connection "$C" build -t bw/baitwire:dev -f lab/Containerfile.baitwire "$out"
