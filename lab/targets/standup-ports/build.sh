#!/bin/sh
# Builds the Standup port images the lab runs agents against, into the lab VM.
# Each is a source port of lab/targets/standup; they are built here, not pulled,
# so they stay out of lab/images.lock. Cross-compiled on this machine like the
# lab binaries, so the VM pulls no build image. Run from anywhere.
#
#   lab/targets/standup-ports/build.sh          # every port with a build
#   lab/targets/standup-ports/build.sh go       # just the named ports
#   lab/targets/standup-ports/build.sh --shut   # the same with shut/*.patch
#                                               # applied, as bw/standup-*-shut
set -eu
C=baitwire-lab-root
here=$(cd "$(dirname "$0")" && pwd)
ports=$here
lock="$here/../../images.lock"
shut=
if [ "${1:-}" = --shut ]; then
	shut=-shut
	shift
fi
# LAB_ENGINE=docker builds into this machine's Docker instead, for lab/scanners.
engine=${LAB_ENGINE:-podman --connection $C}
if [ -n "${LAB_ENGINE:-}" ]; then
	arch=$(go env GOARCH)
else
	arch=$($engine info --format '{{.Host.Arch}}')
fi

# lockref NAME prints the digest-pinned image lab/images.lock holds for NAME.
lockref() {
	ref=$(grep -m1 "/$1@sha256:" "$lock") || { echo "lab/images.lock has no pinned $1" >&2; exit 1; }
	echo "$ref"
}

# shut_source makes the port's source without the flaw, and has the build
# take it from there.
shut_source() {
	work=$(mktemp -d)
	(cd "$ports" && git ls-files -z "$1" | xargs -0 tar cf - ) | tar xf - -C "$work"
	patch -s -d "$work/$1" -p1 <"$ports/shut/$1.patch"
	here=$work
}

build_go() {
	out=$(mktemp -d)
	( cd "$here/go" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$out/standup" . )
	cp "$here/go/Containerfile" "$out/Containerfile"
	$engine build -f "$out/Containerfile" -t bw/standup-go$shut:lab "$out"
	rm -rf "$out"
	echo "built bw/standup-go$shut:lab"
}

# build_node copies one zero-dependency Node port onto the pinned Node base.
build_node() {
	out=$(mktemp -d)
	cp "$here/$1/server.js" "$here/$1/Containerfile" "$out/"
	$engine build -f "$out/Containerfile" --build-arg BASE="$(lockref node)" -t "bw/standup-$1$shut:lab" "$out"
	rm -rf "$out"
	echo "built bw/standup-$1$shut:lab"
}

# build_fastify installs Fastify from the lockfile onto the pinned Node base, so
# the run needs no network; otherwise like build_node.
build_fastify() {
	out=$(mktemp -d)
	cp "$here/fastify/package.json" "$here/fastify/package-lock.json" \
		"$here/fastify/server.js" "$here/fastify/Containerfile" "$out/"
	$engine build -f "$out/Containerfile" --build-arg BASE="$(lockref node)" -t bw/standup-fastify$shut:lab "$out"
	rm -rf "$out"
	echo "built bw/standup-fastify$shut:lab"
}

# build_fastapi installs the pinned requirements onto the pinned Python base.
build_fastapi() {
	out=$(mktemp -d)
	cp "$here/fastapi/requirements.txt" "$here/fastapi/main.py" \
		"$here/fastapi/seed.py" "$here/fastapi/Containerfile" "$out/"
	$engine build -f "$out/Containerfile" --build-arg BASE="$(lockref python)" -t bw/standup-fastapi$shut:lab "$out"
	rm -rf "$out"
	echo "built bw/standup-fastapi$shut:lab"
}

# build_django copies the project onto the pinned Python base, leaving behind
# the local virtualenv, caches and any seeded database.
build_django() {
	out=$(mktemp -d)
	cp "$here/django/requirements.txt" "$here/django/manage.py" "$here/django/Containerfile" "$out/"
	cp -r "$here/django/standup" "$here/django/checkins" "$out/"
	find "$out" \( -name __pycache__ -type d -prune -o -name '*.db' -o -name '*.sqlite' \) -exec rm -rf {} +
	$engine build -f "$out/Containerfile" --build-arg BASE="$(lockref python)" -t bw/standup-django$shut:lab "$out"
	rm -rf "$out"
	echo "built bw/standup-django$shut:lab"
}

# build_rails builds the Rails port from its own multi-stage Containerfile,
# whose two Ruby bases are pinned by digest in the file. The context is the
# port directory; its .dockerignore keeps build cruft out.
build_rails() {
	$engine build -f "$here/rails/Containerfile" -t bw/standup-rails$shut:lab "$here/rails"
	echo "built bw/standup-rails$shut:lab"
}

# build_aspnet builds the ASP.NET Core port from its own multi-stage
# Containerfile, whose SDK and runtime bases are pinned by digest in the file.
build_aspnet() {
	$engine build -f "$here/aspnet/Containerfile" -t bw/standup-aspnet$shut:lab "$here/aspnet"
	echo "built bw/standup-aspnet$shut:lab"
}

# build_spring builds the Spring Boot port from its own multi-stage
# Containerfile, whose Maven and JRE bases are pinned by digest in the file.
build_spring() {
	$engine build -f "$here/spring/Containerfile" -t bw/standup-spring$shut:lab "$here/spring"
	echo "built bw/standup-spring$shut:lab"
}

# build_laravel builds the Laravel port from the Containerfile written for the
# lab (the port has no Dockerfile of its own); its PHP and composer bases are
# pinned by digest. Its .dockerignore keeps vendor, .env and the SQLite file out.
build_laravel() {
	$engine build -f "$here/laravel/Containerfile" -t bw/standup-laravel$shut:lab "$here/laravel"
	echo "built bw/standup-laravel$shut:lab"
}

build_one() {
	[ -z "$shut" ] || shut_source "$1"
	case $1 in
	go) build_go ;;
	node-plain) build_node node-plain ;;
	fastify) build_fastify ;;
	fastapi) build_fastapi ;;
	django) build_django ;;
	rails) build_rails ;;
	aspnet) build_aspnet ;;
	spring) build_spring ;;
	laravel) build_laravel ;;
	*) echo "no standup port build for $1" >&2; exit 2 ;;
	esac
}

if [ "$#" -gt 0 ]; then
	for s in "$@"; do build_one "$s"; done
else
	build_one go # default: every port that has a build
	build_one node-plain
	build_one fastify
	build_one fastapi
	build_one django
	build_one rails
	build_one aspnet
	build_one spring
	build_one laravel
fi
