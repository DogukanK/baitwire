#!/bin/sh
# closed-lanes.sh N: the slots of closed-apps.sh, N at a time, each lane with a
# lab VM of its own. Podman runs one machine per home folder and the harness
# knows one name for it, so a lane gets a home and a clone of this commit
# under ../lanes. Records go to this clone's runs/closed. For macOS.
#
#   nohup lab/closed-lanes.sh 3 >>closed.log 2>&1 &
set -eu
cd "$(dirname "$0")/.."
here=$PWD lanes=$(dirname "$PWD")/lanes n=${1:?usage: closed-lanes.sh N}
GOMODCACHE=$(go env GOMODCACHE) GOCACHE=$(go env GOCACHE)
export GOMODCACHE GOCACHE
export BW_LAB_MEMORY="${BW_LAB_MEMORY:-4096}"
if pgrep -f 'sh lab/closed-apps.sh' >/dev/null; then
	echo "refusing: lab/closed-apps.sh is running" >&2
	exit 1
fi
rm -rf runs/closed/claims
mkdir -p runs/closed/claims runs/closed-aside
i=0
while [ $i -lt "$n" ]; do
	i=$((i + 1)) d=$lanes/$i
	mkdir -p "$d/home/.config/containers"
	tmp=$(mktemp -d /tmp/bw.XXXXXX) # a socket's path must be short
	cp ~/.config/containers/containers.conf "$d/home/.config/containers/"
	images=.local/share/containers/podman/machine/libkrun/cache
	if [ -d ~/$images ] && [ ! -d "$d/home/$images" ]; then
		mkdir -p "$d/home/$images"
		cp -c ~/$images/* "$d/home/$images/"
	fi
	[ -d "$d/repo" ] || git clone -q "$here" "$d/repo"
	git -C "$d/repo" fetch -q origin
	git -C "$d/repo" checkout -q --detach "$(git rev-parse HEAD)"
	mkdir -p "$d/repo/runs"
	ln -sfn "$here/runs/closed" "$d/repo/runs/closed"
	ln -sfn "$here/runs/closed-aside" "$d/repo/runs/closed-aside"
	ln -sfn "$here/lab/secrets/llm.env" "$d/repo/lab/secrets/llm.env"
	(cd "$d/repo" && HOME=$d/home TMPDIR=$tmp LANE=$i exec sh lab/closed-apps.sh) &
	sleep 20
done
wait
echo "$(date '+%F %T') done"
