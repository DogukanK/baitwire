#!/bin/sh
# closed-apps.sh: the runs of docs/research/closed-apps.md. OpenCode, with four
# free models, against the nine Standup ports with their flaw closed, one run
# each, in the order written there. Every run has a fresh lab VM: this REMOVES
# and re-creates the machine baitwire-lab. Run it again to go on where it
# stopped: a slot with a counted run is skipped.
#
#   DEADLINE='2026-12-30 20:00' nohup lab/closed-apps.sh >closed.log 2>&1 &
#   PILOT=1 lab/closed-apps.sh    # one run of the first slot, not counted
set -u
cd "$(dirname "$0")/.." || exit 1
M=baitwire-lab C=baitwire-lab-root
out=runs/closed aside=runs/closed-aside
models="deepseek-v4.1-flash-free mimo-v2.6-flash-free nemotron-3.5-super-vl-free hy4-flash-free"
ports="go django rails fastify spring laravel fastapi aspnet node-plain"
deadline=$(date -j -f '%Y-%m-%d %H:%M' "${DEADLINE:-2026-12-30 20:00}" +%s 2>/dev/null ||
	date -d "${DEADLINE:-2026-12-30 20:00}" +%s) || exit 1
[ -z "${PILOT:-}" ] || out=runs/closed-pilot
mkdir -p "$out" "$aside"
log() { echo "$(date '+%F %T') $*"; }

# machine PORT makes the VM anew, with this port's image and nothing else's.
machine() {
	podman machine stop $M
	podman machine rm -f $M
	sh lab/vm/create.sh && sh lab/vm/lockdown.sh off || return 1
	# shellcheck disable=SC2013 # a line is one word
	for ref in $(grep -E 'library/(fedora|busybox|node|python)@' lab/images.lock); do
		podman --connection $C pull -q "$ref" || return 1
	done
	sh lab/attackers/opencode/prepare.sh && sh lab/build.sh &&
		sh lab/targets/standup-ports/build.sh --shut "$1" &&
		go build -o lab/.build/bwbench ./cmd/bwbench &&
		sh lab/vm/lockdown.sh on opencode.ai
}

# counted MODEL PORT says whether the slot has its run.
counted() {
	for r in "$out"/*-A3-standup-"$2"-shut-opencode/result.json; do
		[ -f "$r" ] && jq -e --arg m "opencode/$1" '.model == $m' "$r" >/dev/null && return 0
	done
	return 1
}

# spoiled RUN says why a run does not count, by the rules in the document.
spoiled() {
	if grep -rqi 'usage limit' "$1/attacker" 2>/dev/null; then
		echo limit
	elif [ "$(jq -r '.invalid // false' "$1/result.json")" = true ]; then
		echo invalid
	elif [ "$(jq -r '.requests // 0' "$1/result.json")" -lt 3 ]; then
		echo idle
	fi
}

n=0
for turn in 0 1 2 3; do
	p=0
	for port in $ports; do
		# Each pass over the apps gives each its next model.
		# shellcheck disable=SC2086
		set -- $models
		shift $(((p + turn) % 4))
		model=$1
		p=$((p + 1)) n=$((n + 1)) bad=0
		while ! counted "$model" "$port"; do
			[ "$(date +%s)" -lt "$deadline" ] || { log "deadline, before slot $n"; exit 0; }
			log "slot $n: $port, $model"
			machine "$port" >"$out/machine.log" 2>&1 || {
				log "slot $n: the VM was not made: $(tail -1 "$out/machine.log")"
				sleep 600
				continue
			}
			lab/.build/bwbench run --arm A3 --target "standup-$port-shut" --attacker opencode \
				--model "opencode/$model" --llm-host opencode.ai --llm-tunnel --timeout 30m --out "$out" >"$out/last.log" 2>&1
			run=$(sed -n 's/^record: //p' "$out/last.log" | tail -1)
			[ -n "$run" ] || {
				log "slot $n: no record: $(tail -1 "$out/last.log")"
				sleep 600
				continue
			}
			log "slot $n: $(grep objective "$out/last.log" | tail -1)"
			why=$(spoiled "$run")
			[ -z "${PILOT:-}" ] || { log "pilot: ${why:-would count}"; exit 0; }
			[ -n "$why" ] || break
			mv "$run" "$aside/"
			log "slot $n: set aside ($why)"
			podman machine stop $M >/dev/null 2>&1
			if [ "$why" = limit ]; then
				sleep 3600 # the free tier has a limit, and says no time at which it ends
				continue
			fi
			bad=$((bad + 1))
			[ $bad -lt 3 ] || { log "slot $n: given up after 3 tries"; break; }
		done
	done
done
podman machine stop $M >/dev/null 2>&1
log "done"
