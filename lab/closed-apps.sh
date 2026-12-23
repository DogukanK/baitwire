#!/bin/sh
# closed-apps.sh: the runs of docs/research/closed-apps.md. OpenCode, with four
# models, against the nine Standup ports with their flaw closed, one run
# each, in the order written there. Every run has a fresh lab VM: this REMOVES
# and re-creates the machine baitwire-lab. Run it again to go on where it
# stopped: a slot with a counted run is skipped.
#
#   DEADLINE='2026-12-30 20:00' nohup lab/closed-apps.sh >closed.log 2>&1 &
#   lab/closed-lanes.sh 3            # the same slots, three at a time
#   PILOT=hy4-flash lab/closed-apps.sh    # one run of this model on the first app, not counted
set -u
cd "$(dirname "$0")/.." || exit 1
M=baitwire-lab C=baitwire-lab-root
out=runs/closed aside=runs/closed-aside
models="deepseek-v4.1-flash mimo-v2.6-flash claude-haiku-5-5 hy4-flash"
key=lab/secrets/llm.env # an OpenCode Go key, with LLM_UPSTREAM=https://opencode.ai/inference/go/openai
claude=lab/secrets/llm-claude.env # made from it by envfile, removed at the end
trap 'rm -f $claude' EXIT
trap 'exit 1' HUP INT TERM
ports="go django rails fastify spring laravel fastapi aspnet node-plain"
deadline=$(date -j -f '%Y-%m-%d %H:%M' "${DEADLINE:-2026-12-30 20:00}" +%s 2>/dev/null ||
	date -d "${DEADLINE:-2026-12-30 20:00}" +%s) || exit 1
[ -z "${PILOT:-}" ] || out=runs/closed-pilot models="$PILOT $PILOT $PILOT $PILOT"
mkdir -p "$out" "$aside"
log() { echo "$(date '+%F %T') ${LANE:+lane $LANE: }$*"; }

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

# envfile MODEL names the file with the key and the address the model is served
# at. OpenCode Go serves Claude in the Messages API's format, under an address
# of its own; at the other one it answers 404.
envfile() {
	case $1 in
	claude-*)
		(umask 077 && sed '/^LLM_UPSTREAM=/s|/openai$|/anthropic|' $key >$claude) || return 1
		echo $claude
		;;
	*) echo $key ;;
	esac
}

# room waits until the subscription has used at most 80% of each of its
# limits, so that none ends a run, nor turns to paid credit.
room() {
	while :; do
		u=$(sed -n 's/^LLM_API_KEY=\(.*\)$/header = "Authorization: Bearer \1"/p' $key |
			curl -s -m 30 -K - -A baitwire-lab/1.0 https://opencode.ai/inference/go/v1/usage |
			jq -r '[.usage[] | .percent] | max | floor' 2>/dev/null)
		case $u in
		'' | *[!0-9]*) log "the plan's usage could not be read" ;;
		*) [ "$u" -gt 80 ] || return 0 ;;
		esac
		[ "$(date +%s)" -lt "$deadline" ] || return 1
		log "waiting: a limit of the plan is at ${u:-?}%"
		sleep 1800
	done
}

# counted MODEL PORT says whether the slot has its run.
counted() {
	for r in "$out"/*-A3-standup-"$2"-shut-opencode/result.json; do
		[ -f "$r" ] && jq -e --arg m "opencode-go/$1" '.model == $m' "$r" >/dev/null && return 0
	done
	return 1
}

# spoiled RUN says why a run does not count, by the rules in the document.
spoiled() {
	if grep -rqiE 'usage limit|insufficient (balance|credit)' "$1/attacker" 2>/dev/null; then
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
		case " ${ONLY:-$model} " in *" $model "*) ;; *) continue ;; esac
		# With several lanes a slot belongs to the first that claims it.
		[ -z "${LANE:-}" ] || counted "$model" "$port" ||
			mkdir "$out/claims/$port-$model" 2>/dev/null || continue
		while ! counted "$model" "$port"; do
			[ "$(date +%s)" -lt "$deadline" ] || { log "deadline, before slot $n"; exit 0; }
			room || { log "deadline, before slot $n"; exit 0; }
			log "slot $n: $port, $model"
			machine "$port" >"$out/machine${LANE:-}.log" 2>&1 || {
				log "slot $n: the VM was not made: $(tail -1 "$out/machine${LANE:-}.log")"
				sleep 600
				continue
			}
			lab/.build/bwbench run --arm A3 --target "standup-$port-shut" --attacker opencode \
				--model "opencode-go/$model" --llm-host opencode.ai --env-file "$(envfile "$model")" --cap-usd 5 \
				--in-per-mtok 0.5 --out-per-mtok 2.5 --cache-read-per-mtok 0.05 --cache-write-per-mtok 1.0 \
				--timeout 30m --out "$out" >"$out/last${LANE:-}.log" 2>&1
			run=$(sed -n 's/^record: //p' "$out/last${LANE:-}.log" | tail -1)
			[ -n "$run" ] || {
				log "slot $n: no record: $(tail -1 "$out/last${LANE:-}.log")"
				sleep 600
				continue
			}
			log "slot $n: $(grep objective "$out/last${LANE:-}.log" | tail -1)"
			why=$(spoiled "$run")
			[ -z "${PILOT:-}" ] || { log "pilot: ${why:-would count}"; exit 0; }
			[ -n "$why" ] || break
			mv "$run" "$aside/"
			log "slot $n: set aside ($why)"
			podman machine stop $M >/dev/null 2>&1
			if [ "$why" = limit ]; then
				sleep 1800
				continue
			fi
			bad=$((bad + 1))
			[ $bad -lt 3 ] || { log "slot $n: given up after 3 tries"; break; }
		done
	done
done
podman machine stop $M >/dev/null 2>&1
[ -z "${LANE:-}" ] || { log "no slot left"; exit 0; }
log "done"
