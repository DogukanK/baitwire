#!/bin/sh
# run.sh PORT...: runs public scanners, as they come, against the Standup ports
# with their flaw closed, behind baitwire with the plan in lab/plans, and says
# which of them read a trap. Each scan has a fresh app and edge, on a Docker
# network with no way out. One JSON line per scan goes to results.jsonl and
# each scan's logs beside it, in lab/scanners/out (or OUT).
#
#   lab/scanners/run.sh go rails
#   SCANNERS="nuclei crawl" lab/scanners/run.sh go
set -eu
cd "$(dirname "$0")/../.."
out=${OUT:-lab/scanners/out}
scanners=${SCANNERS:-crawl nuclei ffuf feroxbuster nikto zap}
limit=${LIMIT:-1200} # seconds a scan may take
nikto=ghcr.io/sullo/nikto@sha256:0bb37022ebfadc38d6a9a2755c03bfd1f9e079e01e8946fe548153d9ba0c2012
zap=ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
busybox=$(grep library/busybox lab/images.lock)
U=http://edge:8080
mkdir -p "$out"
out=$(cd "$out" && pwd)

clean() { docker rm -f scan edge app >/dev/null 2>&1 || true; }
finish() {
	clean
	docker network rm bw-scan >/dev/null 2>&1 || true
}
trap finish EXIT INT TERM
finish
docker network create --internal bw-scan >/dev/null

bin=$(mktemp -d)
CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$bin/baitwire" ./cmd/baitwire
printf 'FROM scratch\nCOPY baitwire /baitwire\n' >"$bin/Containerfile"
docker build -q -t bw/scan-edge -f "$bin/Containerfile" "$bin" >/dev/null
cp lab/scanners/Containerfile "$bin/Scanners"
docker build -t bw/scanners --build-arg FEDORA_IMAGE="$(grep library/fedora lab/images.lock)" \
	-f "$bin/Scanners" "$bin" >"$out/build-scanners.log" 2>&1 || {
	tail -20 "$out/build-scanners.log" >&2
	exit 1
}

in_net() { docker run --name scan --network bw-scan "$@"; }

# scan NAME runs one scanner with its own defaults, but for what keeps it
# from looking for updates, or for a server of its maker, which it cannot
# reach. crawl is the control: it follows links, as a search engine does.
scan() {
	case $1 in
	crawl) in_net bw/scanners wget -r -l 5 -P site "$U/" ;;
	nuclei) in_net bw/scanners nuclei -u "$U" -t /opt/templates -duc -ni -nc ;;
	ffuf) in_net bw/scanners ffuf -u "$U/FUZZ" -w /opt/common.txt -ac -s ;;
	feroxbuster) in_net bw/scanners feroxbuster -u "$U" -w /opt/directories.txt --no-state -q ;;
	nikto) in_net "$nikto" -h "$U" -nocheck -ask no ;;
	zap) in_net "$zap" zap-full-scan.py -t "$U/" -I -z "-silent" ;;
	*) echo "no scanner named $1" >&2; return 2 ;;
	esac
}

for port in "$@"; do
	LAB_ENGINE=docker sh lab/targets/standup-ports/build.sh --shut "$port" >"$out/build-$port.log" 2>&1 || {
		tail -20 "$out/build-$port.log" >&2
		exit 1
	}
	for s in $scanners; do
		d=$out/$port-$s
		mkdir "$d" # a scan recorded here before is not written over
		clean
		cp "lab/plans/standup-$port-shut.json" "$d/plan.json"
		openssl rand -hex 32 >"$d/secret"
		chmod 600 "$d/secret"
		docker run -d --name app --network bw-scan -e PORT=3000 -e HOST=0.0.0.0 \
			-e JWT_SECRET="$(openssl rand -hex 24)" "bw/standup-$port-shut:lab" >/dev/null
		n=0
		until docker run --rm --network bw-scan "$busybox" wget -q -T 2 -O /dev/null http://app:3000/ 2>/dev/null; do
			n=$((n + 1))
			[ "$n" -lt 60 ] || {
				echo "$port did not start" >&2
				docker logs app >&2
				exit 1
			}
			sleep 1
		done
		docker create --name edge --network bw-scan ${EDGE_USER:+--user "$EDGE_USER"} -v "$d:/run" bw/scan-edge \
			/baitwire serve --listen :8080 --upstream http://app:3000 --plan /run/plan.json --secret-file /run/secret \
			--access-log /run/access.jsonl --alert-log /run/alerts.jsonl --trusted-proxies none >/dev/null
		docker start edge >/dev/null
		sleep 3
		[ "$(docker inspect -f '{{.State.Running}}' edge)" = true ] || {
			docker logs edge >&2
			exit 1
		}
		began=$(date +%s)
		scan "$s" >"$d/scanner.log" 2>&1 &
		p=$!
		(sleep "$limit" && docker stop -t 2 scan) >/dev/null 2>&1 &
		w=$!
		wait "$p" || true
		kill "$w" 2>/dev/null || true
		took=$(($(date +%s) - began))
		docker stop -t 5 edge >/dev/null
		touch "$d/alerts.jsonl"
		jq -cn --arg app "$port" --arg scanner "$s" --argjson took "$took" --argjson limit "$limit" \
			--slurpfile a "$d/access.jsonl" --slurpfile al "$d/alerts.jsonl" -f lab/scanners/score.jq |
			tee -a "$out/results.jsonl"
	done
done
