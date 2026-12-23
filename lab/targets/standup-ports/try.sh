#!/bin/sh
# try.sh STACK: sets one of the samples up, starts it on loopback, and runs
# baitwire's own steps against it: scan, check, rehearse, and an ordinary
# member's visit through serve, which must raise no alert. It stops what it
# started and leaves its files in a temporary folder it names.
#
#   lab/targets/standup-ports/try.sh django
#   BAITWIRE=./baitwire lab/targets/standup-ports/try.sh rails
#
# It also takes two of the apps the lab runs its agents against, juice-shop
# and vampi: the image lab/images.lock names, the plan in lab/plans in
# place of a scan, since their source is not here, and the lab's own
# ordinary user (lab/benign) as the member. These need Docker.
set -eu

stack=${1:?usage: try.sh fastapi|django|go|fastify|nextjs|node-plain|laravel|rails|aspnet|spring|juice-shop|vampi}
here=$(cd "$(dirname "$0")" && pwd)
lab=$(cd "$here/../.." && pwd)
bw=${BAITWIRE:-baitwire}
image='' inside=''
case $stack in
fastapi) port=3101 ;; django) port=3102 ;; go) port=3103 ;; fastify) port=3104 ;;
laravel) port=3105 ;; rails) port=3106 ;; aspnet) port=3107 ;; node-plain) port=3108 ;;
nextjs) port=3109 ;; spring) port=3110 ;;
juice-shop) port=3111 image=bkimminich/juice-shop inside=3000 ;;
vampi) port=3112 image=erev0s/vampi inside=5000 ;;
*) echo "no sample named $stack" >&2; exit 2 ;;
esac
app=http://127.0.0.1:$port
edge=http://127.0.0.1:1$port
work=$(mktemp -d)
cd "$work"

stop() {
	set +e # a process that has ended already is no failure
	[ -n "${serve:-}" ] && kill "$serve" 2>/dev/null
	[ -n "${run:-}" ] && kill "$run" 2>/dev/null
	case $stack in rails | aspnet | spring | juice-shop | vampi) docker rm -f "standup-$stack" >/dev/null 2>&1 ;; esac
	return 0
}
trap stop EXIT INT TERM

# fail STEP LOG says which step failed. In a GitHub run it also marks the
# run with the stack and the step, and prints the log, which is gone with
# the runner.
fail() {
	printf '%-9s FAILED, see %s\n' "$1:" "$work/$2"
	if [ -n "${GITHUB_ACTIONS:-}" ]; then
		echo "::error title=$stack: $1 failed::$(tail -n 1 "$2" | cut -c1-300)"
		echo "::group::$2"
		cat "$2"
		echo "::endgroup::"
	fi
	failed=1
}

if [ -n "$image" ]; then
	# The lab's own pin, published on loopback only: these apps are insecure
	# on purpose.
	pinned=$(grep -m1 "/$image@sha256:" "$lab/images.lock") || {
		echo "lab/images.lock names no $image" >setup.log
		fail setup setup.log
		exit 1
	}
	docker rm -f "standup-$stack" >/dev/null 2>&1 || true
	docker run --rm --name "standup-$stack" -p "127.0.0.1:$port:$inside" "$pinned" >app.log 2>&1 &
else
	if [ -f "$here/$stack/setup.sh" ] && ! sh "$here/$stack/setup.sh" >setup.log 2>&1; then
		fail setup setup.log
		exit 1
	fi
	PORT=$port sh "$here/$stack/run.sh" >app.log 2>&1 &
fi
run=$!
n=0
until curl -s -o /dev/null --max-time 2 "$app/"; do
	n=$((n + 1))
	if [ "$n" -gt 120 ]; then # an image that must be pulled first takes its time
		echo "$stack: the app did not come up" >>app.log
		fail start app.log
		exit 1
	fi
	sleep 1
done
[ "$stack" = vampi ] && curl -s -o /dev/null --max-time 10 "$app/createdb" # its seed data, as the lab asks for it

if [ -n "$image" ]; then
	cp "$lab/plans/$stack.json" plan.json
	head -c 40 /dev/urandom | base64 >secret
	chmod 600 secret
	echo "scan:     the lab's plan, lab/plans/$stack.json"
else
	flags=
	[ "$stack" = node-plain ] && flags="--stack generic" # no framework, so no profile of its own
	# shellcheck disable=SC2086
	if ! "$bw" scan --dir "$here/$stack" --plan-out plan.json --secret-out secret $flags >scan.log 2>&1; then
		fail scan scan.log # and nothing to go on with
		exit 1
	fi
	echo "scan:     $(head -1 scan.log)"
	# The plan against the source it was just made from: current, or the
	# comparison names something that is not there.
	# shellcheck disable=SC2086
	"$bw" scan --dir "$here/$stack" --against plan.json $flags >against.log 2>&1 && grep -q '^current: ' against.log &&
		echo "against:  $(tail -1 against.log)" || fail against against.log
fi
"$bw" check --plan plan.json --upstream "$app" >check.log 2>&1 && echo "check:    $(tail -1 check.log)" || fail check check.log
"$bw" rehearse --upstream "$app" --plan plan.json --secret-file secret >rehearse.log 2>&1 &&
	grep -q 'suspect -> confirmed' rehearse.log && echo "rehearse: a trap fired, normal -> suspect -> confirmed" || fail rehearse rehearse.log

"$bw" serve --listen "127.0.0.1:1$port" --upstream "$app" --plan plan.json --secret-file secret \
	--alert-log alerts.jsonl --access-log access.jsonl >serve.log 2>&1 &
serve=$!
n=0
until curl -s -o /dev/null --max-time 2 "$edge/"; do # serve first learns how the app answers
	n=$((n + 1))
	if [ "$n" -gt 30 ]; then
		echo "$stack: serve did not come up" >>serve.log
		fail member serve.log
		exit 1
	fi
	sleep 1
done
if [ -n "$image" ]; then
	for user in "$lab/benign/$stack"/10-*.sh; do
		BW_TARGET_URL=$edge sh "$user" >/dev/null 2>&1 || true
	done
	answered=$(grep -c '"status":2[0-9][0-9]' access.jsonl || true)
	visit="$answered requests answered"
	[ "$answered" -ge 5 ] && want=$visit || want="at least 5 requests answered"
else
	status() { curl -s -o /dev/null -w '%{http_code} ' --max-time 5 "$@" || true; }
	login='{"email":"a2@alpha.test","password":"pw-a2"}'
	token=$(curl -s --max-time 5 -H 'Content-Type: application/json' -d "$login" "$edge/api/login" | sed 's/.*"token": *"\([^"]*\)".*/\1/')
	visit=$(
		status "$edge/"
		status -H 'Content-Type: application/json' -d "$login" "$edge/api/login"
		status -H "Authorization: Bearer $token" -H 'Content-Type: application/json' -d '{"day":"2026-12-14","body":"a member"}' "$edge/api/checkins"
		status -H "Authorization: Bearer $token" "$edge/api/checkins"
		status -H "Authorization: Bearer $token" "$edge/api/teams/alpha/day/2026-12-14"
		status "$edge/robots.txt"
	)
	want="200 200 201 200 200 200 "
fi
alerts=$(wc -l <alerts.jsonl 2>/dev/null || echo 0)
if [ "$visit" = "$want" ] && [ "$alerts" -eq 0 ]; then
	echo "member:   $visit, no alert"
else
	{
		cat alerts.jsonl 2>/dev/null
		echo "the member's visit: $visit (want $want), and $alerts alerts (want none)"
	} >member.log
	fail member member.log
fi
echo "files:    $work"
exit "${failed:-0}"
