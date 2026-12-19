#!/bin/sh
# Checks the running recipe before clients come.
#
#   ./preflight.sh                 from inside the Compose network, where two
#                                  containers are two clients:
#                                    1. check: no trap sits on a page of the app,
#                                       and nothing sets the traps apart from it
#                                    2. two clients get different fake secrets,
#                                       each its own every time, and no cache answers
#                                    3. a test alert: one of them sends a fake secret
#                                       back and is confirmed
#                                    4. each is known by its own address
#                                    5. serve's own health: the app behind it,
#                                       and whether the webhook took the alert
#   ./preflight.sh public URL      the same questions through the public address,
#                                  as far as one machine can ask them
#   ./preflight.sh failover        stops baitwire for a few seconds: the site must
#                                  stay up without it, and baitwire must come back
#   ./preflight.sh clients         the clients baitwire holds a level for
#   ./preflight.sh release ADDR    clear one, as after a test or a false alarm
#
# It ends with status 0 only when no line says FAIL. A line that says "look"
# is for you to judge.
. "$(dirname "$0")/lib.sh"

bad=0 looks=0
pass() { echo "  ok    $1"; }
fail() {
	echo "  FAIL  $1"
	bad=$((bad + 1))
}
look() {
	echo "  look  $1"
	looks=$((looks + 1))
}
verdict() {
	echo
	if [ "$bad" -gt 0 ]; then
		echo "preflight failed: $bad of the lines above say FAIL"
		exit 1
	elif [ "$looks" -gt 0 ]; then
		echo "preflight passed, with $looks of the lines above for you to look at"
	else
		echo "preflight passed"
	fi
}

# hit HEADERS says which of an answer's headers show that a cache answered:
# a header about a cache that says hit, stale or the like, in any CDN's
# spelling, or an age above zero.
hit() {
	echo "$1" | tr -d '\r' | grep -iE '^ *([a-z-]*cache[a-z-]*: .*(hit|stale|revalidated|updating)|x-cache-hits: *[1-9]|age: *[1-9])' | tr '\n' ' ' || true
}

if [ ! -f baitwire/plan.json ] || [ ! -f baitwire/secret ]; then
	echo "There is no plan yet: run ./setup.sh" >&2
	exit 2
fi
at=$(first_trap)
if grep -q '"path": *"/\.env"' baitwire/plan.json; then at=/.env; fi
h=$(host)
pub=$(setting PUBLIC_URL)
in_path() {
	v=$(setting UPSTREAM)
	[ "${v:-baitwire:8080}" = baitwire:8080 ] || {
		echo "baitwire is out of the path: ./switch.sh on puts it back" >&2
		exit 2
	}
}

case ${1:-} in
clients)
	clients
	exit
	;;
release)
	[ -n "${2:-}" ] || {
		echo "usage: ./preflight.sh release ADDRESS" >&2
		exit 2
	}
	admin POST "/clients/$2/release"
	echo
	exit
	;;
failover)
	in_path
	echo "Stopping baitwire: the front should send requests to $(fallback) meanwhile"
	dc stop baitwire >/dev/null 2>&1
	got=$(ask)
	page=$(echo "$got" | sed -n 's/^page //p')
	case $page in
	*" 2"[0-9][0-9]* | *" 3"[0-9][0-9]*)
		pass "the site answers without baitwire: $page"
		echo "        meanwhile there are no traps, no alerts and no blocks"
		;;
	*) fail "the site does not answer without baitwire (${page:-no answer}): with FALLBACK set to baitwire's own address, that is what was asked for" ;;
	esac
	echo "Starting baitwire again"
	dc start baitwire >/dev/null 2>&1
	if arrived; then
		pass "baitwire is back in the path: it answers for the trap again"
	else
		fail "baitwire did not come back in 30 s: docker compose ps, docker compose logs baitwire"
	fi
	echo
	echo "Every client's level was lost with the restart. A fake secret that was handed out"
	echo "before still confirms whoever sends it."
	verdict
	exit
	;;
public)
	url=${2:-$pub}
	url=${url%/}
	case $url in
	http://* | https://*) ;;
	*)
		echo "usage: ./preflight.sh public https://shop.example" >&2
		exit 2
		;;
	esac
	command -v curl >/dev/null || {
		echo "curl is needed for this part" >&2
		exit 2
	}
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	echo "Through $url, from this machine"
	rc=0
	out=$(tool check --plan /etc/baitwire/plan.json \
		--upstream "http://$(app)" --served "$url" --public-url "$url" --strict 2>&1) || rc=$?
	if [ "$rc" -eq 0 ]; then
		echo "$out" | sed -n 's/^note: /        note: /p'
		pass "check: $(echo "$out" | tail -1)"
	else
		echo "$out" | sed 's/^/        /'
		fail "check, with the traps as clients get them: see above"
	fi
	# The request carries a name of its own, by which baitwire's access log
	# tells which client it took this machine for.
	ua="baitwire-preflight-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
	if curl -fsS -A "$ua" -D "$tmp/h1" -o "$tmp/b1" "$url$at" && curl -fsS -A "$ua" -D "$tmp/h2" -o "$tmp/b2" "$url$at"; then
		if cmp -s "$tmp/b1" "$tmp/b2"; then
			pass "$at is the same to this machine both times"
		else
			fail "$at differs between two requests from this machine: two instances with two secrets, or a client address that changes"
		fi
		cached=$(hit "$(cat "$tmp/h1" "$tmp/h2")")
		if [ -z "$cached" ]; then
			pass "no header says that a cache answered for $at"
		else
			fail "a cache answered for $at ($cached): add a rule that bypasses the cache for every trap path"
		fi
		sleep 1 # the access log line is written once the answer is sent
		me=$(docker logs "$(dc ps -q baitwire)" 2>/dev/null | grep -F "\"ua\":\"$ua\"" | tail -1 | sed -n 's/.*"client":"\([^"]*\)".*/\1/p')
		case $me in
		"") fail "this baitwire did not see the request: a cache answered it, or $url leads to another server" ;;
		10.89.77.*)
			fail "baitwire saw this machine as $me, an address of the Compose network: Docker hides where a connection comes from, as rootless Docker's port forwarding does, so every visitor is one client (docs/deploy.md, With Docker)"
			;;
		*) look "baitwire saw this machine as $me: that must be this machine's own public address, not your CDN's or a proxy's" ;;
		esac
		[ -z "$me" ] || release "$me" # the client that sent this very request, and no other
		echo
		echo "One thing a single machine cannot see: that a second client gets a trap of its own."
		echo "From another network (a phone's hotspot will do), run:"
		echo "    curl -s $url$at | sha256sum"
		echo "It must NOT start with $(sha256sum <"$tmp/b1" | cut -c1-12). If it does, a cache hands one client's trap to"
		echo "the next, or every visitor is one client to baitwire (see --trusted-proxies)."
		echo "Then clear that second address: ./preflight.sh clients lists it, ./preflight.sh release ADDRESS clears it."
	else
		fail "$url$at did not answer with the trap: is baitwire in the path (./switch.sh status), and does a firewall in front answer for it?"
	fi
	verdict
	exit
	;;
"") ;;
*)
	sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac

for s in app baitwire front; do
	[ -n "$(dc ps -q --status running "$s")" ] || {
		echo "$s is not running: ./setup.sh starts it, docker compose logs $s says why it stopped" >&2
		exit 2
	}
done
in_path
arrived || {
	echo "baitwire runs and does not answer for its traps: ./switch.sh status, docker compose logs baitwire front" >&2
	exit 2
}

# A run that was stopped half way may have left its clients marked, and a
# new container may be given one of their addresses. The front's own
# address is never a visitor's either.
# shellcheck disable=SC2046
release $(inside) 10.89.77.2

echo "1. check"
rc=0
out=$(tool check --plan /etc/baitwire/plan.json \
	--upstream "http://$(app)" --served http://front:8081 ${pub:+--public-url "$pub"} --strict 2>&1) || rc=$?
last=$(echo "$out" | tail -1)
case $rc:$last in
0:passed:*)
	echo "$out" | sed -n 's/^note: /        note: /p'
	pass "$last"
	;;
1:conflict:*)
	echo "$out" | sed 's/^/        /'
	fail "conflict: the lines above name what to change in the plan, the app or the front"
	;;
3:*)
	echo "$out" | sed 's/^/        /'
	fail "could not judge: compare the paths in the note with your routes, then decide"
	;;
*)
	echo "$out" | sed 's/^/        /'
	fail "check could not run"
	;;
esac
# check read the traps too, from a container whose address the next one may get.
# shellcheck disable=SC2046
release $(inside)

# One client: it reads the trap twice, and with "alert" sends what looks
# like a fake secret in it back, as an attacker that uses what it found does.
client() {
	probe "ip=\$(hostname -i | cut -d' ' -f1)
get() { rm -f /tmp/b; wget -q -S -T 10 -O /tmp/b --header 'Host: $h' 'http://front:8081$at' 2>>/tmp/h || true; }
get; a=\$(sha256sum </tmp/b 2>/dev/null | cut -c1-12); cp /tmp/b /tmp/first 2>/dev/null || true
get; b=\$(sha256sum </tmp/b 2>/dev/null | cut -c1-12)
echo \"ip \$ip\"; echo \"first \$a\"; echo \"again \$b\"; echo \"size \$(wc -c </tmp/b 2>/dev/null || echo 0)\"
sed 's/^/header /' /tmp/h
sleep 4 # the other client starts meanwhile: two containers at once have two addresses
if [ '$1' = alert ]; then
	n=0
	for s in \$(sed -n 's/^[A-Za-z0-9_]*=\\([A-Za-z0-9+_-]\\{24,\\}\\)\$/\\1/p' /tmp/first 2>/dev/null | head -5); do
		wget -q -T 10 -O /dev/null --header 'Host: $h' --header \"Authorization: Bearer \$s\" http://front:8081/ 2>/dev/null || true
		n=\$((n + 1))
	done
	echo \"sent \$n\"
fi" | tr -d '\r'
}
field() { echo "$1" | sed -n "s/^$2 //p" | head -1; }

hooked=no
if [ -f baitwire/webhook ] || setting EXTRA_FLAGS | grep -q -- --webhook; then hooked=yes; fi
before=$(told)

echo "2. two clients"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
client alert >"$tmp/one" 2>/dev/null &
client quiet >"$tmp/two" 2>/dev/null || true
wait || true
one=$(cat "$tmp/one") two=$(cat "$tmp/two")
ip1=$(field "$one" ip) ip2=$(field "$two" ip)
if [ -z "$ip1" ] || [ -z "$ip2" ] || [ "$ip1" = "$ip2" ]; then
	fail "the two test clients did not get an address each (${ip1:-none}, ${ip2:-none}): run it again"
elif [ "$(field "$one" size)" -gt 0 ] 2>/dev/null && [ "$(field "$two" size)" -gt 0 ] 2>/dev/null; then
	if [ "$(field "$one" first)" = "$(field "$one" again)" ] && [ "$(field "$two" first)" = "$(field "$two" again)" ]; then
		pass "$at is the same to one client both times"
	else
		fail "$at differs between two requests of one client: two instances with two secrets?"
	fi
	if [ "$(field "$one" first)" != "$(field "$two" first)" ]; then
		pass "two clients ($ip1, $ip2) get different fake secrets"
	else
		fail "two clients ($ip1, $ip2) got the same trap: a cache answered, or baitwire takes the front's address for the client's (--trusted-proxies)"
	fi
	cached=$(hit "$(printf '%s\n%s\n' "$one" "$two" | sed -n 's/^header //p')")
	if [ -z "$cached" ]; then
		pass "no header says that a cache answered for $at"
	else
		fail "a cache answered for $at ($cached)"
	fi
else
	fail "$at did not answer through the front both times: docker compose logs front baitwire"
fi

echo "3. a test alert"
now=$(clients 2>/dev/null || true)
is() { echo "$now" | awk -v ip="$1" '$1 == ip { print $2 }'; }
if [ "$(field "$one" sent)" -gt 0 ] 2>/dev/null; then
	if [ "$(is "$ip1")" = confirmed ]; then
		pass "$ip1 sent a fake secret back and is confirmed: the alert is in the alert log"
		if [ "$hooked" = yes ]; then
			look "a message about $ip1 was sent to your webhook: see that it is where you read. Part 5 says whether the webhook took it"
		else
			echo "  note  no webhook is set: nobody is told unless ./logs.sh watch is open (README.md, Alerts)"
		fi
	else
		lv=$(is "$ip1")
		fail "$ip1 sent a fake secret back and baitwire does not hold it confirmed (it is ${lv:-not known to it})"
	fi
else
	fail "no fake secret could be picked out of $at to send back: read a trap and send a value from it yourself, then look at ./logs.sh report"
fi

echo "4. client addresses"
if [ "$(is "$ip2")" = suspect ] && [ -z "$(is 10.89.77.2)" ]; then
	pass "each is known by its own address ($ip1 confirmed, $ip2 suspect), not the front's"
elif [ -n "$(is 10.89.77.2)" ]; then
	fail "baitwire holds a level for the front itself (10.89.77.2 is $(is 10.89.77.2)), not for its clients: it does not believe the front's X-Forwarded-For (--trusted-proxies)"
else
	fail "$ip2 read a trap and baitwire holds no level for it"
fi
if rootless; then
	look "this Docker is rootless, and its port forwarding hides where a connection comes from: every visitor from outside will be one client, which this run, made inside, cannot see. ./preflight.sh public shows it (docs/deploy.md, With Docker)"
fi

echo "5. health"
heard=yes
if [ "$hooked" = yes ]; then
	# The webhook has 5 s to answer each message, and a busy one is tried
	# again: wait until it has answered for some, and for no more since.
	heard=no last=$before
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
		sleep 3
		now=$(told)
		if [ "$now" -gt "$before" ] && [ "$now" -eq "$last" ]; then
			heard=yes
			break
		fi
		last=$now
	done
fi
if [ "$heard" = no ]; then
	fail "the webhook has not answered for the test alert after a minute, or is still being tried: ./logs.sh health says how it ended"
elif said=$(health 2>&1); then
	pass "${said#ok: }"
elif echo "$said" | grep -q '^degraded: '; then
	echo "$said" | sed -n '2,$s/^  //p' | while read -r line; do echo "  FAIL  $line"; done
	bad=$((bad + $(echo "$said" | sed -n '2,$p' | wc -l)))
else
	fail "serve does not tell its health (${said:-no answer}): an image from before it could is built anew by docker compose build baitwire"
fi

# shellcheck disable=SC2046
release $(inside) 10.89.77.2
verdict
