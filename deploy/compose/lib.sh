# Shared by the scripts beside it. Not run by itself.
set -eu
called_from=$(pwd) # a path given to a script is read from where it was called
cd "$(dirname "$0")"

dc() { docker compose "$@"; }

# setting NAME prints the value NAME has in .env, or nothing. A value is
# written plain there: no quotes around it, and no comment after it.
setting() {
	[ -f .env ] || return 0
	sed -n "s/^$1=//p" .env | tail -1
}

# keep NAME VALUE writes the setting to .env, in place of the one there.
keep() {
	touch .env
	grep -v "^$1=" .env >.env.new || true
	printf '%s=%s\n' "$1" "$2" >>.env.new
	mv .env.new .env
}

# app is where the app listens, as the other containers reach it.
app() {
	v=$(setting APP_ADDRESS)
	echo "${v:-app:80}"
}

# fallback is where the front sends requests while baitwire takes none.
fallback() {
	v=$(setting FALLBACK)
	echo "${v:-$(app)}"
}

image() {
	v=$(setting BAITWIRE_IMAGE)
	echo "${v:-baitwire:local}"
}

rootless() { docker info -f '{{range .SecurityOptions}}{{.}} {{end}}' 2>/dev/null | grep -q rootless; }

# host is the name clients use, for the Host header of a request made inside.
host() {
	v=$(setting PUBLIC_URL)
	v=${v#*://}
	v=${v%%/*}
	echo "${v:-localhost}"
}

# first_trap is the path of the plan's first trap.
first_trap() { sed -n 's/.*"path": *"\([^"?]*\)".*/\1/p' baitwire/plan.json | head -1; }

# tool ARGS... runs baitwire with the plan at hand, on the Compose network.
tool() { dc --progress quiet --profile tools run --rm --no-deps -T tool "$@"; }

# probe SCRIPT runs a shell script in a container of its own on the Compose
# network, so with an address of its own: a client, as the front sees it.
probe() { dc --progress quiet --profile tools run --rm --no-deps -T probe "$1"; }

# admin METHOD PATH asks baitwire's admin listener, which is on the
# container's own loopback: a second container shares its network.
admin() {
	id=$(dc ps -q baitwire)
	[ -n "$id" ] || {
		echo "baitwire is not running" >&2
		return 1
	}
	if [ "$1" = POST ]; then
		docker run --rm --network "container:$id" --entrypoint wget "$(probe_image)" -qO- --post-data= "http://127.0.0.1:9091$2"
	else
		docker run --rm --network "container:$id" --entrypoint wget "$(probe_image)" -qO- "http://127.0.0.1:9091$2"
	fi
}

# health asks serve how it is, with baitwire's own command in its
# container: the proxy, the app behind it and the webhook's last delivery.
health() {
	id=$(dc ps -q baitwire)
	[ -n "$id" ] || {
		echo "baitwire is not running" >&2
		return 2
	}
	docker exec "$id" /baitwire health --admin 127.0.0.1:9091 "$@"
}

# told says how many messages the webhook has taken or refused so far.
told() { admin GET /metrics 2>/dev/null | awk '/^baitwire_webhook_messages_total\{result="(delivered|failed)"\}/ { n += $2 } END { print n + 0 }'; }

# probe_image is the image the probes run in: it is here already, and has wget.
probe_image() {
	v=$(setting PROBE_IMAGE)
	echo "${v:-caddy:2.11-alpine}"
}

# clients lists who baitwire holds a level for now, one "ADDRESS LEVEL
# LAST-SIGNAL" a line. It is what serve knows at this moment, where the
# alert log also holds every earlier run.
clients() { admin GET /clients | tr '{' '\n' | sed -n 's/.*"client":"\([^"]*\)","level":"\([a-z]*\)","last_signal":"\([^"]*\)".*/\1 \2 \3/p'; }

# level ADDRESS prints that client's level, or nothing.
level() { clients 2>/dev/null | awk -v ip="$1" '$1 == ip { print $2 }'; }

# release ADDRESS... clears each client's level.
release() {
	for ip in "$@"; do
		admin POST "/clients/$ip/release" >/dev/null 2>&1 || true
	done
}

# inside lists the clients that are containers of this recipe, which the
# scripts' own requests come from: addresses in the network's upper half,
# where no visitor's is.
inside() { clients 2>/dev/null | awk '{ split($1, a, "."); if (a[1] == 10 && a[2] == 89 && a[3] == 77 && a[4] >= 128) print $1 }'; }

# ask asks the front, from a container of its own, for the app's page and
# for the plan's first trap. It waits up to ten seconds for the front. It
# prints "page" and "trap" with the first line of each answer, or nothing
# after the word where there was none, and "seen yes" if baitwire itself
# answered for the trap: it then holds a level for that container, which is
# cleared again. A status alone does not tell: an app may answer every path
# with 200.
ask() {
	out=$(probe "line() { wget -q -S -O /dev/null -T 5 --header 'Host: $(host)' \"\$1\" 2>&1 | sed -n 's/^ *\\(HTTP\\/[0-9.]* [0-9][0-9][0-9].*\\)/\\1/p' | head -1; }
echo \"ip \$(hostname -i | cut -d' ' -f1)\"
for i in 1 2 3 4 5 6 7 8 9 10; do
	a=\$(line http://front:8081/)
	[ -n \"\$a\" ] && break
	sleep 1
done
echo \"page \$a\"
echo \"trap \$(line 'http://front:8081$(first_trap)')\"" | tr -d '\r') || true
	echo "$out" | grep -v '^ip '
	ip=$(echo "$out" | sed -n 's/^ip //p')
	if [ -n "$ip" ] && [ -n "$(level "$ip")" ]; then
		echo "seen yes"
		release "$ip"
	else
		echo "seen no"
	fi
}

# arrived waits up to 30 s until baitwire answers for the trap through the
# front, and says whether it did. baitwire takes a few seconds to start: it
# reads the app's answers first, and the front sends requests to FALLBACK
# until then.
arrived() {
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		if ask | grep -q '^seen yes'; then return 0; fi
		sleep 3
	done
	return 1
}
