#!/bin/sh
# Reads what baitwire wrote, with baitwire's own commands, in its container.
#
#   ./logs.sh watch                    alerts as they come; --live shows them on a full screen
#   ./logs.sh report                   what each alerted client did, and what the app answered it
#   ./logs.sh report --client ADDR     one client, whatever its level
#   ./logs.sh health                   how serve is: the proxy, the app behind it, the webhook
#   ./logs.sh metrics                  its counts, as Prometheus reads them
#   ./logs.sh webhook                  how the webhook's deliveries went;
#                                      --test sends a message now, --resend the alerts it did not take
#   ./logs.sh allow                    the clients that go straight to the app, with no traps and no alerts;
#                                      --add ADDRESS --note "what it is" lets one more through
#   ./logs.sh clients                  who is above normal, why, until when, and whether blocked;
#                                      --release ADDRESS sets one back to normal
#
# The alert log is in the volume "alerts". The access log is the container's
# output, which Docker keeps and rotates; report is given what is left of it.
. "$(dirname "$0")/lib.sh"

id=$(dc ps -q baitwire)
[ -n "$id" ] || {
	echo "baitwire is not running: ./setup.sh starts it" >&2
	exit 2
}
case ${1:-} in
watch)
	shift
	tty=
	if [ -t 0 ] && [ -t 1 ]; then tty="-t -e TERM"; fi # --live needs a terminal
	# shellcheck disable=SC2086 # two words, or none
	exec docker exec -i $tty "$id" /baitwire watch --alert-log /var/log/baitwire/alerts.jsonl "$@"
	;;
report)
	shift
	docker logs "$id" 2>/dev/null | docker exec -i "$id" /baitwire report \
		--alert-log /var/log/baitwire/alerts.jsonl --access-log - --plan /etc/baitwire/plan.json \
		--allow-file /etc/baitwire/allow "$@"
	;;
health)
	shift
	health "$@"
	;;
metrics)
	admin GET /metrics
	;;
webhook)
	shift
	exec docker exec "$id" /baitwire webhook --admin 127.0.0.1:9091 "$@"
	;;
clients)
	shift
	exec docker exec "$id" /baitwire clients --admin 127.0.0.1:9091 "$@"
	;;
allow)
	shift
	# The container reads ./baitwire and may not write there: it makes the
	# line, which is kept here, and then reads the file again.
	if [ $# -gt 0 ]; then
		line=$(docker exec "$id" /baitwire allow --file - "$@")
		[ -f baitwire/allow ] || {
			: >baitwire/allow
			chmod 640 baitwire/allow
		}
		# A last line that an editor left open would be joined to this one.
		[ -z "$(tail -c 1 baitwire/allow)" ] || echo >>baitwire/allow
		printf '%s\n' "$line" >>baitwire/allow
	fi
	exec docker exec "$id" /baitwire allow --file /etc/baitwire/allow --admin 127.0.0.1:9091
	;;
*)
	sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac
