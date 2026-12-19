#!/bin/sh
# Takes baitwire out of the path, or puts it back, in one step.
#
#   ./switch.sh off      the front sends every request straight to the app
#   ./switch.sh on       the front sends it to baitwire again
#   ./switch.sh status   which of the two it is now; status 1 if that is not
#                        what was asked for, as when baitwire is down
#
# baitwire keeps running either way, so its logs can still be read. The
# front is started again with the other address, which takes about a second.
. "$(dirname "$0")/lib.sh"

case ${1:-} in
off) to=$(app) ;;
on) to=baitwire:8080 ;;
status) to='' ;;
*)
	sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac

if [ -n "$to" ]; then
	keep UPSTREAM "$to"
	dc up -d --no-deps front >/dev/null 2>&1 || dc up -d --no-deps front
fi

# What a client gets now, asked, and whether it was baitwire that answered.
got=$(ask)
page=$(echo "$got" | sed -n 's/^page //p')
at=$(echo "$got" | sed -n 's/^trap //p')
seen=$(echo "$got" | sed -n 's/^seen //p')

up=$(setting UPSTREAM)
up=${up:-baitwire:8080}
if [ "$up" = "$(fallback)" ]; then
	echo "The front sends requests to $up."
else
	echo "The front sends requests to $up, and to $(fallback) while that takes no connection."
fi
printf '  %-12s %s\n' / "${page:-no answer}" "$(first_trap)" "${at:-no answer}"
[ -n "$page" ] || {
	echo "The front does not answer: docker compose ps, docker compose logs front." >&2
	exit 1
}
if [ "$seen" = yes ]; then
	echo "baitwire is in the path: it answered for the trap."
else
	echo "baitwire is out of the path: the trap's path is the app's to answer."
fi

case $up in
baitwire:*) want=yes ;;
*) want=no ;;
esac
if [ "$want" = yes ] && [ "$seen" != yes ]; then
	echo "It should be in the path and does not answer: docker compose ps and docker compose logs baitwire say why." >&2
	exit 1
elif [ "$want" = no ] && [ "$seen" = yes ]; then
	echo "It should be out of the path, and it still answers." >&2
	exit 1
fi
case $page in
*" 5"[0-9][0-9]*)
	echo "The app's own page is an error: docker compose logs app." >&2
	exit 1
	;;
esac
