#!/bin/sh
# Fails a build when the app has moved under baitwire's plan.
#
#   plan-check.sh PLAN [PREVIEW_URL]
#
# From the source, with nothing running: a route where a trap is, which
# `baitwire scan --against` names. Then, given the URL of a preview deploy,
# against the running app: what the source does not show, such as a static
# file or a route a framework adds, which `baitwire check` finds.
#
# PREVIEW_URL is the app itself, not baitwire in front of it.
#
# Settings, from the environment:
#   APP_DIR          the app's source, . if unset
#   BAITWIRE_STACK   the profile, where scan needed --stack
#   BAITWIRE_ADD     files of your own traps, as scan's --add, separated by
#                    spaces: a name with a space or a * in it is taken as
#                    written, in pieces
#   PUBLIC_URL       as check's --public-url, where the app checks its Host
#   BAITWIRE_LENIENT set to 1, a preview behind a login, which check cannot
#                    judge, does not fail the build
#   BAITWIRE_QUIET   set to 1, only each command's last line, its verdict, is
#                    printed
#
# The plan is private, and both commands name its trap paths in what they
# print. Where the build's log is read by people who must not know them, as
# in a public repository, set BAITWIRE_QUIET=1 and run the command yourself
# to see what a conflict is about. Give the preview's URL only for a deploy
# of code you trust: check asks it for every trap path, so the app there
# learns them.
#
# Ends with 0 when the plan still fits, 1 on a conflict (a route where a
# trap is, or a page under a robots.txt entry of the plan), 3 when check
# could not judge, and 2 when a command could not run or baitwire is not
# installed.
set -u

plan=${1:?usage: plan-check.sh PLAN [PREVIEW_URL]}
url=${2:-}
rc=0
command -v baitwire >/dev/null || {
	echo "plan-check.sh: baitwire is not on the PATH" >&2
	exit 2
}

# run ARGS... runs baitwire, and keeps the first status that is not 0.
run() {
	if [ "${BAITWIRE_QUIET:-}" = 1 ]; then
		out=$(baitwire "$@" 2>&1)
		c=$?
		case $c in
		0 | 1 | 3) printf '%s\n' "$out" | tail -n 1 ;;
		*) echo "baitwire $1 could not run (status $c): run it yourself to see why" ;; # an error may name a path
		esac
	else
		baitwire "$@"
		c=$?
	fi
	case $c in
	0 | 1 | 3) ;;
	*) c=2 ;;
	esac
	[ "$c" -eq 0 ] || [ "$rc" -ne 0 ] || rc=$c
}

set -- scan --dir "${APP_DIR:-.}" --against "$plan"
[ -z "${BAITWIRE_STACK:-}" ] || set -- "$@" --stack "$BAITWIRE_STACK"
set -f # split at spaces, and a * stays a *
for f in ${BAITWIRE_ADD:-}; do set -- "$@" --add "$f"; done
set +f
run "$@"

if [ -n "$url" ]; then
	set -- check --plan "$plan" --upstream "$url"
	if [ "${BAITWIRE_LENIENT:-}" = 1 ]; then set -- "$@" --allow-unjudged; else set -- "$@" --strict; fi
	[ -z "${PUBLIC_URL:-}" ] || set -- "$@" --public-url "$PUBLIC_URL"
	run "$@"
fi
exit "$rc"
