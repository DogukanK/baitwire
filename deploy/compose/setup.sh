#!/bin/sh
# Makes the plan, the secret and .env, and starts the three containers.
#
#   ./setup.sh                                   the sample app, on http://localhost
#   ./setup.sh --dir ~/src/shop --public-url https://shop.example
#
# It never replaces a plan or a secret that is there. In .env it writes
# FILES_GID, and with --public-url also PUBLIC_URL, PROTO and, if there is
# none, SITE; what else is there stays.
. "$(dirname "$0")/lib.sh"

dir='' public='' stack=''
while [ $# -gt 0 ]; do
	case $1 in
	--dir)
		dir=$2
		shift 2
		;;
	--public-url)
		public=${2%/}
		shift 2
		;;
	--stack)
		stack=$2
		shift 2
		;;
	*)
		echo "usage: ./setup.sh [--dir APP_SOURCE] [--stack PROFILE] [--public-url URL]" >&2
		exit 2
		;;
	esac
done
case $public in
"" | http://*[!/] | https://*[!/]) ;;
*)
	echo "--public-url is the address your users type, such as https://shop.example" >&2
	exit 2
	;;
esac
site=${public#*://}
case $site in
*/*)
	echo "--public-url takes no path: $public" >&2
	exit 2
	;;
esac

if [ -f baitwire/plan.json ] && { [ -n "$dir" ] || [ -n "$stack" ]; }; then
	echo "baitwire/plan.json is there already, and a plan is never replaced." >&2
	echo "To scan again, move it away and keep baitwire/secret, so that fake secrets" >&2
	echo "already handed out are still recognised. Then run this again." >&2
	exit 2
fi
if [ -z "$dir" ]; then
	dir=shop
	[ -n "$stack" ] || stack=generic
	chmod 755 shop && chmod 644 shop/* # nginx reads it as a user of its own, whatever your umask is
else
	case $dir in
	/*) ;;
	*) dir=$called_from/$dir ;;
	esac
fi
[ -d "$dir" ] || {
	echo "$dir is not a directory: --dir names the app's source" >&2
	exit 2
}

docker compose version >/dev/null 2>&1 || {
	echo "Docker with Compose v2.24 or later is needed" >&2
	exit 2
}

# The container reads ./baitwire through its group. With rootless Docker a
# file of yours belongs to the first user inside the container, and to the
# first group: so that is who scan runs as, and the group serve is given.
if rootless; then
	as=0:0 gid=0
else
	as="$(id -u):$(id -g)" gid=$(id -g)
fi
keep FILES_GID "$gid"

if [ -z "$(setting BAITWIRE_IMAGE)" ] && ! docker image inspect baitwire:local >/dev/null 2>&1; then
	echo "Building the baitwire image from this checkout ..."
	dc build -q baitwire
fi

mkdir -p baitwire
if [ ! -f baitwire/plan.json ]; then
	src=$(cd "$dir" && pwd)
	name=$(basename "$src") # scan names the project after its folder, and the traps after the project
	said=$(docker run --rm -u "$as" -v "$src:/src/$name:ro" -v "$PWD/baitwire:/out" "$(image)" \
		scan --dir "/src/$name" ${stack:+--stack "$stack"} ${public:+--public-url "$public"} \
		--plan-out /out/plan.json --secret-out /out/secret 2>&1) || {
		echo "$said" >&2
		exit 1
	}
	echo "$said" | sed '/^next, against/d'
else
	echo "Kept baitwire/plan.json and baitwire/secret."
fi
chmod 750 baitwire
chmod 640 baitwire/plan.json baitwire/secret

if [ -n "$public" ]; then
	keep PUBLIC_URL "$public"
	keep PROTO "${public%%://*}"
	case $public in
	https://*) [ -n "$(setting SITE)" ] || keep SITE "$site" ;;
	esac
fi
[ -n "$(setting UPSTREAM)" ] || keep UPSTREAM baitwire:8080

dc up -d --quiet-pull
echo
if [ "$(setting UPSTREAM)" != baitwire:8080 ]; then
	echo "Started, with baitwire out of the path: ./switch.sh on puts it in."
elif arrived; then
	echo "Started. Now check it, before clients come:  ./preflight.sh"
else
	echo "Started, but baitwire does not answer for its traps: ./switch.sh status, docker compose logs baitwire" >&2
	exit 1
fi
