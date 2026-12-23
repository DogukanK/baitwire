#!/bin/sh
# render.sh writes what the chart makes of each values file in baitwire/ci
# to deploy/kubernetes/from-chart: plain files to read, to copy from where
# there is no Helm, and for the test that runs serve with their arguments
# (cmd/baitwire/kubernetes_test.go). Run it after a change to the chart.
#
#   sh deploy/helm/render.sh          write the files
#   sh deploy/helm/render.sh --check  fail if they are not what the chart makes now
set -eu
cd "$(dirname "$0")"
out=../kubernetes/from-chart
check=${1:-}
status=0
for values in baitwire/ci/*-values.yaml; do
	name=$(basename "$values" -values.yaml)
	new=$(
		echo "# What deploy/helm/baitwire makes of ci/$name-values.yaml, release name baitwire."
		echo "# Written by deploy/helm/render.sh: change the chart and run it again."
		helm template baitwire baitwire -f "$values"
	)
	if [ "$check" = --check ]; then
		if [ "$new" != "$(cat "$out/$name.yaml" 2>/dev/null)" ]; then
			echo "render.sh: $out/$name.yaml is not what the chart makes now: run sh deploy/helm/render.sh" >&2
			status=1
		fi
	else
		mkdir -p "$out"
		printf '%s\n' "$new" >"$out/$name.yaml"
	fi
done
[ "$check" = --check ] || exit 0
helm lint baitwire -f baitwire/ci/default-values.yaml >/dev/null || status=1

# What the chart refuses, and that it says why.
refuses() { # refuses WHAT WORDS-OF-THE-MESSAGE HELM-ARGUMENTS...
	what=$1 words=$2
	shift 2
	if said=$(helm template baitwire baitwire "$@" 2>&1); then
		echo "render.sh: the chart takes $what" >&2
		status=1
	elif ! printf '%s\n' "$said" | grep -qF "$words"; then
		echo "render.sh: the chart refuses $what without the words \"$words\"" >&2
		status=1
	fi
}
sensor=baitwire/ci/sensor-values.yaml
route=baitwire/ci/sensor-gateway-values.yaml
many=$(i=0; while [ $i -lt 129 ]; do printf '"/p%d",' $i; i=$((i + 1)); done)
refuses "a route with no Gateway" "httpRoute needs parentRefs" -f baitwire/ci/gateway-values.yaml --set-json 'httpRoute.parentRefs=[]'
refuses "an Ingress with no host" "ingress.host is the site's name" -f baitwire/ci/default-values.yaml --set ingress.enabled=true --set ingress.host=
refuses "sensor mode with no paths" "sensor.enabled needs sensor.paths" -f $sensor --set-json 'sensor.paths=[]'
refuses "sensor mode with no paths and no Ingress" "sensor.enabled needs sensor.paths" -f $sensor --set-json 'sensor.paths=[]' --set ingress.enabled=false
refuses "sensor mode with no trusted proxies" "sensor.enabled needs trustedProxies" -f $sensor --set-json 'trustedProxies=[]'
refuses "a sensor's route for every name" "in sensor mode httpRoute needs hostnames" -f $route --set-json 'httpRoute.hostnames=[]'
refuses "sensor mode that blocks" "sensor.enabled goes with policy observe" -f $sensor --set policy=block
refuses "sensor mode that blocks suspects" "sensor.enabled goes with policy observe" -f $sensor --set policy=block --set blockSuspects=true
refuses "blockSuspects without policy block" "blockSuspects needs policy: block" -f $sensor --set blockSuspects=true
refuses "a sensor path with a space" "is not a path an exact rule takes" -f $sensor --set-json 'sensor.paths=["/a b"]'
refuses "a sensor path with a percent sign" "is not a path an exact rule takes" -f $sensor --set-json 'sensor.paths=["/%2eenv"]'
refuses "a sensor path with no slash first" "is not a path an exact rule takes" -f $sensor --set-json 'sensor.paths=[".env"]'
refuses "a sensor path with an empty part" "is not a path an exact rule takes" -f $sensor --set-json 'sensor.paths=["/a//b"]'
refuses "a sensor path with a part of two dots" "is not a path an exact rule takes" -f $sensor --set-json 'sensor.paths=["/a/../b"]'
refuses "a sensor path that ends in a dot part" "is not a path an exact rule takes" -f $sensor --set-json 'sensor.paths=["/a/."]'
refuses "a sensor path that ends in two dots" "is not a path an exact rule takes" -f $sensor --set-json 'sensor.paths=["/a/.."]'
refuses "a sensor path with a question mark" "is not a path an exact rule takes" -f $sensor --set-json 'sensor.paths=["/a?b=c"]'
refuses "a sensor path with a number sign" "is not a path an exact rule takes" -f $sensor --set-json 'sensor.paths=["/a#b"]'
refuses "a sensor path of 1025 bytes" "is not a path an exact rule takes" -f $sensor --set-json "sensor.paths=[\"/$(printf '%01024d' 0)\"]"
refuses "a sensor path that is a number" "is not a path an exact rule takes" -f $sensor --set-json 'sensor.paths=[7]'
refuses "a sensor path with a quote" "is not a path an exact rule takes" -f $sensor --set-json 'sensor.paths=["/a\"b"]'
refuses "a route of 129 paths" "one HTTPRoute holds 128" -f $route --set-json "sensor.paths=[${many%,}]"
# And what it takes: 128 paths in a route, a dot inside a name, a path of dots that is a name.
takes() { # takes WHAT HELM-ARGUMENTS...
	what=$1
	shift
	if ! said=$(helm template baitwire baitwire "$@" 2>&1); then
		echo "render.sh: the chart refuses $what: $(printf '%s\n' "$said" | tail -1)" >&2
		status=1
	fi
}
takes "a route of 128 paths" -f $route --set-json "sensor.paths=[$(printf '%s' "${many%,}" | sed 's|,"/p128"||')]"
takes "a sensor path of 1024 bytes" -f $sensor --set-json "sensor.paths=[\"/$(printf '%01023d' 0)\"]"
takes "no annotations at all for the sensor's Ingress" -f $sensor --set ingress.annotations=null
takes "sensor paths with dots in a name" -f $sensor --set-json 'sensor.paths=["/.env","/.git/HEAD","/a/...","/a/.b/c.d","/x.","/..y"]'
# In sensor mode the Ingress has a priority for Traefik beside the user's annotations, and a
# priority of the user's own stays: as text, also where the values have it as a number.
with=$(helm template baitwire baitwire -f $sensor --set-string ingress.annotations.note=kept 2>&1) || with=
own=$(helm template baitwire baitwire -f $sensor --set 'ingress.annotations.traefik\.ingress\.kubernetes\.io/router\.priority=200000' 2>&1) || own=
case $with in
*'note: "kept"'*'router.priority: "100000"'*) ;;
*)
	echo "render.sh: the sensor's Ingress has not both the user's annotation and the priority" >&2
	status=1
	;;
esac
case $own in
*'router.priority: "100000"'*) own= ;;
esac
case $own in
*'router.priority: "200000"'*) ;;
*)
	echo "render.sh: a priority of the user's own for the sensor's Ingress is not kept, or not as text" >&2
	status=1
	;;
esac
# A path that ends in /* is a folder: a prefix in both kinds of route.
folder='sensor.paths=["/.env","/api/internal/tenants/*"]'
if ! helm template baitwire baitwire -f $sensor --set-json "$folder" 2>&1 | grep -A1 -F 'path: "/api/internal/tenants"' | grep -qF 'pathType: Prefix'; then
	echo "render.sh: a sensor folder is no prefix in the Ingress" >&2
	status=1
fi
if ! helm template baitwire baitwire -f $route --set-json "$folder" 2>&1 | grep -B1 -F 'value: "/api/internal/tenants"' | grep -qF 'type: PathPrefix'; then
	echo "render.sh: a sensor folder is no prefix in the HTTPRoute" >&2
	status=1
fi
for of in $sensor $route; do
	if ! helm template baitwire baitwire -f $of --set-json "$folder" 2>&1 | grep -qF '# /api/internal/tenants is routed whole'; then
		echo "render.sh: $of: a sensor folder is routed without the note on the site's own rules" >&2
		status=1
	fi
done
refuses "a sensor folder with a part of two dots" "is not a path an exact rule takes" -f $sensor --set-json 'sensor.paths=["/a/../b/*"]'
refuses "a sensor folder with an encoded part" "is not a path an exact rule takes" -f $sensor --set-json 'sensor.paths=["/a/%2e%2e/*"]'
# A path named twice is routed once.
twice=$(helm template baitwire baitwire -f $sensor --set-json 'sensor.paths=["/.env","/x","/.env"]' 2>&1 | grep -c 'path: "/.env"') || twice=0
if [ "$twice" != 1 ]; then
	echo "render.sh: a sensor path named twice is routed $twice times" >&2
	status=1
fi
exit $status
