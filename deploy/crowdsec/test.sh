#!/bin/sh
# Runs the collection's tests in .tests with CrowdSec's own `cscli hubtest`.
# It needs cscli and crowdsec on the PATH and a clone of CrowdSec's hub,
# whose syslog and date parsers the tests use. It copies these files into the
# clone and sends nothing anywhere:
#
#   git clone --depth 1 https://github.com/crowdsecurity/hub.git ../hub
#   sh deploy/crowdsec/test.sh ../hub
set -eu
hub=$(cd "${1:?usage: test.sh HUB_CLONE}" && pwd)
cd "$(dirname "$0")"
for kind in parsers/s01-parse scenarios collections; do
	mkdir -p "$hub/$kind/DogukanK"
	cp "$kind"/*.yaml "$hub/$kind/DogukanK/"
done
rm -rf "$hub/.tests/baitwire" "$hub/.tests/baitwire-journald" # an earlier run of this script
cp -R .tests/baitwire .tests/baitwire-journald "$hub/.tests/"
cd "$hub"
cscli hubtest run --clean baitwire baitwire-journald # --clean: no question when one fails
