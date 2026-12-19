#!/bin/sh
# Builds the adapter image with Strix's sandbox image inside it.
# Run from the repository root with open egress: lab/vm/lockdown.sh off
set -eu
M=baitwire-lab
C=$M-root
tag=ghcr.io/usestrix/strix-sandbox:1.4.2 # the tag strix-agent asks for, at the version in requirements.in
ref() { grep "$1" lab/images.lock; }

podman --connection "$C" pull -q "$(ref strix-sandbox)" >/dev/null
podman --connection "$C" build -t bw/attacker-strix:lab --build-arg FEDORA_IMAGE="$(ref library/fedora)" lab/attackers/strix

# The lab has no route to a registry, and loading the sandbox's 4 GB into the
# nested runtime took every run its first minute. So it is loaded once, here,
# by the user and in the user namespace it will run under, and the filled
# store is committed into the adapter image. The sandbox is made one layer
# first: the files that mark what a layer deletes from those below it would be
# taken by the commit for marks of its own. What Podman keeps under /run names
# the boot it was written in, and after a restart of the VM the nested runtime
# would refuse to start over it, so that goes before the commit.
podman machine ssh "$M" 'sudo sh -s' <<VM
set -eu
printf 'FROM %s\n' '$(ref strix-sandbox)' | podman build -q --squash-all -t $tag - >/dev/null
podman rm -f -i bw-fill >/dev/null
podman save -q $tag | podman run -i --name bw-fill --network none --userns=auto:size=65536 --cap-drop=ALL \
	$(grep '^--' lab/attackers/strix/run-args | tr '\n' ' ') \
	--entrypoint sh bw/attacker-strix:lab -c 'CONTAINERS_STORAGE_CONF=/etc/containers/fill.conf podman load -q && cd /run/user/\$(id -u) && rm -rf containers libpod'
podman commit -q --change 'ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]' --change 'CMD []' bw-fill bw/attacker-strix:lab >/dev/null
podman rm -f bw-fill >/dev/null
VM
