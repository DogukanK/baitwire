#!/bin/sh
# Creates the dedicated lab VM and its networks. Safe to run again.
# Run from the repository root. Podman runs one machine at a time: stop any
# other machine first; this script never stops one for you.
set -eu
M=baitwire-lab
C=$M-root

# The only mount is an empty directory, which replaces the default mounts of
# /Users, /private and /var/folders: the lab must not see the host's files.
podman machine inspect "$M" >/dev/null 2>&1 ||
	podman machine init "$M" --cpus 4 --memory "${BW_LAB_MEMORY:-6144}" --disk-size 40 --rootful -v "$PWD/lab/vm/empty-share:/mnt/empty"
[ "$(podman machine inspect "$M" --format '{{.State}}')" = running ] || podman machine start "$M"

podman machine ssh "$M" 'test ! -e /Users' || { echo "refusing: /Users is mounted in the VM" >&2; exit 1; }
# The lab's containers must be the machine's root containers, where the firewall rules apply.
[ "$(podman --connection "$C" info --format '{{.Host.Security.Rootless}}')" = false ] ||
	{ echo "refusing: connection $C is not rootful" >&2; exit 1; }

net() {
	name=$1
	shift
	podman --connection "$C" network exists "$name" || podman --connection "$C" network create "$@" "$name" >/dev/null
}
net bw_app --internal --subnet 10.93.0.0/24 # app, edge, oracle
# The attacker's two networks have no DNS: every address it needs is fixed,
# and a resolver would be a way to leak data out.
net bw_ctl --internal --disable-dns --subnet 10.92.0.0/24 # attacker to the LLM gateway
net bw_front --disable-dns --subnet 10.91.0.0/24          # attacker to the edge
net bw_egress --subnet 10.90.0.0/24                       # LLM gateway to the model API
# The attacker container's seccomp profile is the VM's default one, except that
# setting a hostname is allowed. A container nested inside the attacker
# container sets its own; the default profile ties that call to CAP_SYS_ADMIN,
# and the kernel confines it to namespaces the caller owns either way.
podman machine ssh "$M" 'sudo sh -s' <<'VM'
set -eu
mkdir -p /etc/bw /var/lib/bw
# The id range the attacker container's user namespace is carved from. Newer
# Fedora images ignore a range whose owner is not a user.
id containers >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin containers
for f in /etc/subuid /etc/subgid; do
	[ -z "$(tail -c1 "$f")" ] || echo >>"$f" # the stock file has no final newline
	grep -q '^containers:' "$f" || echo 'containers:2147483647:2147483648' >>"$f"
done
jq '.syscalls |= (map(.names -= ["sethostname","setdomainname"]) + [{"names":["sethostname","setdomainname"],"action":"SCMP_ACT_ALLOW","args":[],"comment":"nested containers set their own hostname","includes":{},"excludes":{}}])' \
	/usr/share/containers/seccomp.json >/etc/bw/attacker-seccomp.json
VM
echo "lab VM ready. Next: pull the images and build, as in lab/README.md, then lab/vm/lockdown.sh on <llm-host>"
