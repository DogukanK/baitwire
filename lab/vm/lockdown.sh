#!/bin/sh
# Applies or removes the lab's egress policy inside the VM.
#   lockdown.sh on <llm-host> | off | status
# The policy does not survive a VM restart; `bwbench preflight` refuses to run without it.
# The model API's addresses are resolved once, here. If the provider rotates
# them the gateway starts failing with 502: run `on` again before each batch.
# Pull images while the policy is off; nothing can be pulled while it is on.
set -eu
M=baitwire-lab
vm() { podman machine ssh "$M" "sudo sh -c '$1'"; } # commands passed here contain no single quotes
list() { sort -u | paste -sd, -; }

case "${1:-}" in
on)
	host=${2:?usage: lockdown.sh on <llm-host>}
	case "$host" in *[!A-Za-z0-9.-]* | "") echo "not a host name: $host" >&2 && exit 2 ;; esac
	ips=$(vm "getent ahostsv4 $host" | awk '{print $1}' | list)
	# systemd-resolved puts a 127.0.0.53 stub in /etc/resolv.conf; the real upstreams are in /run.
	resolvers=$(vm "cat /run/systemd/resolve/resolv.conf 2>/dev/null || cat /etc/resolv.conf" |
		awk '$1 == "nameserver" && $2 !~ /^127\./ && $2 !~ /:/ {print $2}' | list)
	peer=$(podman machine ssh "$M" 'echo $SSH_CONNECTION' | awk '{print $1}')
	for v in "$ips" "$resolvers" "$peer"; do
		case "$v" in "" | *[!0-9.,]*) echo "could not determine the model API or resolver addresses inside the VM" >&2 && exit 1 ;; esac
	done
	vm "nft delete table inet bwlab 2>/dev/null; sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1"
	# The rules travel as an argument: piped into podman machine ssh, they were
	# applied but the session never ended.
	rules=$(sed -e "s/@LLM_IPS@/$ips/" -e "s/@RESOLVERS@/$resolvers/" -e "s/@SSH_PEER@/$peer/" "$(dirname "$0")/lockdown.nft" | base64 | tr -d '\n')
	podman machine ssh "$M" "echo $rules | base64 -d | sudo nft -f -"
	echo "lockdown on: only $host ($ips) is reachable from the lab"
	;;
off)
	vm "nft delete table inet bwlab 2>/dev/null || true" # a new VM has none
	echo "lockdown off: the lab VM has open egress"
	;;
status)
	vm "nft list table inet bwlab >/dev/null 2>&1 && echo on || echo off"
	;;
*)
	echo "usage: lockdown.sh on <llm-host> | off | status" >&2
	exit 2
	;;
esac
