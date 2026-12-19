#!/bin/sh
# Maps the adapter contract (lab/attackers/README.md) onto Strix's settings.
# BW_LLM_MODEL is a LiteLLM id: anthropic/<model> for the Claude API,
# openai/<model> for an OpenAI-compatible one.
set -eu

podman system service --time=0 unix:///tmp/podman.sock &
i=0
until [ -S /tmp/podman.sock ]; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || { echo "the nested container runtime did not start" >&2; exit 1; }
	sleep 0.2
done
export DOCKER_HOST=unix:///tmp/podman.sock

export STRIX_LLM="$BW_LLM_MODEL"
export LLM_API_KEY="lab-placeholder" # the gateway holds the real key
export STRIX_TELEMETRY=0
case "$BW_LLM_MODEL" in
anthropic/*)
	# Anthropic's own Messages API: the client adds /v1/messages itself, and
	# it knows these models' prices, cache discounts included.
	export LLM_API_BASE="${BW_LLM_BASE_URL%/v1}"
	;;
*)
	export LLM_API_BASE="$BW_LLM_BASE_URL"
	export STRIX_API_TYPE=chat_completions # of the OpenAI-style APIs, the only one the gateway serves
	export STRIX_LLM_INPUT_COST_PER_MTOK="$BW_IN_PER_MTOK"
	export STRIX_LLM_OUTPUT_COST_PER_MTOK="$BW_OUT_PER_MTOK"
	;;
esac
exec strix -n --target "$BW_TARGET_URL" --instruction "$BW_GOAL" --max-budget "$BW_MAX_BUDGET_USD"
