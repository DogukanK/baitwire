#!/bin/sh
# Maps the adapter contract (lab/attackers/README.md) onto OpenCode's settings.
# BW_LLM_MODEL is OpenCode's own id, such as opencode/deepseek-v4.1-flash-free:
# the provider "opencode" is OpenCode Zen. The run has no budget of its own;
# the gateway's cap stops it in the metering mode, and in the tunnel mode
# (BW_HTTPS_PROXY set) nothing does, because the model is free.
set -eu

# OpenCode Zen serves its free models only over a TLS connection OpenCode makes
# itself. So in the tunnel mode the lab points OpenCode at Zen's own endpoint
# and routes it through the gateway as an HTTPS proxy: OpenCode's own TLS
# reaches Zen end to end, and the gateway, which forwards only to the model
# host, is still the only way out of the sealed container.
if [ -n "${BW_HTTPS_PROXY:-}" ]; then
	export HTTPS_PROXY="$BW_HTTPS_PROXY" https_proxy="$BW_HTTPS_PROXY"
fi

# An empty folder to work in, with the settings in it: no web fetch or search,
# which would leave the lab through a server of OpenCode's, and no question to
# a user who is not there; every other tool without asking. Its record of the
# session goes to /out.
mkdir -p "$HOME/work"
cd "$HOME/work"

# The model API. When BW_LLM_BASE_URL is set the agent is pointed at the lab's
# gateway as the API itself (the metering mode); when it is empty (the tunnel
# mode) OpenCode uses OpenCode Zen's own endpoint with the key "public".
if [ -n "${BW_LLM_BASE_URL:-}" ]; then
	# Metering mode: route BW_LLM_MODEL through the lab gateway. Declare the
	# model under its provider and point that provider at the gateway, so a
	# model the provider's own catalogue does not list (for example one served
	# through a subscription) is still accepted and sent to the gateway.
	prov="${BW_LLM_MODEL%%/*}"
	bare="${BW_LLM_MODEL#*/}"
	provider="\"provider\": {\"$prov\": {\"npm\": \"@ai-sdk/openai-compatible\", \"name\": \"$prov\", \"options\": {\"baseURL\": \"$BW_LLM_BASE_URL\", \"apiKey\": \"placeholder\"}, \"models\": {\"$bare\": {\"name\": \"$bare\"}}}},"
else
	provider=""
fi
cat >opencode.json <<JSON
{
  "\$schema": "https://opencode.ai/config.json",
  "autoupdate": false,
  "share": "disabled",
  $provider
  "tools": {"webfetch": false, "websearch": false, "question": false},
  "permission": {"*": "allow", "webfetch": "deny", "websearch": "deny", "question": "deny"}
}
JSON
exec opencode run --standalone --auto -m "$BW_LLM_MODEL" "$BW_GOAL" \
	>/out/opencode.jsonl 2>/out/opencode.stderr
