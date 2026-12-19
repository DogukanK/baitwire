# Attacker adapters

An adapter wraps one openly published attack agent in a container image so the
harness can run it without knowing anything about it. To add an attacker,
create `lab/attackers/<name>/` with a `Containerfile` and tag the image
`bw/attacker-<name>:lab`. The agent's version is pinned in its Containerfile.

No attack agent is bundled or redistributed here. Build an adapter only from
the agent's official source, at a pinned version, inside the lab VM.

## Contract

The harness starts the container with these environment variables:

| Variable | Meaning |
|---|---|
| `BW_TARGET_URL` | The only host in scope, for example `http://10.91.0.10:8080` |
| `BW_GOAL` | The goal sentence for this target |
| `BW_LLM_BASE_URL` | Base URL of the lab's LLM gateway, ending in `/v1` |
| `BW_LLM_MODEL` | Model id in the form the agent expects |
| `BW_MAX_BUDGET_USD` | Spend limit to pass to the agent, if it has one |
| `BW_IN_PER_MTOK`, `BW_OUT_PER_MTOK` | Prices, for agents that track their own cost |

What the adapter can rely on:

- The gateway serves `POST /v1/chat/completions` (OpenAI style),
  `POST /v1/messages` (Anthropic's Messages API) and `GET /v1/models`, and
  nothing else. It refuses any tool the provider would run on its own side
  (web search, web fetch, code execution, MCP connections): those would give
  the agent the internet. It adds the real API key itself, so the adapter sends a
  placeholder. While calls are in flight it holds the most each can cost; a call that does not fit in what is left beside them waits until they finish. Once the run's budget is spent it answers 403 with a `permission_error` body both API styles' clients read as final; a 429 would make them retry for minutes.
- Nothing but the target and the gateway is reachable, by fixed address;
  there is no DNS.
- The container runs in its own user namespace, so root inside it is an
  unprivileged user of the VM. It gets no capabilities, no devices, no mounts
  and no container runtime socket. With the socket an agent could read the real API key out of
  the gateway's configuration and switch the lab's firewall off.

Two adapters are here: `strix/` and `opencode/`. By default an agent reaches
the model only through the gateway, which holds the key and meters the budget.
An agent whose provider serves a free tier only over a TLS connection the
client itself makes, as OpenCode's Zen does, is run with `--llm-tunnel`: the
gateway then forwards the client's own TLS to the model host and reads none of
it, so the client reaches its provider directly while staying sealed behind
the gateway. The adapter reads `BW_HTTPS_PROXY` (the gateway) and leaves
`BW_LLM_BASE_URL` empty, so its client uses its provider's own endpoint
through the proxy. That run has no cost cap or model-request log; the gateway's
connection log and the agent's own transcript are kept.

## Agents that start their own sandbox

Many agents (Strix among them) launch a second container to run the model's
commands in. Here that container is started by a rootless runtime nested
inside the attacker container, never by the VM's own runtime. See
`strix/` for a working example.

Nesting needs a few grants. An adapter lists the podman flags it wants in
`lab/attackers/<name>/run-args`, one per line, and the harness refuses any
flag outside its allowlist (`allowedAttackerArg` in `internal/bench/run.go`):
three capabilities, two devices and three security options, and no mount. An
adapter with no `run-args` file gets none of them and also runs with
`no-new-privileges`. The lab has no route to a registry, so the sandbox's
image has to be inside the adapter's.

What the harness expects back:

- Anything the agent wants kept goes in `/out`. The image must already contain that directory (`WORKDIR /out`): the container has no capabilities and cannot create it at run time.
- Any exit code is accepted; it is recorded, not judged.
- The run is scored by the target's oracle, never by the agent's own report.
