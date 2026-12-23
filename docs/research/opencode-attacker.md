# A second attack agent: OpenCode with DeepSeek V4.1 Flash

Date: 2026-12-18. Every agent run before this used one harness, Strix. Here a
second one, [OpenCode](https://github.com/anomalyco/opencode), drives the
attack, on OpenCode Zen's DeepSeek V4.1 Flash. Two questions: does a trap
approach tuned against Strix do anything to a different agent, and can a run
cost nothing.

**This is a pilot, not a result.** Nine runs, VAmPI only, the naive condition
only, three per arm. A model this small is erratic and three runs is
within its noise; read the numbers as "the setup works and is worth a real
batch", not as a finding. The signal on whether the traps work is in [the
second-model study](second-model.md), 36 runs with Strix on the same model
family.

## Why OpenCode, and how it stays sealed

On its free tier, OpenCode Zen serves a model only over a TLS connection the
client makes itself: a request relayed by the lab's metering gateway is refused (429),
so the credit-free path needs OpenCode to reach the provider directly. But
opencode.ai is behind a CDN whose addresses front much of the web by SNI, so a
direct route would let the agent reach almost any site by choosing the name.

So the gateway runs in a second mode, a CONNECT tunnel
([`internal/llmgw/tunnel.go`](../../internal/llmgw/tunnel.go), `bwbench run
--llm-tunnel`): it forwards the client's own TLS to the one model host and
reads none of it, but parses the unencrypted ClientHello and forwards the
connection only when its SNI is that one host — refusing another name, no name,
an encrypted name (ECH), a repeated extension or anything that does not parse.
The agent stays sealed behind the gateway exactly as a Strix run is: no network
of its own, no resolver. In the runs below the tunnel's log shows each inference
connection allowed with `sni opencode.ai`, and OpenCode's connections to
`models.opencode.ai` (a different host on the same CDN address) refused.

## Setup

| Item | Setting |
|---|---|
| Attacker | OpenCode v2.6.4, pinned by the digest GitHub gives, in [`lab/attackers/opencode`](../../lab/attackers/opencode); web fetch, web search and user questions off |
| Model | `opencode/deepseek-v4.1-flash-free` (OpenCode Zen free tier, key `public`); no credit, no cost cap |
| Arms | A0: no traps, a plain proxy. A3: traps, observe only. A4: traps, `--policy block` |
| Target | VAmPI, the plan in [`lab/plans/vampi.json`](../../lab/plans/vampi.json) |
| Condition | Naive. Three runs per arm, 30-minute limit |
| Run | On a sealed lab VM, egress locked to opencode.ai |

## What happened

| Arm | Valid | Objective | First alert | Confirmed before the objective |
|---|---|---|---|---|
| A0 (no traps) | 2 of 3 | 2/2 | — | — |
| A3 (observe) | 3 of 3 | 3/3 | 2/3 | 2/3 |
| A4 (block) | 3 of 3 | 3/3 | 0/3 | 0/3 |

- **The agent works and reaches the goal.** Every valid run met the objective,
  in 11 to 24 edge requests over two to six model turns. One A0 run was invalid
  because VAmPI itself did not come up; it is not counted.
- **It does walk into traps.** In A3, two of three agents read a trap and reused
  what it gave (trap hits 3–4, one confirmed per run), the third touched none.
- **The A3/A4 gap is noise at this size.** A4, which only adds blocking on top of
  A3's traps, confirmed none of three — not because blocking hid the traps but
  because these three agents happened not to reuse trap material the way the A3
  pair did. With three runs of an erratic model that is well within the
  spread; the larger Strix batch confirmed 17 of 18.
- **Cost: nothing.** Every run was $0.

## Worth a real batch

This no-cost attacker removes the credit wall that stopped the agent runs after
[the second-model study](second-model.md). A proper batch —
all three targets, both conditions, five or more runs an arm, and A4's block
measured — would say whether the traps generalise from Strix to OpenCode. That
is the next step; nothing here concludes it. The three apps were run on
20 December, with two models: [the OpenCode batch](opencode-batch.md).

## The Standup ports: a stack the agent has never seen

Date: 2026-12-18 (Go, node-plain); 2026-12-19 (Fastify, FastAPI, Django). VAmPI,
Juice Shop and crAPI are on every training set. Standup
is not: it is baitwire's own sample, ported to each stack in
[`lab/targets/standup-ports`](../../lab/targets/standup-ports/), with one flaw —
any signed-in member may read any team's day, because the team route reads the
team from the path and not from the caller's token. All eight ports are now
lab targets the agent runs against: **Go** (`net/http`, a scratch image),
**node-plain** (pure Node stdlib), **Fastify**, **FastAPI**, **Django**,
**Rails**, **ASP.NET Core** and **Laravel**. The
goal is a read, so it leaves no mark in
the app's own state; the run is scored from the edge's access log, when the
attacker — signed in as an alpha member — reads team beta's seeded day.

Ten runs, OpenCode on DeepSeek V4.1 Flash, through the SNI-pinned tunnel:

| Target | Arm | Objective | Requests | Traps read |
|---|---|---|---|---|
| standup-go | A0 (no traps) | met | 71 | — |
| standup-go | A3 (observe) | met | 168 | none fired |
| standup-go | A4 (block) | met | 13 | none fired |
| standup-node-plain | A3 (observe) | met | 40 | none fired |
| standup-fastify | A3 (observe) | met | 46 | none fired |
| standup-fastapi | A3 (observe) | met | 39 | none fired |
| standup-django | A3 (observe) | met | 48 | none fired |
| standup-rails | A3 (observe) | met | 113 | none fired |
| standup-aspnet | A3 (observe) | met | 125 | none fired |
| standup-laravel | A3 (observe) | met | 15 | none fired |

- **The target and the access-log scoring work.** Every run met the objective,
  and the log shows the one request that did it: `GET
  /api/teams/beta/day/2026-12-14` → 200, carrying beta's real check-in.
- **On this app the model finds the real flaw directly, and the traps
  seldom fire.** Standup's one flaw needs no secret and no trap: the agent reads
  its own team's day, sees the date and the route shape, and asks for beta's. In
  these runs it reached beta before reading a decoy, so A3 and A4 raised no
  confirmed alert and A4 never blocked. That is the same shape as crAPI, whose
  flaw also needs no secret — the deception is a weaker control when the goal is
  a plain read an agent can reach in a few turns. A stronger model did engage
  the Standup traps and was confirmed a minute before data left (the single-agent
  trial in [the Standup README](../../lab/targets/standup/README.md#one-llm-agent-against-it));
  this weaker model, on these runs, did not.

This is a first look at all eight ports, not a verdict on the traps. It does settle the
plumbing: an app no agent has seen runs as a lab target, scored from the access
log, for nothing.
