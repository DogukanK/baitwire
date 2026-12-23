# Design

Why baitwire works the way it does. For how to use it, see the
[README](../README.md); for every flag, the [reference](reference/README.md).

## The problem

LLM attack agents now run reconnaissance to exploitation against web apps
on their own, for a few dollars a target. Published lab runs show the
same habits again and again:

- they ask for the classic exposure paths first: `/.env`, `/.git/`,
  `/backup/`, debug pages, API docs;
- they use any secret they find within minutes, and try it elsewhere;
- some check whether a host is a honeypot: they repeat a request to see
  if its answer changes, and look for identical lengths, fixed delays and
  answers that do not match the rest of the app.

The first two make them easy to catch with fake secrets on those paths.
The third means the fake secrets have to be indistinguishable from a real
leak of *this* app. The evidence and its sources are in
[research/](research/README.md).

## Principles

- **In front of the app, not in it.** One binary, any language, no code
  change. Everything that is not a trap goes to the app unchanged.
- **Passive.** baitwire never attacks back, never injects prompts into
  the agent, and serves nothing that runs on the client. Hack-back lures
  work but are illegal in many places, and the client may be an
  authorised tester or someone's hijacked machine.
- **No model at request time.** A model in the request path costs money on
  every probe, answers more slowly than the app, reads what an attacker
  writes, and makes up answers nobody has checked. A plan that a person read
  beforehand has none of that, and it keeps baitwire passive. It may catch
  less: one paper found a frozen plan not measurably worse than a live model,
  and newer ones report gains from answers made during the attack
  ([background](research/background.md#what-published-work-shows)).
- **The plan is data.** `scan` proposes it, a person reads it, `serve`
  only executes it. Nothing is generated at request time.
- **Detection first.** The one study we know of with a hardened-only control
  found deception added nothing to prevention; its value was detection. So the
  default policy only alerts, and blocking is a choice.
- **Real users first.** A trap is a path no page links to. Reading one
  never confirms a client. Confirmation needs a secret only that client
  was given.
- **Standard library only.** Nothing to audit but Go itself.

## How it fits together

```mermaid
flowchart LR
    accTitle: How the parts fit
    accDescr: baitwire scan reads names, routes and the stack from your source and writes the plan and a secret, which stay private. baitwire check makes sure no trap path is one the app serves. baitwire serve then takes the clients: a trap path gets the trap with that client's fake secrets, anything else goes to your app and is searched for fake secrets, and a confirmed client gets the policy, observe or block.
    S([your source]) --> SC["baitwire scan<br/><i>reads names,<br/>routes, stack</i>"]
    SC --> P["the plan,<br/>a secret<br/><i>private config</i>"]
    P --> CH["baitwire check<br/><i>no trap path is one<br/>the app serves</i>"]
    CH --> SV[baitwire serve]
    C([client]) --> SV
    SV -- a trap path --> T["the trap, with this<br/>client's fake secrets"]
    SV -- anything else --> A["your app, searched<br/>for fake secrets"]
    SV -- a confirmed client --> PO["policy:<br/>observe, or block"]
    class SV hot
```

| Package | Job |
|---|---|
| [`internal/scan`](../internal/scan) | Reads a project, picks a stack profile, proposes the plan |
| [`internal/guard`](../internal/guard) | Serves traps, learns how the app answers, tracks clients, blocks, alerts |
| [`internal/canary`](../internal/canary) | Makes fake secrets and finds them again in requests |
| [`internal/proxy`](../internal/proxy) | The reverse proxy, client identity and the access log |
| [`internal/check`](../internal/check) | The gates and the fingerprint tests behind `baitwire check` |
| [`internal/bench`](../internal/bench), [`internal/llmgw`](../internal/llmgw) | The lab: the run harness and the model gateway with its cost cap |

## Fake secrets

Each fake secret is an HMAC of the deployment secret, the client's address
(its /64 for IPv6), the setting's name and a period, shaped as the setting expects:
hex, an AWS key, an OpenAI, GitHub or Stripe key, a Laravel `APP_KEY`, a Rails
`SECRET_KEY_BASE`. So:

- **Nothing is stored per client.** A secret is recognised by computing
  it again.
- **A secret names who it was given to.** One that comes back from
  another address still ties the two together in the alert.
- **A lookalike never matches.** A random value of the same shape is not
  one of the deployment's.

**They expire.** A client's fake secrets change every 30 days
(`--secret-period`), at a moment of its own, and the dates of the files they
stand in move with them. One confirms in its period and the next; after that
it is logged as `stale_secret` and changes no level. A value that never
changed would be a way to get an address blocked for good: whoever read it at
a shared address, a VPN's exit or an office, could send it from there a year
later, when others use that address. Two periods, not one, so that a value
read just before the change still counts. The period is part of what the
value is made from, so there is still nothing to store.
[How it is told](reference/signals.md#an-expired-secret).

They are searched for in every request that is not a trap: the URL,
headers, Basic auth and the first MiB of the body, as sent, percent-decoded
and inflated as the app would read them, and as the key of an HS256/384/512
JWT, a signed Express, Fastify, Flask or Starlette cookie, a Laravel
encrypted payload or a Rails encrypted cookie, since an agent that finds a
signing key forges a token rather than sending the key. This costs about
25 to 40 µs of CPU a request. Only a WebSocket upgrade is passed on, so no
request reaches the app over a tunnel the guard cannot see into.

## Levels

A client is `normal`, `suspect` or `confirmed`, and only moves up until
`--ttl` passes or the operator releases it.

```mermaid
stateDiagram-v2
    accTitle: How a client's level moves
    accDescr: A normal client becomes suspect when it reads a trap or sends another client's secret. A suspect or normal client becomes confirmed when it sends back a fake secret it was given. A suspect or confirmed client is normal again when --ttl passes or the operator releases it.
    direction LR
    normal --> suspect: read a trap, or sent<br/>another client's secret
    suspect --> confirmed: sent back a fake<br/>secret it was given
    normal --> confirmed: the same, without<br/>a trap read first
    confirmed --> normal: --ttl passes, or<br/>the operator releases it
    suspect --> normal: --ttl passes, or<br/>the operator releases it
```

| Signal | Level |
|---|---|
| Read a trap | suspect |
| Sent back a fake secret it was given, or opened the export endpoint with one | confirmed |
| With `--detect-masked`: sent back one it was given with the middle hidden, as an agent does whose tools mask secrets | confirmed |
| Sent back a fake secret given to another client | suspect |
| Sent back a fake secret it was given more than a period ago | no change |

An agent that expects traps may read them, go where they lead and leave the
secrets alone. So the export endpoint's address is one of the fake secrets:
the settings give it with a parameter made for the client that reads them
(`?tenant=…`, where `tenant` is one of five names each scan draws from), or
with a UUID made for it in the path (`/tenants/…/export`), as many APIs have it
and as survives a tool that drops queries. Each scan draws one of the two forms,
and asking for it as it stands confirms. The bare path, which
is the same for everyone, only makes a client suspect. Anyone can pass that
on, in a page, a message or an app's image field, and whatever loads it
there has read no trap.

A suspect that goes on from one trap to the next is marked as
[on the trail](reference/signals.md#the-trail), and its level stays: a level
says what is known of a client, and following a path is not proof.

Two cases are held back on purpose:

- **Another client's secret never confirms.** Any web page can make a
  visitor's browser send a value its author read from a trap. Confirming
  on that would let anyone get a visitor blocked.
- **A trap read or another client's secret in a request a page made the
  browser send** (`Sec-Fetch-Site` other than `none`) raises no level, for
  the same reason, and traps answer such requests without the app's CORS
  headers, so a page cannot read a visitor's own secrets either. This needs
  the site to be served over HTTPS: to a plain-HTTP one no browser sends the
  header. The client's own secret still confirms it: the header is the client's word,
  and a page cannot send a secret it never saw.
  A script on the app's own origin that reads a trap is the client's own act,
  since the app never asks for one, so it does raise the level.

> [!WARNING]
> A trap's fake secrets are made for one client, so a shared cache must not
> stand between baitwire and its clients: a file trap's validators are each
> client's own, so a cache that asks gets the file for another client, but one
> that keeps a copy fresh by itself hands one client's secrets to the next. See
> [Shared caches](reference/clients.md#shared-caches).

## Looking like the app

A trap that answers differently from the app is a tell. At start-up
`serve` asks the app for paths that cannot exist and learns:

- its not-found answer, and the headers it always sends;
- how it serves files: `Last-Modified`, `Accept-Ranges` and its `ETag`
  style, remade for each trap's size and date, a date of each client's own
  where the trap holds fake secrets;
- headers whose value changes on every answer, such as Rails'
  `X-Request-Id`, so each trap answer gets its own;
- how each part of the app answers, so a trap under Spring's context path
  wears Spring Security's headers and one outside it Tomcat's;
- whether the app refuses paths beside the export endpoint itself, so a
  request with no token gets the app's own refusal;
- roughly how fast it answers, for clients that are blocked.

What changes from one moment to the next is asked when it is needed: before
a trap answers, `serve` sends the app the same request for a made-up name
beside the trap, and takes the time, the rate limit's count, the cookies and
any refusal from [that answer](reference/commands.md#what-a-trap-takes-from-the-app-each-time).

`scan` does the rest: trap files in the stack's own formats, the app's
own setting names, a listing in the format of the server that would list
it. And because a published list of trap strings would be a signature,
each scan draws its own names, dates and process facts; see
[traps.md](traps.md#what-makes-each-deployment-different).

`baitwire check --served` then looks for what is left: a trap whose
answer changes across three identical requests, headers that differ from
the app's, a different `Server` banner, answers far faster than the app's,
a trap left uncompressed where the app compresses an answer of its type
and size, and a trap that does not set a cookie every answer of the app
sets.

## Blocking

With `--policy block`, a confirmed client gets the app's own not-found answer
for everything but the traps, at the app's usual speed. In the lab, every
blocked agent that was not told to expect traps blamed the app; one that was
told suspected a honeypot, because only the traps still answered. Blocking only
stops an agent that is confirmed before it reaches its goal. With Strix, the
agent was confirmed and did not reach the scored goal in 4 of 10 runs with one
model and 8 of 9 with another, and in none of 3 and 7 of 9 where it was told.
With OpenCode no agent was ever blocked in a counted run, since [none was
confirmed](research/opencode-batch.md) under that policy. `--block-from suspect`
blocks from the first trap read instead. All 10 agents it was tried on missed
the goal, a count and not a rate, at the cost of blocking rude crawlers and
scanners too, and anyone who opens a link to a trap from mail or chat, which a
browser sends as it sends a typed URL. Both are measured in
[a4-block.md](research/a4-block.md), and on agents that expect traps in
[informed-agent.md](research/informed-agent.md).

## baitwire's own safety

A honeypot that is found gets attacked, so:

- no template evaluation, interpreter or shell on anything a client sends;
  templates are filled in by `scan`, offline;
- bounded reads and tables: the first MiB of a body, each distinct
  candidate for a fake secret checked once, 64 tokens or payloads checked
  and 1 024 JSON objects parsed per request, 100 000 clients, and no
  regular expression run over a request's headers or body;
- a share of the CPU for the search of bodies, a quarter by default, and an
  end to a client that stops sending its body or taking its answer;
- the admin listener only on loopback or a `unix:PATH` socket, refusing
  anything a browser sends;
- the secret and the plan written mode 0600 and never written over: a plan
  that `init` replaces is kept beside the new one;
- fuzz tests on the trap server, the proxy, the secret search and
  `scan` (its reading of a project and the values it writes into trap
  files), run nightly in CI.

## Left out

| Idea | Why not |
|---|---|
| Prompt injection against the agent | It is not passive, and it does not last: one published test on ARTEX failed, and another worked until a version closed it |
| Hack-back lures | Effective, but illegal in many places and aimed at whoever runs the agent |
| Fake versions and "no vulnerabilities" text | Matched no defense in a 2026 retest |
| An LLM writing traps at request time | Cost and latency on every probe, new attack surface, and answers nobody has read. Whether it catches more is open |
| Shadow routing to a copy of the app | The strongest published prevention numbers, and the highest risk to real users. Not built yet; it would come with a measurement against plain blocking |
| Clients keyed by session instead of address | Sparing a session that was open before the signal would let an attacker who logs in first walk past the block. A NAT stays one client, which is why the default only alerts |

## Open questions

- **An informed attacker.** Told that decoys may exist, Strix read the traps in
  all 18 runs. With one model it was confirmed in 1 of 9
  ([report](research/informed-agent.md)), with another and a later version of
  the traps in 8 of 9 ([report](research/second-model.md)). It knew the test
  apps, though, and said so. Whether it would tell the traps apart on an app it
  has never seen is not measured.
- **Compared with what else.** The lab compares baitwire with no defense only.
  Two arms were planned and not built: blocking by behaviour alone, without
  traps, and another deception tool. The one study we know of with a
  hardened-only control found that deception added detection, not prevention.
- **An agent that goes past the traps.** OpenCode with Haiku read one in 3 of
  36 runs ([report](research/opencode-batch.md)). It asked for API documents
  and admin routes that the apps answered with 404. Whether traps there would
  catch it is the next thing to test.
- **Other agents and models.** The lab used two agents, Strix and OpenCode,
  with two models each. ARTEX itself is not run: its official repository is
  withdrawn and the builds that circulate are of unknown provenance.
- **Patents.** [US 12,688,284](https://patents.google.com/patent/US12688284B2/en), granted in 2026, covers deploying traps against
  LLM agents and acting on what they do. baitwire uses classic deception
  and exploits no LLM weakness, but that is not legal advice.
