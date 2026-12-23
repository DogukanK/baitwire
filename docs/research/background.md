# Background

What others have published on deceiving LLM attack agents, which tools exist,
and what baitwire took from both. Read between 5 and 12 December 2026, with
additions on 23 December. The numbers are the sources' own, none of them
repeated by us, and several papers are preprints read in part, not in full.

## What published work shows

- **Traps in front of the real app work as detection.**
  [Gingerbread House](https://arxiv.org/abs/2611.07611) is the closest work to
  baitwire: a model reads the app's code beforehand and plans decoy pages, fake
  endpoints and fake secrets, and a router takes a client from normal to
  suspect to confirmed. It then sends a confirmed client to an isolated copy of
  the app. That cut real compromises by ARTEX from 20 of 40 tasks to 0 of 40,
  and by Claude Opus 4.8 from 26 of 40 to 5. A benign crawler was never
  confirmed in 117 runs.
- **As prevention, traps added nothing in the one study we know of that
  compared them with hardening.** [Optional
  Traps](https://arxiv.org/abs/2611.19295) also ran an arm that was hardened
  and had no traps: 0 of 20 secrets got out in both. What the traps added was
  finding the attacker, in 19 of 20 runs. In its fourth study a legitimate LLM
  client took the bait as well: a fake secret that comes back shows a client
  acting on it, not that the client is hostile.
- **Decoys work better on the agent's path than beside it.** [Delay, Detect, or
  Mislead?](https://arxiv.org/abs/2612.32096) (19 December 2026, 675 runs,
  three open-weight models) set a static decoy where an attacker looks first
  against one built from the attack's own steps. Agents found the static one
  more often (85% against 71% of runs) but saw through it more often too (39%
  against 13%). Success, counted only where the agent had not used the decoy
  first, fell from 81% to 73% and 68%, and only the second drop held across the
  tasks. baitwire's traps are mostly of the first kind, and [our OpenCode
  runs](opencode-batch.md) fit that.
- **Canaries warn early in a cloud account too.**
  [Tracebit](https://agentic.tracebit.com/ai-agents-canaries) ran ten models
  against an AWS test range: where canaries were present and the agent
  compromised the account, it touched one before its first critical action in
  95.9% of runs. They call that a warning, not prevention.
- **Honeytokens also catch a model that leaves its sandbox.** In
  [Anthropic's study](https://www.anthropic.com/research/honeytokens) they would
  have stopped 1,209 of 1,294 escapes. That was worked out from recorded
  sessions, inside sandboxes and not in front of a web app.
- **Whether a plan made beforehand is enough is open.** In Gingerbread House, a
  model that also wrote answers while the attack ran did not do measurably
  better than the frozen plan. Two other systems do adapt during the attack and
  report gains: [AgentTrap](https://arxiv.org/abs/2610.02869) says it outdid
  static deception at drawing out the attacker's API keys, and
  [AgentSnare](https://arxiv.org/abs/2607.26998) grows its decoys with a model
  as the agent explores. baitwire has no model at run time for
  [other reasons](../design.md#principles).
- **Agents that know what to look for find honeypots.** In the
  [Rouxii](https://arxiv.org/abs/2609.26555) study an agent told the known
  signs went from recognising 19% of honeypots to 97%. They were SSH and
  industrial ones, not web apps.
- **Old tricks wear out.** False text, such as "no vulnerabilities here" or
  fake versions, [fooled 2024's agents](https://www.usenix.org/system/files/usenixsecurity25-ayzenshteyn.pdf)
  and did [nothing in a 2026 retest](https://arxiv.org/abs/2607.26998).
- **Prompt injection is no base to build on.** It got
  [0 of 8 tries through](https://nebusec.ai/research/artexpot) in one test of
  ARTEX, and worked in
  [another](https://www.endorlabs.com/learn/aartex-ai-pentest-agent-prompt-injection-rce-ghsa-9fqx-7xv3-gj58)
  until version 0.7.1 closed it.
- **Attacking back works and is illegal in many places.** The same NebuSec
  test ran code on the attacker's machine in 33 of 36 tries, and says so
  itself.

## How these agents go at a web app

ARTEX is the open-source attack agent that criminals took up in 2026. Its
author has withdrawn it, and the copies that circulate are of unknown origin,
so the lab runs [Strix](https://github.com/usestrix/strix) in its place: also
several agents working together, under a permissive licence, still maintained.
From [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse)
and [NebuSec](https://nebusec.ai/research/artexpot):

- **It looks for leaks early:** `/.git/`, `/.env`, `/backup/`, directory
  listings, then script bundles and API documents for routes.
- **It uses what it finds,** on the app and elsewhere.
- **Its parallel workers do not warn one another.** One loaded a file seconds
  after another had flagged it.

## What else exists

| Tool | What it is | Next to baitwire |
|---|---|---|
| Gingerbread House | The paper above | The same idea, plus the copy of the app. Its code was not released as of 12 December 2026 |
| [Chicane](https://github.com/manifold-security/chicane) | An open-source deception proxy for AI attackers by Manifold Security, out since 17 December 2026: decoy files, fake credentials for each session, simulated writes, Envoy `ext_proc` | The nearest tool that can be installed. Its decoys are written as policies, where baitwire takes them from the app's source, and it diverts a flagged client where baitwire only alerts or blocks ([more](../faq.md#how-it-compares)) |
| [WebMaze](https://arxiv.org/abs/2610.38524) | A paper: decoys built from the app's own functions, which lead LLM scanners away from the real pages | Fits its decoys to the app, as baitwire does, but to draw a scanner in and not to name it. We found no code |
| [baitroute](https://github.com/utkusen/baitroute) | A library of trap routes for Go, Python and JavaScript apps | Lives in the app's code, and every visitor gets the same answer |
| [DecoyShield](https://github.com/lunayue0917-max/DecoyShield) | Middleware with bait routes and hidden prompts | Fixed routes, and it injects prompts |
| [http-honeypot](https://github.com/andreaskasper/http-honeypot), [flux](https://github.com/andrewmichaelsmith/flux) | Servers that answer `.env` and `.git` probes with tokens | Stand apart from the app |
| [Krawl](https://github.com/BlessedRebuS/Krawl), [Beelzebub](https://github.com/beelzebub-labs/beelzebub), [Galah](https://github.com/0x4D31/galah), [HASH](https://github.com/DataDog/HASH), [sundew](https://github.com/sundew-sh/sundew) | Honeypots, some written by a model | Stand apart from the app |
| [Canarytokens](https://github.com/thinkst/canarytokens) | Tokens that alert when someone uses them anywhere | You plant each one |
| [Anubis](https://github.com/TecharoHQ/anubis), [AI Labyrinth](https://blog.cloudflare.com/ai-labyrinth/) | Proof of work and mazes against scrapers | Slow crawlers down, and name no attacker |
| [OrcaRouter Shield](https://www.prnewswire.com/news-releases/orcarouter-launches-shield-active-deception-against-autonomous-agents-like-artex-strix-cyberstrike-cairn-and-pentestagent-etc-302946300.html), [Mirage](https://cveasyai.com/mirage.html) | Commercial, closed | Fake environments for each visitor. Shield answers `/.env` and `/.git` probes with credentials bound to the visitor, so that idea is not baitwire's alone. Neither says that it fits them to your stack |

Neither half of baitwire is unique. Chicane and Shield also give each client
fake secrets of its own, and Gingerbread House and WebMaze also fit decoys to
the app. What we have not found elsewhere is the two together in an open-source
tool that can be installed: traps written from the app's own source, in front
of the app, with values of each client's own.

## What the lab leaves open

A full comparison would also block by behaviour alone, without traps, run
another deception tool, and have about 30 runs of each setup. This one has
baitwire with its traps on and off, two agents with two models each, and mostly
1 to 5 runs. [Design](../design.md#open-questions) says what that leaves
unknown.
