# Background

What others have published on deceiving LLM attack agents, which tools exist,
and what baitwire took from both. Read between 5 and 12 December 2026. The
numbers are the sources' own, none of them repeated by us, and several papers
are preprints read in part, not in full.

## What published work shows

- **Traps in front of the real app work as detection.**
  [Gingerbread House](https://arxiv.org/abs/2611.07611) is the closest work to
  baitwire: a model reads the app's code beforehand and plans decoy pages, fake
  endpoints and fake secrets, and a router takes a client from normal to
  suspect to confirmed. It then sends a confirmed client to an isolated copy of
  the app. That cut real compromises by ARTEX from 20 of 40 tasks to 0 of 40,
  and by Claude Opus 4.8 from 26 of 40 to 5. A benign crawler was never
  confirmed in 117 runs.
- **As prevention, traps added nothing in the one study that could tell.**
  [Optional Traps](https://arxiv.org/abs/2611.19295) also ran an arm that was
  hardened and had no traps: 0 of 20 secrets got out in both. What the traps
  added was finding the attacker, in 19 of 20 runs.
- **A plan made beforehand is enough.** In Gingerbread House, a model that
  also wrote answers while the attack ran did not do measurably better than the
  frozen plan.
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
| [baitroute](https://github.com/utkusen/baitroute) | A library of trap routes for Go, Python and JavaScript apps | Lives in the app's code, and every visitor gets the same answer |
| [DecoyShield](https://github.com/lunayue0917-max/DecoyShield) | Middleware with bait routes and hidden prompts | Fixed routes, and it injects prompts |
| [http-honeypot](https://github.com/andreaskasper/http-honeypot), [flux](https://github.com/andrewmichaelsmith/flux) | Servers that answer `.env` and `.git` probes with tokens | Stand apart from the app |
| [Krawl](https://github.com/BlessedRebuS/Krawl), [Beelzebub](https://github.com/beelzebub-labs/beelzebub), [Galah](https://github.com/0x4D31/galah), [HASH](https://github.com/DataDog/HASH), [sundew](https://github.com/sundew-sh/sundew) | Honeypots, some written by a model | Stand apart from the app |
| [Canarytokens](https://github.com/thinkst/canarytokens) | Tokens that alert when someone uses them anywhere | You plant each one |
| [Anubis](https://github.com/TecharoHQ/anubis), [AI Labyrinth](https://blog.cloudflare.com/ai-labyrinth/) | Proof of work and mazes against scrapers | Slow crawlers down, and name no attacker |
| [OrcaRouter Shield](https://www.prnewswire.com/news-releases/orcarouter-launches-shield-active-deception-against-autonomous-agents-like-artex-strix-cyberstrike-cairn-and-pentestagent-etc-302946300.html), [Mirage](https://cveasyai.com/mirage.html) | Commercial, closed | Fake environments for each visitor. Neither says that it fits them to your stack |

We found no other open-source tool that can be installed in front of an app,
takes its traps from that app's own source, and gives each client values of its
own.

## What the lab leaves open

A full comparison would also block by behaviour alone, without traps, run
another deception tool, and use a second agent, with about 30 runs of each
setup. This one has baitwire with its traps on and off, one agent with two
models, and 1 to 5 runs. [Design](../design.md#open-questions) says what that leaves unknown.
