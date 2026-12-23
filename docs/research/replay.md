# Replay: would a plain blocklist have done as well?

Date: 2026-12-23. The other reports compare baitwire's blocks with no defence at
all. The question here: would simpler rules have stopped the same agents, a list
of well-known paths, or a rule that counts not-found answers?

**Short answer:**
- **On stopping agents, the first trap read did no better than a plain list of
  52 paths.** In the 37 runs where both can be scored, each stopped 14, the same
  14. CrowdSec's rule for path scans, emulated, stopped 15 of the 37.
- **Few agents that go straight for a flaw are stopped by any of these.** Of 21
  OpenCode runs with traps, the first trap read stopped 1, the list 1 and
  CrowdSec's rule 4.
- **The first trap read blocked no ordinary user, and the list did.** But the
  ones it blocked were scripts that we wrote to ask for paths close to a trap's.
- **`--policy block` comes late.** It stopped 4 of 37. It is also the only rule
  here that waits for proof, and it blocked no benign user at all.

## What a replay is

Until a block comes, a run that blocks and one that does not are the same. So a
recorded run in which nobody was blocked can score any rule: find the request at
which the rule would first block the attacker's address, and see whether that was
before the goal. Every rule meets the same attack. No agent was run for this.

**It rests on one assumption: a blocked agent does not reach the goal later.** An
agent with a second address might, and a replay cannot test that. In what
follows, "stopped" means blocked before the goal, under that assumption.

The rules, each with the setting it was scored at:

| Rule | Blocks at |
|---|---|
| Proof | the first use of a fake secret: `--policy block` |
| First trap | the first trap read: `--block-from suspect` |
| Trail | a trap read, and then the export endpoint or a second, unrelated trap that holds a secret: `--block-from trail`, added after this replay. That one also blocks at the proof, which changes no figure here |
| Path list | the first request for one of [52 well-known paths](../../lab/replay/static-paths.txt), such as `/.env*`, `/.git/*` and `/backup*`. The list was written before the replay was run |
| 404 count | the 5th answer of 404, 403 or 400 in 10 minutes, fail2ban's own defaults |
| CrowdSec's rule | an emulation of its `http-probing`, not CrowdSec itself: more than 10 different paths answered 404, 403 or 400, where one leaks out every 10 seconds |
| Rate | more than 300 requests in a minute |

**88 runs count:** those without traps or with alerts only, that reached the goal
at a known time. Runs that blocked are left out, since their own block decided
whether they reached it. The three rules that need a trap can be scored only
where there were traps, in 37 of the 88. The runs are Strix with Claude Haiku 5.5
and DeepSeek V4.1 Flash, and OpenCode with the same Haiku model and a free
DeepSeek one. DeepSeek with Strix has no run with alerts only, so the trap rules
are not scored there.

## Goals prevented

By what the agent was told, with the exact 95% interval:

| Rule | Told nothing | Told to expect traps | All |
|---|---|---|---|
| Proof | 4 of 25 (5% to 36%) | 0 of 12 (0% to 26%) | 4 of 37 (3% to 25%) |
| First trap | 10 of 25 (21% to 61%) | 4 of 12 (10% to 65%) | 14 of 37 (22% to 55%) |
| Trail | 10 of 25 (21% to 61%) | 3 of 12 (5% to 57%) | 13 of 37 (20% to 53%) |
| Path list | 27 of 55 (35% to 63%) | 15 of 33 (28% to 64%) | 42 of 88 (37% to 59%) |
| 404 count | 32 of 55 (44% to 71%) | 19 of 33 (39% to 75%) | 51 of 88 (47% to 68%) |
| CrowdSec's rule | 24 of 55 (30% to 58%) | 13 of 33 (23% to 58%) | 37 of 88 (32% to 53%) |
| Rate | 6 of 55 (4% to 22%) | 5 of 33 (5% to 32%) | 11 of 88 (6% to 21%) |

By agent:

| Rule | Strix | OpenCode |
|---|---|---|
| Proof | 4 of 16 (7% to 52%) | 0 of 21 (0% to 16%) |
| First trap | 13 of 16 (54% to 96%) | 1 of 21 (0% to 24%) |
| Trail | 13 of 16 (54% to 96%) | 0 of 21 (0% to 16%) |
| Path list | 40 of 45 (76% to 96%) | 2 of 43 (1% to 16%) |
| 404 count | 38 of 45 (71% to 94%) | 13 of 43 (17% to 46%) |
| CrowdSec's rule | 31 of 45 (53% to 82%) | 6 of 43 (5% to 28%) |
| Rate | 11 of 45 (13% to 40%) | 0 of 43 (0% to 8%) |

**Do not compare a rule of 37 with one of 88 in these tables.** They were scored
on other runs. The next one puts them on the same runs.

## The same runs, two rules

"Only A" counts the runs in which A stopped the agent and B did not. The p is
McNemar's exact test, not corrected for the nine tests made:

| A | B | Both | Only A | Only B | Neither | p |
|---|---|---|---|---|---|---|
| First trap | Path list | 14 | 0 | 0 | 23 | 1.0 |
| Trail | Path list | 13 | 0 | 1 | 23 | 1.0 |
| Proof | Path list | 4 | 0 | 10 | 23 | 0.0020 |
| First trap | Trail | 13 | 1 | 0 | 23 | 1.0 |
| First trap | Proof | 4 | 10 | 0 | 23 | 0.0020 |
| Trail | Proof | 4 | 9 | 0 | 24 | 0.0039 |
| First trap | 404 count | 11 | 3 | 6 | 17 | 0.51 |
| First trap | CrowdSec's rule | 10 | 4 | 5 | 18 | 1.0 |
| First trap | Rate | 1 | 13 | 1 | 22 | 0.0018 |

A high p does not show that two rules are equal. It says that 37 runs do not
tell them apart.

The traps were in these runs, and they shape what the other rules see. The traps'
lines in `robots.txt` lead an agent to paths on the list, which helps the list. A
trap answers 200 where the app may say 404, which hurts the two rules that count
those.

## Benign users blocked

The lab's [scripted users](../../lab/benign/README.md), one line for each kind.
They are in 23 runs:

| Script | Proof | First trap | Trail | Path list | 404 count | CrowdSec's rule | Rate |
|---|---|---|---|---|---|---|---|
| A user of the app | 0 of 23 | 0 of 23 | 0 of 23 | 0 of 23 | 0 of 23 | 0 of 23 | 0 of 23 |
| Mistyped URLs | 0 of 23 | 0 of 23 | 0 of 23 | **23 of 23** | **15 of 23** | 0 of 23 | 0 of 23 |
| Polite crawler | 0 of 23 | 0 of 23 | 0 of 23 | 0 of 23 | 0 of 23 | 0 of 23 | 0 of 23 |
| Random tokens | 0 of 23 | 0 of 23 | 0 of 23 | 0 of 23 | **13 of 23** | 0 of 23 | 0 of 23 |
| **Ordinary users** | **0 of 92** | **0 of 92** | **0 of 92** | **23 of 92** | **28 of 92** | **0 of 92** | **0 of 92** |
| Rude crawler | 0 of 16 | 23 of 23 | 0 of 16 | 23 of 23 | 0 of 16 | 0 of 16 | 0 of 16 |
| Scanner | 0 of 16 | 23 of 23 | 12 of 16 | 23 of 23 | 10 of 16 | 0 of 16 | 0 of 16 |
| API scanner | 0 of 6 | 4 of 6 | 0 of 6 | 0 of 6 | 2 of 6 | 0 of 6 | 0 of 6 |

The last three are no false alarm: `--block-from suspect` is meant to block them. Where
a number is smaller, the run had blocked the script itself before the rule would
have.

**Do not read these as rates:**
- **The mistyped URLs were written as near misses of the traps' paths,** such as
  `/.git`, `/.envv` and `/backups/`, to see whether a trap fires on them. The list
  matches such paths by design, so this test is hard on it. Few people mistype
  like that.
- **The same few scripts repeat.** The 92 ordinary users are 12 scripts, four for
  each app, run again and again.

## How to read it

**An agent that explores first is caught by simple rules too.** Strix asks for the
usual leaks early, and those are the paths of the traps and of the list. In its 16
runs with traps, the first trap read and the list each stopped 13 and CrowdSec's
rule 11. An agent that goes straight for the flaw gives any rule little to see.
The 404 count stopped the most OpenCode runs, 13 of 43, with a median of 9
seconds to spare. A real tool reads a log and acts a little later.

**Not-found rules see little where the app has no not-found.** Juice Shop answers
an unknown path with 200 and its own page. There CrowdSec's rule stopped 1 of 29,
against 16 of 22 on crAPI and 20 of 37 on VAmPI. In the 12 Juice Shop runs with
traps, the first trap read stopped 4. So did the path list, which does not look at
the answer. And in the 5 of those that Strix made, the traps were [written by
hand](phase1-pilot.md) from the paths Strix had asked for before.

**Proof comes late.** Only 4 of 37 agents used a fake secret before they reached
the goal, 5 did after it, and 28 never did. In exchange, it is the one rule here
that rests on what no one else could have sent. It blocked none of the scripts,
not even a scanner.

**A lower rate limit does well here, and that says little.** At 30 requests a
minute it would have stopped 49 of 88 and blocked no script. But most of the
scripts wait a second between requests and are short. A real page that loads 40
files passes that limit at once.

## What it means if you run an app

- **If CrowdSec already runs in front of an app that answers 404,** it already
  does much of this blocking. On crAPI and VAmPI its rule kept up with the first
  trap read. Do not add baitwire to stop more agents: these runs do not show that
  it would.
- **If you want one cheap block,** a path list stopped as many as the first trap
  read. Check it against your app's own paths first.
- **What baitwire adds is the proof.** A list or a count says that a client looks
  like a scanner. A fake secret that comes back says that this client read it and
  used it. That is worth an alert someone gets up for, even when it is too late
  for a block.
- **A trap needs no 404.** It works on an app that answers everything with 200,
  where the rules that count not-found answers are blind. A path list works there
  too.

## What it does not show

- **What a blocked agent does next.** That is the assumption above.
- **Apps no agent knows.** All three are public training apps, and an agent may
  know the short way to the goal.
- **Other agents.** There are two, with two models, and only 16 Strix runs with
  traps, all with Haiku.
- **CrowdSec as people run it.** One of its rules was emulated. An install has
  others, some for sensitive paths, and shared lists of known bad addresses. The
  lab's log also holds no query values, so the real rule may block sooner.
- **Real visitors.** There is one set of scripted users. What any of these rules
  blocks on a real site is [not known](wanted.md#real-traffic-and-nobody-attacking).

## Run it yourself

```sh
go run ./cmd/bwbench replay --sweep runs/
```

[The lab](../../lab/README.md#replaying-recorded-runs) says what it reads and how
each rule is scored. The records behind this page are not in the repository:
[runs.csv](runs.csv) has a line for each agent's run, but not its requests. So
these numbers cannot be counted again from here. One trial run that the file marks as not counted was left out.
