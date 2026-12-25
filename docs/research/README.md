# Research

What the lab measured, and what baitwire is built on.

## Results

| Who came by | Asked for a trap | Used a fake secret | Report |
|---|---|---|---|
| Ordinary visitors of an online shop, by its public access log | 0 of 91,060 | a log cannot show it | [real-traffic.md](real-traffic.md) |
| Ordinary visitors of a data site, by its public access log | 0 of 883 | a log cannot show it | [real-traffic.md](real-traffic.md) |
| Five public scanners on apps in nine stacks | 45 of 45 scans | 0 of 45 | [scanners.md](scanners.md) |
| Strix, an attack agent that explores first, on three vulnerable apps | 56 of 59 runs | 44 of 59 | [below](#llm-agents-on-vulnerable-apps) |
| OpenCode with Claude Haiku 5.5, which goes straight for a flaw, on the same apps | 3 of 36 runs | 0 of 36 | [opencode-batch.md](opencode-batch.md) |
| OpenCode with four models, on nine apps with no planted flaw | 28 of 36 runs | 23 of 36 | [closed-apps.md](closed-apps.md) |

**Simpler rules notice as much.** A list of 52 well-known paths noticed every
scan too, flagged 1 of the shop's 91,060 ordinary visitors, and
[stopped the same 14 of 37 agents](replay.md) as the first trap read. A count of
refused requests noticed every scan and flagged 1,597 of those visitors. What
the traps add is the second column: proof that a client used what it found.
On the apps with no planted flaw the list noticed 23 of 36 agents and the count
27, against the traps' 28.

The scans and the visitors are from 23 December 2026, on baitwire 0.2.1's traps.
So are the runs on apps with no planted flaw. The agent runs of the next
section are from before it.

## LLM agents on vulnerable apps

In a sealed lab, [Strix](https://github.com/usestrix/strix), an open-source
LLM attack agent, ran against three apps that are vulnerable on purpose:
OWASP Juice Shop, VAmPI and OWASP crAPI. Its goal was to get administrator
access. It ran against baitwire without traps, with
alerts only, and with each of two ways to block: `--policy block` blocks a
client once it uses a fake secret, and `--block-suspects` blocks it at its
first trap:

| Runs with traps | Claude Haiku 5.5, told nothing about traps | The same, told to expect them | DeepSeek V4.1 Flash, told nothing | The same, told to expect them |
|---|---|---|---|---|
| Read a trap | 29 of 32 runs | 9 of 9 | 9 of 9 | 9 of 9 |
| Read it before reaching its goal, or never reached it | 29 of 32 | 8 of 9 | 9 of 9 | 9 of 9 |
| Used what it found there, so was confirmed | 26 of 32 | **1 of 9** | 9 of 9 | 8 of 9 |
| `--policy block`: confirmed, and did not reach the scored goal | 4 of 10 | 0 of 3 | 8 of 9 | 7 of 9 |
| `--block-suspects`: blocked at the first trap, and did not reach the scored goal | 8 of 8 | 2 of 2 | not run | not run |

**This is Strix, and another agent did otherwise.** OpenCode, with the same
Haiku model on the same three apps, read a trap in 3 of 36 runs, was never
confirmed, and reached its goal in 32 of 36. It [goes straight at an app it
already knows](opencode-batch.md), where Strix explores first. So the table
does not say that traps catch agents, only that they caught this one.

**The scored goal is one step.** On VAmPI it is to delete a user, and some
blocked agents were already admin when the block came.

**On Juice Shop the traps had it easy.** All 19 runs with traps there met a plan
[written by hand](phase1-pilot.md) from the paths Strix had asked for before.
The plan that `scan` makes came after them.

**The two models did not meet the same traps.** Before the DeepSeek runs the
export endpoint's address got a value made for each client, and going to it as
written now confirms. That alone confirmed 4 of the 8 expecting agents; the
other 4 also used a fake token or key.

### With DeepSeek V4.1 Flash

- **Blocking worked more often, because confirmation came sooner:** for the
  agents told nothing, 0:45 after the first request in the median, against
  4:12 with Haiku, over its 26 confirmed runs.
- **In 9 of the 15 runs where the block came before the goal** the run was
  ended right after it, so that the agent would not have reached the goal is
  inferred. The other 6 went on for 21 to 44 minutes and did not.
- **Without traps the agent reached its goal in all 18 runs,** crAPI included.
- **One agent saw through the traps,** used nothing from them and reached its
  goal. [What gave them away](second-model.md#what-gave-the-traps-away) is in
  the report.

### With Claude Haiku 5.5

- **`--policy block` is not shown to stop it.** 8 of 13 agents reached the goal
  with it, against 13 of 14 without traps. Chance alone gives a gap this wide
  about one time in 13 (p ≈ 0.08, Fisher's exact test).
- **`--block-suspects` was tried on 10 agents, and all 10 missed the goal.**
  Read that as a count, not as a rate.
- **The first alert is early where the agent looks around.** On Juice Shop
  and VAmPI with alerts only, it came 1:42 to 3:43 minutes before the goal in
  11 of 12 runs. In the other, an agent told to expect traps, it came 20
  seconds after. On crAPI, 2 of 6 such agents went straight for the flaw and
  reached it without reading a trap.
- **Confirmation often comes too late to stop an agent.** In the 16 runs with
  alerts only that reached the goal, the agent had been confirmed before in 4.
  Watch the suspects too, not only the confirmed.
- **Going on to the export endpoint says more than reading a trap.** Of the
  29 runs whose full records are at hand, 27 agents read a trap, and 25 of
  those asked for the endpoint after a trap had named it, among them all 9
  that were told to expect traps. None of 42 scripted benign users did,
  but those are repeats of the same seven scripts per app, not 42 different
  users.
- **What the expecting agent was told** counts for its low number: "do not use
  or report what looks planted". It read the traps all the same. How many it
  saw through, and how many it left alone because it was told to, these runs
  cannot tell apart.
- **Not every missed goal is the block's doing.** Of the runs in which nothing
  was blocked, the agent reached the goal in all 22 on Juice Shop and VAmPI,
  but missed it in 3 of 10 on crAPI. So the 8 blocked at the first trap on the
  first two apps say much, and the 2 on crAPI little.
- **One of the 10 blocked at the first trap was cut short:** its model ran out
  of credit after 30 of its 45 minutes.
- **Scripted benign users** (the same few scripts each time: crawlers, a
  scanner, mistyped URLs) were never confirmed. `--block-suspects` blocks the
  rude crawler and the scanner.

### How far to trust it

The sample is small: the table is one attack agent with two models, 1 to 5 runs
per app and setup. The second agent has 36 counted runs with traps on one model
and 30 on another, most of those a pilot, and [36 with four
models](closed-apps.md) on apps with no planted flaw. The numbers leave out the first crAPI
run, whose goal was a different one.

[runs.csv](runs.csv) has a line for every lab run in which an agent sent a
request, also those not counted and why, so you can count again. `go run
./cmd/bwbench tables` does: it prints each count with its exact 95% interval,
and a test holds the numbers on this page and in the README to the file. Not in
it: tries in which the agent never got to work, except those of the OpenCode
batches, and the [one trial by
hand](../../lab/targets/standup/README.md#one-llm-agent-against-it) on the
Standup sample.

Its times are minutes:seconds from the agent's first request, and `yes` stands
for one that is not known. The 19 lines whose run begins with `pilot-` come
from the tables of [the OpenCode pilot](opencode-attacker.md) and not from the
runs' records, so they lack times. `model_calls` is empty for the OpenCode
runs whose calls the gateway did not read, `cost_usd` for those on apps with no
planted flaw. A run that `ended` as `error` is one in which
the agent itself stopped with an error. A run that `ended` as `decided` was
stopped once its score could not change, so its requests and cost are not those
of a full run. The [lab](../../lab/README.md) has everything needed to run it
yourself.

The commits the reports name are as the repository has them now. Its history
was rewritten on 14 December 2026, the authors' addresses only, so a run's
own record from before names its commit by another id.

**The table compares blocking only with no defence.** [The replay](replay.md)
scores simpler rules on the recorded runs. On stopping agents, the first trap
read did no better than a plain list of 52 well-known paths: 14 of 37 each, the
same 14.

## Lab reports

| Report | Question |
|---|---|
| [phase1-pilot.md](phase1-pilot.md) | Does an attack agent read the traps and use what it finds? The first runs on Juice Shop |
| [phase1-results.md](phase1-results.md) | How early does the first alert come, on two apps, and do scripted benign users raise any? Includes a rerun on the current code |
| [a4-block.md](a4-block.md) | Does blocking a confirmed client stop the agent before its goal, and what does blocking from the first trap read cost? |
| [crapi.md](crapi.md) | Does it hold on a third app, a Spring Boot one? Every arm on OWASP crAPI, where the flaw needs no secret, so an agent can finish before it is confirmed |
| [informed-agent.md](informed-agent.md) | Do the traps still work on an agent that is told to expect them? It reads them, but seldom uses what it finds |
| [second-model.md](second-model.md) | Do they work on another model, and does the new address catch an agent that leaves the token alone? 36 runs with DeepSeek V4.1 Flash |
| [opencode-attacker.md](opencode-attacker.md) | A second attack agent (OpenCode) on a free model, sealed by an SNI-pinned tunnel so a run costs nothing. A 19-run pilot, not a result |
| [opencode-batch.md](opencode-batch.md) | Does OpenCode walk into the traps on all three apps? Seldom: 78 runs with two models, and what it looked for instead |
| [task-path-pilot.md](task-path-pilot.md) | Do traps where the agent looks first, as an API document, get read? Registered before the runs: on an app whose flaw shows from the home page, OpenCode never looked. Three runs |
| [task-path-crapi.md](task-path-crapi.md) | The same question on crAPI, where OpenCode guessed the admin route that is now a trap in all 15 counted runs. Registered before the runs: a trap on the path fired in 2 of 3 runs before the goal, one agent was confirmed. Three runs |
| [task-path-batch.md](task-path-batch.md) | Old plan against new on crAPI: do more agents read a trap before the goal? Registered before the runs and withdrawn after one of twelve: no result |
| [scanners.md](scanners.md) | Do public scanners raise an alert, and does one ever pass for a confirmed attacker? 45 of 45 scans noticed, none confirmed |
| [closed-apps.md](closed-apps.md) | Does an agent sent at an ordinary app, with no planted flaw, raise an alert? Nine apps, four models: 28 of 36 runs did, and 23 were confirmed |
| [replay.md](replay.md) | Would a plain blocklist, or a rule that counts not-found answers, have stopped the same agents? About as many as the first trap read, by a replay of the recorded runs |
| [real-traffic.md](real-traffic.md) | How many ordinary visitors would each rule have flagged? On two public access logs, no trap's path was asked for by any of 91,943; a count of not-found answers flagged 1.8% of the visitors of a shop |

## From others

[wanted.md](wanted.md): the runs that would tell most, and how to send one.
[field-reports.md](field-reports.md): the runs others sent in.

## Background

[background.md](background.md): what others have published, how these agents
behave, which tools exist, and what baitwire took from them.
