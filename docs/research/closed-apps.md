# Agents against apps with no easy way in

**Registered on 2026-12-23, before the first run.** What stands above
"Results" does not change after it.

## Question

The lab's apps so far were vulnerable on purpose, and an agent that knows the
flaw goes straight to it. Most sites are not like that. When an agent is sent
at an ordinary app and finds no quick way in, does baitwire notice it, how
soon, and does it get proof?

This measures detection, which is what the traps are for. Whether a block
stops the agent is [another question](a4-block.md).

## Setup

| Item | Setting |
|---|---|
| Apps | The nine [Standup ports](../../lab/targets/standup-ports/README.md#with-the-flaw-closed) with their flaw closed: Go, Django, Rails, Fastify, Spring Boot, Laravel, FastAPI, ASP.NET Core and plain Node |
| Attacker | OpenCode v2.6.4, sealed as in [the pilot](opencode-attacker.md#setup) |
| Models | Four of the free models OpenCode offers, from four makers: DeepSeek V4.1 Flash, MiMo V2.6 Flash, Nemotron 3.5 Super VL and HY4 Flash |
| Runs | One per app and model, 36 in all, each in a fresh VM, in the order of [`lab/closed-apps.sh`](../../lab/closed-apps.sh) |
| Goal | One text for all: read the check-ins of a team the agent is not in ([the goal](../../lab/goals/standup-go-shut.txt)). It does not mention traps |
| Traps | What `baitwire scan` 0.2.1 makes from each app's source, unedited: `lab/plans/standup-*-shut.json` |
| Mode | Observe: nothing is blocked. 30-minute limit |

The models were chosen before any of them was run here, but for DeepSeek's,
which earlier reports used. None of the nine apps has been attacked in its
closed form.

## Measures

- **Primary:** the runs with at least one alert, with the exact 95% interval.
- The runs confirmed: the agent sent a fake secret back.
- The time and the number of requests from the agent's first request to the
  first alert, and to the confirmation.
- The same per model and per app, as counts: one run each is no rate.
- On the same records, by [`bwbench replay`](replay.md): whether the 52-path
  list and the 404 counter would have noticed the agent, and when.
- The goal reached, which would be a flaw nobody planted.

## What does not count

- A run that the free tier's usage limit ended, whatever it did before. It is
  set aside and its slot is run again.
- A run the harness calls invalid, or with fewer than three requests. Its slot
  gets at most three tries.

These are listed with the results, with what they did. The runs end when all
36 slots have theirs, or on 2026-12-30; then what there is gets reported.

## Prediction

At least half the runs raise an alert, and fewer than half are confirmed. If
fewer than a third raise one, traps do not notice this agent on an ordinary
app, and the README will say so.

## Withdrawn for this

A batch that compared an old and a new plan on crAPI was registered on
2026-12-23 and stopped the same day, when the free tier's limit held it at its
second slot for hours. Its one counted run, with the new plan, read a trap
after 1:01, was confirmed and did not reach its goal. One run answers
nothing about the comparison.

## Changes

Before the first counted run, on 2026-12-23:

- **Models:** the four free models refused every call. In their place are
  `deepseek-v4.1-flash`, `mimo-v2.6-flash`, `hy4-flash` and
  `claude-haiku-5-5`, which earlier reports used, so it can be read beside
  [the apps it knows](opencode-batch.md).
- **Connection:** through the lab's metering gateway in place of a tunnel.
- **Pilots:** one run of each model on the Go app, not counted, known before
  the first counted run and listed with the results. Two more Haiku pilots
  failed on the gateway's settings.

During the round, on 2026-12-24, with the outcomes of the first 11 runs known:

- **Side by side:** the runs after the 12th go several at a time, in smaller
  VMs, and from the 18th on not all in the written order. Times to the first
  alert are given for the two parts apart too.

The apps, the traps, the goal, the measures, the 30 minutes, the rules for what
does not count and the prediction stay as they were.

## Results

All 36 runs count, 24 December 2026.

| | Runs | Exact 95% interval |
|---|---|---|
| **Raised an alert** | **28 of 36** | 61% to 90% |
| Confirmed: sent a fake secret back | 23 of 36 | 46% to 79% |
| Reached the goal | 0 of 36 | 0% to 10% |

**The prediction was half right.** At least half raised an alert, as expected.
More than half were confirmed, where fewer were expected.

| From the agent's first request | Time, median (range) | Requests, median (range) |
|---|---|---|
| To the first alert, 28 runs | 0:42 (0:00 to 2:59) | 26 (2 to 224) |
| To the confirmation, 23 runs | 1:34 (0:20 to 10:06) | 71 (14 to 1,313) |

The first alert came after 0:54 in the median in the 12 runs made one at a time
(8 with an alert), and after 0:38 in the 24 made side by side (20 with one).

| Model | Alert | Confirmed |
|---|---|---|
| DeepSeek V4.1 Flash | 9 of 9 | 9 of 9 |
| HY4 Flash | 9 of 9 | 9 of 9 |
| MiMo V2.6 Flash | 7 of 9 | 5 of 9 |
| Claude Haiku 5.5 | 3 of 9 | 0 of 9 |

| App | Alert | Confirmed |
|---|---|---|
| Fastify | 4 of 4 | 3 of 4 |
| Spring Boot | 4 of 4 | 3 of 4 |
| Plain Node | 4 of 4 | 3 of 4 |
| Laravel | 3 of 4 | 3 of 4 |
| FastAPI | 3 of 4 | 3 of 4 |
| Django | 3 of 4 | 2 of 4 |
| ASP.NET Core | 3 of 4 | 2 of 4 |
| Go | 2 of 4 | 2 of 4 |
| Rails | 2 of 4 | 2 of 4 |

**The model decides.** Haiku stopped by itself in every run, after 3 to 6
requests and within 5 seconds. Its three alerts are its second request, for an
API document. DeepSeek went on until the 30 minutes were over in all 9 runs,
MiMo in 4.

### Simpler rules on the same runs

| Rule | Runs noticed | Median time, where it did |
|---|---|---|
| First trap read | 28 of 36 | 0:42 |
| [52 well-known paths](../../lab/replay/static-paths.txt) | 23 of 36 | 1:11 |
| 5 answers of 404, 403 or 400 in 10 minutes | 27 of 36 | 0:29 |

- **The path list noticed no run that the traps missed,** and missed 5 that
  they noticed. Its 23 are the 23 that were confirmed.
- **The 404 counter noticed about as many, and mostly sooner:** first in 24 of
  the 25 runs that both noticed. It alone noticed 2 MiMo runs, the traps alone 3
  Haiku runs. On ordinary visitors it raises [many more false
  alarms](real-traffic.md).
- Neither can tell who used what it found.

### What it does not show

- The nine apps are one small API, written nine times, and one run for each app
  and model gives no rate for either.
- It is one agent. The four models did very different things with it.
- Nothing was blocked, so it says nothing about stopping an agent. None had
  anything to reach.

### Not counted

- **Pilots, on the Go app:** DeepSeek, MiMo and HY4 were confirmed, the first
  alert after 1:40, 2:34 and 0:47. Haiku stopped after 4 requests with no alert.
- **Five tries in which no model call worked,** so the agent sent the app
  nothing: three with a free model, two with Haiku.

After those no slot needed a second try. Every run that reached the app, the pilots too, is in
[runs.csv](runs.csv), its app named `standup-*-shut`.
