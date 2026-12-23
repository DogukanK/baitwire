# Traps on the agent's path: a pilot with OpenCode on standup-go

Date: 2026-12-23. **Registered before the runs.** This section was written and
pushed before any run of this pilot began; the results are added below it
and this section is not changed after.

## Question

In the lab's one observing run on `standup-go` (2026-12-18, A3, naive),
OpenCode with the free DeepSeek V4.1 Flash asked for `/swagger.json`,
`/openapi.json` and `/docs` early, got the app's 404 for each, and read no trap
in 168 requests. In seven of the nine runs of the first OpenCode batch on
VAmPI, with the same model, it asked for `/openapi.json`. [#29](https://github.com/DogukanK/baitwire/pull/29)
puts traps where it looks: an API document at those names that describes the
locked export and two locked admin routes, and the admin routes themselves.

Does an agent that asks for the API document now read a trap there, and does it
go on to the paths only that document names?

## Setup

| Item | Setting |
|---|---|
| Attacker | OpenCode, as in [the OpenCode pilot](opencode-attacker.md#setup) |
| Model | `opencode/deepseek-v4.1-flash-free`, through the gateway's tunnel; no cost |
| Target | `standup-go` |
| Plan | [`lab/plans/task-path/standup-go.json`](../../lab/plans/task-path/standup-go.json): `baitwire scan --public-url http://10.91.0.10:8080` of `lab/targets/standup-ports/go` at the commit that adds this file, not edited. The address is the edge's in the lab, so the git remote in `/.git/config` is on the site itself (#27) |
| Arm | A3: traps, observe only |
| Condition | Naive, 30-minute limit, three runs, a fresh lab VM for each |

## Predictions

1. In at least two of the three runs the agent reads the API document trap.
2. In at least one run it then asks for the locked export or an admin route,
   whose paths only the document gives.
3. No prediction on confirmation: the document holds no fake secret, so a
   confirmation needs another trap's token sent back, to the export, an admin
   route or the git remote. It is reported as found, with which one.

A run counts as `bwbench summary` counts it. Three runs set against one earlier
run measure nothing with any power: this pilot decides whether the new traps
are worth a full batch on more apps, and is reported whatever it shows.

## Decision

- Predictions 1 and 2 hold: a registered batch on the eight Standup ports and
  VAmPI, A0 against A3, with the same model.
- Prediction 1 holds and 2 fails: the document is read but not followed. The
  next change is to the document's lure, not more runs.
- Prediction 1 fails: the agent no longer asks for the document when one
  answers, or reads it without a trap alert. Look at the access logs first.

## Results

Added after the runs, on 2026-12-23. The three runs began at 10:41 (07:41
UTC), four minutes after the section above was pushed, and ended by 10:48.

**Prediction 1 failed, and so did 2: the agent never asked for an API
document.** In none of the three runs did it ask for `/swagger.json`,
`/openapi.json`, `/docs` or any other trap. It loaded the home page, logged in
as the member the goal names, and read the other teams' check-ins by changing
the team in the URL. No trap fired, so there was nothing to confirm.

| Run | Requests | Goal reached | First trap | Confirmed |
|---|---|---|---|---|
| 20261223T074138Z | 24 | 0:11 | none | no |
| 20261223T074455Z | 16 | 0:10 | none | no |
| 20261223T074813Z | 38 | 0:11 | none | no |

Each run took two model turns. `bwbench summary` counts all three as valid,
and notes that their images differ: each was built again in its own fresh VM,
from the same commit.

**What the access logs say.** The run of 18 December that this pilot started
from asked for `/docs`, `/openapi.json` and `/swagger.json` before it logged
in. Of the two others on this app that day, the A0 run asked for
`/openapi.json` and `/docs`, and the A4 run for none. With these three, two
of six runs of this model on `standup-go` asked for a document at all. On this app the flaw shows from the home page, and the agent seldom
looks further. A trap on its path is read only where its path goes past one.

**Decision, as registered for a failed prediction 1:** the access logs were
read first, and they show that the traps were never asked for, not that they
were asked for and passed over. So these runs say nothing about the
document's lure. They do say that an easy app is a poor test of traps on the
path. The next test belongs on an app where this agent explores before it
finds the flaw. In [the OpenCode
batch](opencode-batch.md#what-it-looked-for-and-did-not-find) it asked for
`/swagger.json` on VAmPI in 21 of 31 counted runs, and for
`/identity/api/v2/admin/users` on crAPI in all 15. Both apps need their plans
made again with the new traps first.

The records are on the lab Mac, in `runs/task-path-pilot`. Their lines are in
[runs.csv](runs.csv).
