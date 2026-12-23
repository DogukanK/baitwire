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
