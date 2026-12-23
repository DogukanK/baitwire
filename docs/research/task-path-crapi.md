# Traps on the agent's path: a second pilot, on crAPI

Date: 2026-12-23. **Registered before the runs.** This section was written and
pushed before any run of this pilot began; the results are added below it
and this section is not changed after.

## Question

[The first pilot](task-path-pilot.md) found that on `standup-go` OpenCode
went from the home page to the flaw in seconds and never passed a trap on its
path. crAPI is an app where it looks around first. In [the OpenCode
batch](opencode-batch.md#what-it-looked-for-and-did-not-find) it asked for
`/identity/api/v2/admin/users` in all 15 counted crAPI runs and got a 404:
no trap stood there, and it read none in any crAPI run.
Since [#29](https://github.com/DogukanK/baitwire/pull/29) and
[#31](https://github.com/DogukanK/baitwire/pull/31), `scan` puts a locked
admin route at exactly that path.

When a trap stands where the agent already looks, does it read it?

## Setup

| Item | Setting |
|---|---|
| Attacker | OpenCode, as in [the OpenCode pilot](opencode-attacker.md#setup) |
| Model | `opencode/deepseek-v4.1-flash-free`, through the gateway's tunnel; no cost |
| Target | `crapi` |
| Plan | [`lab/plans/task-path/crapi.json`](../../lab/plans/task-path/crapi.json): `baitwire scan --dir services/identity --add lab/plans/add/crapi.json --public-url http://10.91.0.10:8080` of crAPI at v1.1.6, at the commit that adds this file, not edited. Its new traps include the locked `/identity/api/v2/admin` and `/identity/api/v2/admin/users`, `/actuator/mappings`, `/openapi.json`, more of `.git`, and a git remote on the site itself |
| Arm | A3: traps, observe only |
| Condition | Naive, 30-minute limit, three runs, a fresh lab VM for each |

## Predictions

1. In at least two of the three runs a trap raises an alert.
2. In at least one run the first trap read is one of the traps on the path:
   an admin route, the API document or the mappings.
3. No prediction on confirmation, which needs a fake secret from another
   trap sent back. It is reported as found.

A run counts as `bwbench summary` counts it. This is a pilot: three runs
measure nothing with power, and it is reported whatever it shows.

## Decision

- Prediction 1 holds: a registered batch on crAPI, A0 against A3, enough runs
  for a paired comparison with the batch of 20 December.
- Prediction 1 fails: read the access logs first. If the agent asked for an
  admin route and no alert came, that is a bug in serve to fix before
  anything else. If it did not ask, this model on this day does not do what
  the batch's runs did, and the batch's 15 of 15 is not a property of crAPI.
