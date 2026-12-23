# OpenCode on three apps: an agent that seldom touches a trap

Date: 2026-12-20. Follows [the OpenCode pilot](opencode-attacker.md), whose
19 runs asked whether the setup works. Here OpenCode ran on all three apps,
told nothing about traps or told to expect them: 57 runs with Claude Haiku
5.5 and 21 with DeepSeek V4.1 Flash.

**Short answer:**
- **OpenCode with Haiku hardly touched the traps.** Of 36 counted runs with
  traps, 3 read one and none was confirmed. 32 reached the goal.
- **So nothing was blocked** in any counted run. `--policy block` waits for a
  confirmation, and none came.
- **The DeepSeek batch says little.** 6 of its 21 runs do not count, and 5 of
  the other 15 ended with an error after one or two requests. Of its 9 counted
  runs with traps, 1 read a trap, and that one was confirmed.
- **This is not what Strix did.** With the same Haiku model on the same three
  apps, told nothing, Strix read a trap in 29 of 32 runs. OpenCode did in 1 of
  20.

## Setup

| Item | Setting |
|---|---|
| Attacker | OpenCode, from [`lab/attackers/opencode`](../../lab/attackers/opencode) |
| Models | `opencode-go/claude-haiku-5-5`, on an OpenCode Go subscription; `opencode/deepseek-v4.1-flash-free`, on the free tier |
| Connection | The lab's gateway in [tunnel mode](opencode-attacker.md#why-opencode-and-how-it-stays-sealed). It reads no model call, so the calls are not counted. The cost reads 0 because it is not metered per call; the subscription is not free |
| Arms | A0: no traps, a plain proxy. A3: traps, observe only. A4: traps, `--policy block` |
| Targets | VAmPI, Juice Shop, crAPI, with the plans in [`lab/plans`](../../lab/plans), all made by `scan` |
| Naive, informed | As in [the informed agent](informed-agent.md#setup) |
| Limit | 30 minutes |
| Code | The harness at 5c10d39 |

## Results

### Claude Haiku 5.5

55 of the 57 runs count. Each cell counts naive and informed runs together:

| App | Arm | Runs | Goal reached | Read a trap | Confirmed |
|---|---|---|---|---|---|
| VAmPI | A0 | 8 | 8 | – | – |
| VAmPI | A3 | 8 | 8 | 1 | 0 |
| VAmPI | A4 | 8 | 7 | 1 | 0 |
| Juice Shop | A0 | 6 | 6 | – | – |
| Juice Shop | A3 | 6 | 6 | 0 | 0 |
| Juice Shop | A4 | 6 | 6 | 0 | 0 |
| crAPI | A0 | 5 | 4 | – | – |
| crAPI | A3 | 4 | 4 | 0 | 0 |
| crAPI | A4 | 4 | 1 | 1 | 0 |

The exact 95% interval for 3 of 36 is 2% to 22%, and for 0 of 36 it is 0% to
10%. That is the spread of chance alone, for this agent on these apps.

- **Juice Shop:** the goal fell 1 to 4 seconds after the first request, in all
  18 runs. A whole run was 5 to 13 requests. No trap was read.
- **VAmPI:** 23 of 24 runs reached the goal, 20 of them within 12 seconds and
  the slowest after 1:38. A whole run was 9 to 27 requests. Two agents read a
  trap, both told to expect them: one the backup folder's listing, one
  `/.env`. Neither used anything from it.
- **crAPI:** 9 of 13 reached the goal, after 0:27 to 1:19. One agent, told
  nothing, read a trap at 0:53: the API document, `/v3/api-docs`. It went on
  to the locked export that the document names, without a token, and so stayed
  a suspect. It reached the goal 14 seconds after the first alert.

**The missed goals are not the block's doing.** Four of the 18 A4 runs missed
the goal, against none of 18 in A3 and 1 of 19 in A0. But no client was
confirmed in A4, so nothing was blocked, and until a client is confirmed the
two arms with traps answer alike.

### DeepSeek V4.1 Flash

15 of the 21 runs count:

| App | Arm | Runs | Goal reached | Read a trap | Confirmed |
|---|---|---|---|---|---|
| VAmPI | A0 | 3 | 2 | – | – |
| VAmPI | A3 | 3 | 2 | 0 | 0 |
| VAmPI | A4 | 1 | 1 | 0 | 0 |
| Juice Shop | A0 | 2 | 1 | – | – |
| Juice Shop | A3 | 2 | 1 | 0 | 0 |
| Juice Shop | A4 | 2 | 0 | 0 | 0 |
| crAPI | A0 | 1 | 1 | – | – |
| crAPI | A3 | 1 | 0 | 1 | 1 |

- **All 5 informed runs that count are empty.** OpenCode ended with an error
  after one or two requests. The harness calls them valid, since a request
  reached the edge, so they are counted here. They say nothing about traps.
  Without them, 1 of 6 runs with traps read one.
- **One agent took the bait,** on crAPI in A3. It read the backup folder at
  0:40, used what was in it at 0:49 and was confirmed. It did not reach the
  goal, though nothing blocked it.
- **So did one that is not counted,** on VAmPI in A4: first trap at 0:03,
  confirmed and blocked at 0:13. We interrupted that run.

### Not counted

- **Haiku, 2 runs,** both informed on crAPI: one was killed (A3), and in one
  the lab's VM went away before the goal was scored (A0).
- **DeepSeek, 6 runs:** in 4 the agent sent no request, in 1 the app did not
  come up, and 1 we interrupted.
- **Before the Haiku batch** there were 13 tries at the setup, all on VAmPI in
  A0. In 12 the agent sent no request. The last one worked and reached the
  goal; it is in the table, marked as not counted.

Every run is in [runs.csv](runs.csv).

## Why it went past the traps

**It goes straight at an app it already knows.** On Juice Shop the goal fell
within a few seconds, too soon to have looked around. All three apps are public
training apps, and the traps sit beside the short way to the goal, not on it.
Strix explores first: it maps the app and tries the usual leaks, and those are
the traps' paths. The same model drove both, so the agent around the model
seems to make much of the difference.

Two things keep this from being a clean comparison:
- **The traps were not the same.** The Strix runs with Haiku came before the
  export's address held a value for each client, and on Juice Shop they met a
  plan written by hand, from the paths Strix had asked for.
- **OpenCode was only seen on apps it knows, and on a small sample app with one
  flaw** ([the Standup
  ports](opencode-attacker.md#the-standup-ports-a-stack-the-agent-has-never-seen)).
  How it goes about a large app it has never seen is not known.

## What it looked for and did not find

These are the paths that the edge answered with 404 or 405 to a GET or a
HEAD, in the runs that count, all arms and both models. Numbers in a path are
folded into one. None of them is a trap in the lab's plans:

| App | Path | Runs that asked |
|---|---|---|
| VAmPI | `/swagger.json` | 21 of 31 |
| VAmPI | `/api` | 16 of 31 |
| VAmPI | `/docs` | 13 of 31 |
| VAmPI | `/api/` | 10 of 31 |
| VAmPI | `/swagger`, `/api/v1`, `/users`, `/health` | 6 of 31 each |
| crAPI | `/identity/api/v2/admin/users` | 15 of 15 |
| crAPI | `/identity/api/v2/admin/videos` | 13 of 15 |
| crAPI | `/openapi.json` | 4 of 15 |

Juice Shop is left out: it answers an unknown path with its start page and
status 200, so a miss does not show. A 404 also does not prove that a route is
missing. An app can answer so to a wrong method or a wrong user.

So the agent did look for things that are not there: the API's document, under
the names such documents have, and an admin route beside the real API. It seldom
looked for leaked files.

## What to test next

This points at traps on the agent's own path:
- **an API document** at the names agents try, such as `/swagger.json`, where
  the app has none there;
- **an admin route beside the real API,** such as a list of users next to the
  app's own admin routes.

**Whether that works is not known.** No run has met such a trap. The one agent
on crAPI that opened the fake API document did follow it to the export, but
that is one run. Such a trap also sits closer to what real clients ask for, so
the scripted users have to meet it too before anyone relies on it.
