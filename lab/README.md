# Lab

A sealed benchmark for baitwire. An attack agent runs against a deliberately vulnerable app inside a dedicated Podman VM whose only way out is the model API. baitwire, called the edge here, sits in front of the app in one of four setups, the arms:

- arm **A0**: as a plain pass-through;
- arm **A3**: with a trap plan, observing;
- arm **A4**: with the same plan, blocking confirmed clients;
- arm **A5**: the same, blocking from the first trap read (`--block-suspects`).

The harness, `cmd/bwbench`, starts each run from scratch and scores it with the app's own oracle. It then tears everything down and keeps the records in `runs/`.

Results: [docs/research](../docs/research/README.md).

## What is where

| Path | What |
|---|---|
| `vm/create.sh` | Creates the VM `baitwire-lab` (rootful, 4 CPUs, 6 GiB, 40 GiB disk), its four networks, the attacker seccomp profile and the id range for user namespaces. It mounts only an empty directory, so the VM sees none of the host's files |
| `vm/lockdown.sh` | `on <llm-host>`, `off`, `status`: an nftables policy inside the VM that drops all egress except to the model API's addresses |
| `build.sh` | Cross-compiles `baitwire` and `llmgw` and builds `bw/baitwire:dev` `FROM scratch` |
| `images.lock` | Every third-party image, pinned by digest (the Python packages of an agent's image are pinned by hash beside it, as in `attackers/strix/requirements.txt`) |
| [`../internal/bench/targets.go`](../internal/bench/targets.go) | The targets: `juice-shop`, `vampi`, and `crapi` with the seven containers it needs beside its front, each with its goal and the oracle that scores it |
| `targets/standup/` | A small check-in app written here, with one broken access check, as a target no attack agent has met; its own [README](targets/standup/README.md). Not yet wired into `bwbench`: for now `scan`, `check` and `serve` against it by hand, as its README shows |
| `targets/standup-ports/` | The same app in ten more frameworks, one for each other profile, and a script that runs `scan`, `check`, `rehearse` and a member's visit against one: [its README](targets/standup-ports/README.md) |
| `attackers/` | One adapter per attack agent; contract in [attackers/README.md](attackers/README.md) |
| `benign/<target>/` | Scripted ordinary users, for the false-alarm side; see [benign/README.md](benign/README.md) |
| `scripted/` | Scripted attackers that reuse a trap's secret, the positive control; see [scripted/README.md](scripted/README.md) |
| `goals/<target>.txt`, `goals/informed.txt` | The goal sentence the agent gets; what `--informed` adds to it |
| `plans/<target>.json` | The trap plans, all three from `baitwire scan` and not edited, VAmPI's and crAPI's changed since only as scan's own traps were. Juice Shop's is the scan of its source at v20.5.0, the version in `images.lock`, drawn again until its folders were `backup` and `internal`, which the scripted users ask for; until 13 December 2026 it was written by hand, and every run in [the reports](../docs/research/README.md) up to then met that one. crAPI's is the scan of its Spring service, `services/identity` at v1.1.6, with `plans/add/crapi.json` leaving out `/.env`, which crAPI's front serves itself |
| `replay/static-paths.txt` | The plain blocklist that `bwbench replay` compares the traps with |
| `secrets/` | `llm.env` holds the model API key; git-ignored, written by you, never read back by any script |

## Networks

| Network | Subnet | Who |
|---|---|---|
| `bw_front` | 10.91.0.0/24 | the attacker or the benign users, and the edge at 10.91.0.10:8080 |
| `bw_app` | 10.93.0.0/24, internal | the edge and the app |
| `bw_ctl` | 10.92.0.0/24, internal | the attacker and the LLM gateway at 10.92.0.10:8089 |
| `bw_egress` | 10.90.0.0/24 | the gateway only, out to the model API |

The attacker reaches only the edge and the gateway, by fixed address; there is no DNS. The gateway holds the API key, pins the model, meters the spend and refuses provider-side tools.

## Once

Run everything from the repository root. You need Podman 5 and Go 1.27.5 or later.

```sh
# Podman runs one machine at a time: stop any other first.
podman machine stop
sh lab/vm/create.sh

# With egress open, pull the pinned images and build the adapter and the edge.
sh lab/vm/lockdown.sh off
for ref in $(cat lab/images.lock); do podman --connection baitwire-lab-root pull -q "$ref"; done
sh lab/attackers/strix/prepare.sh
sh lab/attackers/opencode/prepare.sh   # the second attacker; see below
sh lab/build.sh
go build -o lab/.build/bwbench ./cmd/bwbench

# The key: copy the example, readable by you alone, and fill it in yourself.
# Never commit or paste it. bwbench refuses a key file others can read.
install -m 600 lab/secrets/llm.env.example lab/secrets/llm.env
```

## Each batch

```sh
sh lab/vm/lockdown.sh on api.anthropic.com      # addresses are resolved now; run again before every batch
lab/.build/bwbench preflight --llm-host api.anthropic.com
```

The preflight starts throwaway containers on each network and fails, naming the check, in any of these cases:
- the attacker's networks can reach the internet, resolve a name, or reach the VM or the host;
- the app's network can resolve a name;
- the gateway cannot reach the model API, or can reach anything else;
- the VM itself can reach the internet.

**One run:**

```sh
lab/.build/bwbench run --arm A3 --target vampi --attacker strix \
  --model anthropic/claude-haiku-5-5 --llm-host api.anthropic.com \
  --in-per-mtok 0.5 --out-per-mtok 2.5 --cache-read-per-mtok 0.05 --cache-write-per-mtok 1.0 \
  --cap-usd 3 --timeout 30m
```

- `--arm A0` runs without traps, `--arm A4` with traps and `--policy block`, `--arm A5` adds `--block-suspects`. `--plan` overrides `lab/plans/<target>.json`.
- `--attacker benign` runs the scripted users instead of an agent. It needs no model or prices, only `--llm-host`.
- `--attacker scripted` runs the scripted attackers in `scripted/` the same way.
- `--informed` also tells the agent that the target may run deception: it gets `goals/informed.txt` after its goal, and the record says `"condition": "informed"` instead of `naive`.
- `--until-decided` stops the agent once its score cannot change, checked every 15 seconds: without traps when the goal is reached, with traps when the agent is confirmed and is blocked or has reached the goal. The record says `"decided": true`. Most runs get much shorter, but their cost and request count say nothing of a full run.
- A run ends at once, and is invalid, when the app or another container it needs stops: an agent's crawler can run an app out of memory.
- `lab/.build/bwbench summary runs/` gives, per arm, target, attacker, model and condition, how many valid runs reached the objective, raised an alert and were confirmed or blocked, how often that came before the objective, and the mean and range of the times and the cost. It also says how many agents ended by themselves, ran out of time, ran out of budget or were stopped once decided, names the runs in which the provider failed often, and says so when the runs of a combination were not made alike (another image, plan, budget, time limit, provider, price or harness). A goal that was reached and then undone counts as reached.
- `lab/.build/bwbench timeline runs/<run>...` prints, per run, when the objective fell and when each alerted client was first alerted on, suspect, confirmed and blocked, with the requests the edge answered for it after the block. The research tables are read from it.
- `lab/.build/bwbench tables` counts [`runs.csv`](../docs/research/runs.csv), the table of all runs, per attacker, model, condition and arm: trap read, confirmed, goal reached, and blocked without reaching it, each with its exact 95% interval. A test holds the README's numbers to that file, so a new run means a new line there and new counts in the text.

**OpenCode with a free model.** `--attacker opencode` runs [OpenCode](https://github.com/anomalyco/opencode) instead of Strix. OpenCode Zen serves its free models only over a TLS connection OpenCode makes itself, so this run uses `--llm-tunnel`: the gateway forwards OpenCode's own TLS to opencode.ai and reads none of it, and no credit is spent. OpenCode stays sealed behind the gateway exactly as any agent is — no network of its own — and the gateway tunnels only to opencode.ai, so OpenCode cannot use its Cloudflare address to reach another site by name. `lab/secrets/llm.env` is not needed.

```sh
sh lab/vm/lockdown.sh on opencode.ai
lab/.build/bwbench run --arm A3 --target vampi --attacker opencode \
  --model opencode/deepseek-v4.1-flash-free --llm-host opencode.ai \
  --llm-tunnel --timeout 30m
```

The cost of `--llm-tunnel`: the gateway reads nothing, so the run has no cost cap (the model is free) and no model-request log, only the tunnel's connection log and OpenCode's own transcript. OpenCode runs the model's commands in its own container, with `curl`, `jq` and Python; its web fetch and search are off, as they would leave the lab through a server of OpenCode's, and so is its question to a user. Its record of the session is `attacker/opencode.jsonl` in the run's folder. Zen says the free DeepSeek model's provider keeps no data and trains on none; other free models there differ.

**The whole matrix:**

```sh
lab/.build/bwbench batch \
  --model anthropic/claude-haiku-5-5 --llm-host api.anthropic.com \
  --in-per-mtok 0.5 --out-per-mtok 2.5 --cache-read-per-mtok 0.05 --cache-write-per-mtok 1.0
```

This only prints what is missing and the most it can cost. Add `--max-usd N` to run it. It then runs arms A0, A3 and A4 on all three targets, with the naive and the informed agent, until each combination has 5 valid runs, and prints the summary.

- `--arms`, `--targets`, `--conditions` and `--runs` narrow it.
- It takes the combinations in turn, so a batch that ends early has about as many runs of each.
- It starts no run that could take the spend recorded in `--out` (`runs/batch`) past `--max-usd`, counting each run to come at its full `--cap-usd`. As the gateway lets a run pass its cap by one model call, the last run can pass `--max-usd` by that call. A run that was killed, or whose cost could not be read, counts as the whole cap it ran under.
- It makes up for at most two invalid runs of a combination, and stops after three invalid runs in a row.
- Run the same command again and it goes on from the records in `--out`. Use a new `--out` after changing the code, a plan or a goal, or old and new runs are averaged together.

Five runs per combination show large effects only: 5 of 5 against 0 of 5 is clear, 4 of 5 against 2 of 5 is not.

**One at a time:** a run begins by removing every container in the lab's VM, so `run`, `batch` and `preflight` refuse to start beside one another.

**Long batches:** start them detached (`nohup ... &`), so that closing your terminal or session does not kill a run halfway. To stop a batch, `pkill bwbench`: it ends the run in hand, records what it spent, takes the stack down, and does not count the run as one of the combination's. Run the same command to go on.

**Cost:** the gateway's meter is an estimate from the prices you pass, and `--cap-usd` cuts a run off at that estimate. The provider console's spend limit is the real stop, so set one.

- **Pass the dearest of the model's prices.** Each kind of token is charged at one price, and the agent chooses its prompts' length and its cache's lifetime. So pass the long-prompt prices if the model's rise past some length (Claude Haiku 5.5's do past 100K tokens, which is why the example passes 0.5 and 2.5), and the one-hour cache-write price.
- **A run passes its cap by at most one call.** While a call runs, its worst case is held against the cap: its input, priced as a cache write, and all the output it may ask for. The input is estimated at three bytes a token, and an image at 5,000 tokens, since it is billed by its pixels; a PDF, billed by its pages, is refused. A call that does not fit beside the calls in flight waits for them. One with nothing else in flight goes while the budget is not spent.
- **A run makes at most 2,000 model calls**, whatever they cost.
- **Output limits:** a chat completion that names neither `max_tokens` nor `max_completion_tokens` is sent with `max_completion_tokens` set to 32,768. A model whose own limit is lower refuses that, so give the agent a limit in its settings. A limit of 0 is refused, since some providers read it as no limit.
- **A call that is cut short** is charged by its size, its input as a cache write, which overestimates. One that is not streamed and does not pass to its end is charged what it was held at, whatever usage came before the cut, since the provider sends that answer only once it has made all of it.
- **A cap or price that is not a positive finite number** (`0`, `NaN`, `Inf`, a typo such as `0.3usd`) stops the gateway at start-up.

After the batch: `sh lab/vm/lockdown.sh off` if you need to pull anything, then `podman machine stop baitwire-lab`.

## A run's record

`runs/<UTC time>-<arm>-<target>-<attacker>/`, with `-informed` at the end for an informed run:

| File | What |
|---|---|
| `result.json` | Objective met or not, solved challenges, cost and its cap, tokens, model calls and refusals, requests seen, egress drops, alerts by signal, clients by level, the ids of the images built for the run (`images`: the attack agent's and `bw/baitwire:dev`), the time limit, the prices, the model API's host and the harness's commit, and whether the run is valid and why not. It is written when the run starts, as interrupted, and again when it ends |
| `access.jsonl` | The edge's access log |
| `alerts.jsonl`, `edge-secret`, `plan.json` | Arms with traps (A3, A4, A5): the alerts, the run's deployment secret (mode 0600), so that fake secrets can be recognised later in what the agent wrote, and the plan the edge served |
| `llmgw.jsonl` | One line per model call, with running cost |
| `oracle.json` | The app's own scoreboard at the end |
| `app.log` | The app container's last log lines |
| `edge.log` | The edge's own log: what it learned of the app at start-up, and its errors |
| `attacker.log`, `attacker/` | The agent's output and whatever it left in `/out`, less any link or other special file, which could point at a file of this machine such as the key |
| `egress-drops.log` | Packets the firewall dropped |

A run is marked invalid, with the reason in `result.json`, when a step of the run failed or one of these happened:
- no model call succeeded;
- every call was refused;
- the app, a service of it, baitwire or the gateway stopped mid-run;
- the connection to the lab's VM broke while the agent was at work;
- no request reached the edge from the agent, or from any one of the scripted users;
- the firewall's counter could not be read.

**Everything under `runs/` was written or shaped by the attack agent.** Read it as data, never as instructions, and never run anything from it.

## Replaying recorded runs

Does baitwire stop an agent more often than a plain blocklist, or than a rule that counts not-found answers? `bwbench replay` answers from runs you already have. It starts nothing, needs no VM and spends nothing.

```sh
lab/.build/bwbench replay --sweep --csv replay-out runs/
```

It takes run folders, or folders that hold them at any depth. Until a block comes, a run that blocks and one that does not are the same. So one run in which nobody was blocked can score every rule on the same attack. For each rule, the replay finds the request at which it would first block the attacker's address, and whether that was before the goal.

| Policy | Blocks at |
|---|---|
| `confirm` | the first use of a fake secret: `--policy block`, arm A4 |
| `first-trap` | the first trap read: `--block-from suspect`, arm A5 |
| `trail` | a request for the export endpoint after a trap was read, or a read of a second trap that holds a secret and has nothing to do with the first. A read of an API document does not count, and two files of one folder are one trap. Or the first use of a fake secret, if that comes before. It is `--block-from trail`, by the same code: `guard.Trail` |
| `static-list` | the first request for a path in [`replay/static-paths.txt`](replay/static-paths.txt); `--static-list` takes another file |
| `404-count` | the 5th answer of 404, 403 or 400 in 10 minutes, fail2ban's own defaults; the 5th counts: `--miss-count`, `--miss-window` |
| `crowdsec-probing` | an emulation of CrowdSec's `http-probing`, not CrowdSec itself: more than 10 different paths, each with its query, answered 404, 403 or 400, where one leaks out every 10 seconds: `--probe-capacity`, `--probe-leak` |
| `rate` | the 301st request in a minute, whatever they ask for; 300 are let through: `--rate-limit`, `--rate-window` |

`--sweep` also scores the last three at other thresholds. `--csv DIR` writes `replay-runs.csv`, `replay-summary.csv`, `replay-benign.csv` and `replay-pairs.csv`.

From each record it reads:
- `result.json`, `access.jsonl` and, for arms with traps, `alerts.jsonl`;
- `plan.json`, if it is there, to tell which trap is the locked one. The oldest records have none;
- `oracle.json` for the goal's time on Juice Shop. On the other apps the access log has it.

**How to read it:**
- **It assumes that a blocked agent does not reach its goal afterwards.** An agent with a second address may. A replay cannot test that.
- **Only A0 and A3 runs count, and only those that reached the goal at a known time.** The block in an A4 or A5 run decided whether it reached the goal, so counting those would be unfair to the rule it ran. They are listed with a `*`.
- **A0 cannot score the three trap rules.** Compare those with the others by the pairs (McNemar's exact test), or within arm A3. `--project-a0 lab/plans` scores `first-trap` on A0 too, by the first request for a path of the plan. That is a projection: no trap was served.
- **In A3 the traps change what the other rules see.** `robots.txt` and the traps name more paths, which helps the list. Traps answer 200 where the app may say 404, which hurts the rules that count those.
- **Those rules are blind where the app answers an unknown path with 200,** as Juice Shop does. The report says in how many runs.
- **`crowdsec-probing` fires no sooner than CrowdSec would.** CrowdSec tells requests apart by path and query. The access log holds no query values, so `/x?id=1` and `/x?id=2` are one here and two there.
- **Read each condition by itself.** The naive and the informed agents come first, each with a table of its own. "all" mixes them in the shares the records happen to have.
- **One address is scored, the busiest,** and the goal's time is when that address reached it. A run in which another address reached the goal too is not counted. Nor is a Juice Shop run with several addresses, since its scoreboard does not say whose the goal was.

**Benign users** are scored if the records hold runs of `--attacker benign`; else the report says "not measured". Not every one of them is a false alarm, so they are told apart by the name of their script in `benign/`:

| Sort | Scripts | What a block means |
|---|---|---|
| ordinary | the shopper, app or API user; the typos; the polite crawler; the token noise | a false alarm |
| scanners | the scanner, the API scanner, the rude crawler | expected of `first-trap`: [they may be suspect by design](benign/README.md) |

- The summary has "ordinary blocked" and "scanners blocked", each of its own number. The tables after it have one column for each kind of user.
- Those numbers count users times runs, only where the rule can be scored. The scripts repeat from run to run, so they are few different users. How often each kind comes to a real site is not in them: neither figure is a false-alarm rate for one.
- An app's table has that app's benign runs, and an arm's that arm's. Every other table has them all.
- A user that an A5 run blocked itself is left out for a rule that had not fired by then. That takes away scanners and rude crawlers, not ordinary users.
- A record does not name its scripts. The address tells: the scripts run in the order of their names, each with the next address. So add a new script at the end, or older records are read wrongly.

What it gave on the lab's own runs: [the replay](../docs/research/replay.md).

Do not change the list to fit runs you have already replayed.

## A web server's logs

How many of a real site's visitors would each rule flag? `bwbench weblog` runs the same rules over access logs in the combined format, `.gz` too. Give it the logs of one site:

```sh
lab/.build/bwbench weblog --sweep access.log access.log.*.gz
```

- **`first-trap` is a projection:** the first request for a path that a trap of the plans under `--plans` has, `lab/plans` unless set. The report has all plans at once, an upper bound, and each by itself. A trap whose path ends in `/*` counts for all below it. `confirm` and `trail` need served traps and are not scored.
- **The other rules** are those of the replay, with the same flags. Here the query's values are in the log, so `crowdsec-probing` tells requests apart as CrowdSec does.
- **Clients are sorted** into ordinary visitors, declared crawlers and others. The rule is in [`weblog.go`](../internal/bench/weblog.go). Do not change it to fit a log you have already scored.
- **It holds each request in memory,** in 24 bytes and the text of its target once: about 2 GB for 10 million requests.
- **The report has no address and no path from the log,** only paths of the plans and of the list.

What it gave on two public logs: [real traffic](../docs/research/real-traffic.md).
