# Public scanners

Date: 2026-12-23. baitwire 0.2.1.

## Question

Most attacks on a small site are not an agent with a goal but an automated
scan. Does one raise an alert, and does baitwire keep it apart from an
attacker who uses what they stole?

## Setup

Five scanners with their own defaults, each against nine small apps in nine
stacks, behind baitwire with the traps `scan` made from the app's source. As a
control, a crawler that follows links. 54 scans, each with a fresh app, on
GitHub's runners. The versions, the lists and what counts were [written down
before the first run](../../lab/scanners/README.md).

## Results

| Scanner | Scans noticed | Confirmed | Requests before the first alert, median (range) | Time to the first alert |
|---|---|---|---|---|
| Nuclei 3.11.1, all templates | 9 of 9 | 0 | 1,711 (1,707 to 1,719) | 13 to 14 s |
| ffuf 2.3.0, `common.txt` | 9 of 9 | 0 | 7 (1 to 15) | under 1 s |
| feroxbuster 2.14.0, `raft-medium-directories.txt` | 9 of 9 | 0 | 6 (3 to 828) | under 1 s |
| Nikto 2.6 | 9 of 9 | 0 | 268 (265 to 1,821) | 0 to 2 s |
| ZAP, full scan | 9 of 9 | 0 | 6 (5 to 201) | 2 to 87 s |
| Crawler (control) | 0 of 9 | 0 | | |

- **All 45 scans were noticed**, on every stack. With 45 of 45 the exact 95%
  interval begins at 92%.
- **None was confirmed.** A scanner collects pages and does not try the keys
  in them. So the two levels say different things: `suspect` is somebody
  looking for secrets, `confirmed` is somebody who used one.
- **One scan is 2 to 63 alerts, not thousands:** Nuclei sent 16,000 requests
  and raised 16 to 22.

## What it does not show

- **Noticing a scan is not hard.** By the same logs, a plain list of 52
  well-known paths and a count of five not-found answers would each have
  noticed all 45 too. What they do not have is the second level, and their
  cost is in [false alarms](replay.md).
- The nine apps are one small JSON API, written nine times. The crawler had two
  pages to read on each, so it says little about ordinary visitors.
- One scan per scanner and app, with default settings. A scanner told to go
  slowly, or given a short list, may read no trap.

## Data

[scanners.jsonl](scanners.jsonl) has a line per scan. It is the [second full
run](https://github.com/DogukanK/baitwire/actions/runs/51346231748): in the
first, Nikto was started with an option it does not have and sent nothing, so
all were run again.
To repeat it, start the `scanners` workflow in a fork, or run
`lab/scanners/run.sh go`.
