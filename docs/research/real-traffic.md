# Real traffic: how many ordinary visitors would each rule flag?

Date: 2026-12-23. [The replay](replay.md) scored blocking rules on recorded
attacks. Its ordinary users were a dozen scripts, so it could not say what a rule
does to real visitors. Here the same rules read two public access logs, 11
million requests in all.

**Short answer:**
- **No ordinary visitor asked for a trap's path:** 0 of 91,060 on an online shop
  and 0 of 883 on a site with data for security research. That counts the traps
  of all the lab's plans at once.
- **The list of 52 paths did nearly as well:** 1 of 91,060, and 0 of 883. On this
  count the traps are not shown to be better than the list.
- **The rule that counts not-found answers flagged 1.8% of the shop's ordinary
  visitors.** Nearly all had asked for nothing odd: their browser had asked for
  files that the shop lacks.
- **The traps also saw less than the list.** On the second site the list flagged
  2,427 of the clients that are neither ordinary nor declared crawlers, and the
  traps 591.

## The logs

| | Shop | Data site |
|---|---|---|
| Source | [Online Shopping Store - Web Server Logs](https://doi.org/10.7910/DVN/3QBYB5), Farzin Zaker, Harvard Dataverse, 2019, in [the copy on Kaggle](https://www.kaggle.com/datasets/eliasdabbas/web-server-access-logs) | [SecRepo's own access logs](https://www.secrepo.com/self.logs/), Mike Sconzo |
| Licence | CC0 1.0 | CC BY 4.0 |
| Time | 22 to 26 January 2019 | 1 January to 20 December 2026 |
| Requests | 10,365,152 | 774,677 |
| Clients | 258,606 | 112,623 |

The original of the shop's log could not be fetched by a script, so the copy was
not compared with it. The logs hold the visitors' addresses. Neither they nor any
line of the logs are in this repository.

## Method

`bwbench weblog` runs [the replay's rules](replay.md#what-a-replay-is), by the same
code and at the same settings, over each client of a log. A client is an address,
or an IPv6 /64, as for baitwire itself.

**A trap read** is a request for a path that a trap of [the lab's
plans](../../lab/plans/) has: 86 paths in 13 plans, such as `/.env`,
`/.git/config` and `/backup/`. A site has one plan, not 13, so this is an upper
bound for those plans.

**A flagged client is no false alarm in itself,** since real logs are full of
scanners. So the clients are sorted, by a rule fixed before any other was scored:

| Sort | Rule | Shop | Data site |
|---|---|---|---|
| Declared crawler | more than half of its requests have a crawler's user agent, such as Googlebot's | 1,477 | 12,713 |
| Ordinary | of the others, one that loaded a page's parts as a browser does: at least two different style, script, image or font files, each with a Referer. More than half of its requests were answered below 400 | 91,060 | 883 |
| Other | the rest: scanners and scripts, but also people who loaded less than that | 166,069 | 99,027 |

## Clients flagged

With the exact 95% interval. The shop:

| Rule | Ordinary | Declared crawler | Other |
|---|---|---|---|
| **First trap, any plan** | **0 of 91,060 (0% to 0.004%)** | 0 of 1,477 (0% to 0.25%) | 2 of 166,069 (<0.001% to 0.004%) |
| Path list | 1 of 91,060 (<0.001% to 0.006%) | 1 of 1,477 (0.002% to 0.38%) | 144 of 166,069 (0.073% to 0.10%) |
| 404 count | **1,597 of 91,060 (1.7% to 1.8%)** | 44 of 1,477 (2.2% to 4.0%) | 3,842 of 166,069 (2.2% to 2.4%) |
| CrowdSec's rule, emulated | 0 of 91,060 (0% to 0.004%) | 1 of 1,477 (0.002% to 0.38%) | 15 of 166,069 (0.005% to 0.015%) |
| Rate | 251 of 91,060 (0.24% to 0.31%) | 0 of 1,477 (0% to 0.25%) | 2 of 166,069 (<0.001% to 0.004%) |

The data site:

| Rule | Ordinary | Declared crawler | Other |
|---|---|---|---|
| **First trap, any plan** | **0 of 883 (0% to 0.42%)** | 10 of 12,713 (0.038% to 0.14%) | 591 of 99,027 (0.55% to 0.65%) |
| Path list | 0 of 883 (0% to 0.42%) | 28 of 12,713 (0.15% to 0.32%) | 2,427 of 99,027 (2.4% to 2.5%) |
| 404 count | **14 of 883 (0.87% to 2.6%)** | 112 of 12,713 (0.73% to 1.1%) | 694 of 99,027 (0.65% to 0.75%) |
| CrowdSec's rule, emulated | 0 of 883 (0% to 0.42%) | 6 of 12,713 (0.017% to 0.10%) | 331 of 99,027 (0.30% to 0.37%) |
| Rate | 1 of 883 (0.003% to 0.63%) | 1 of 12,713 (<0.001% to 0.044%) | 114 of 99,027 (0.095% to 0.14%) |

**One plan at a time** no plan flagged an ordinary visitor either. Of the others,
each flagged 1 or 2 on the shop and 181 to 575 on the data site. The plans that
flag most there name their folder `/backup`, not `/bak` or `/backups`.

**Added afterwards:** the lab has since got nine more plans, `standup-*-shut.json`.
With them, 22 plans and 126 paths, it is still 0 of 91,060 and 0 of 883. A run of
the command below reads all 22; every other figure on this page is from the 13.

## Who was flagged

These counts were made after the result was known, to explain it.

- **Nobody who read a trap looks like a person.** All 593 trap readers sorted as
  other loaded not one part of a page with a Referer. The two on the shop were
  `Wget` and `python-requests`. On the data site the trap read most was
  `/backup/`, by 229 clients, and most of those asked for `/old/`, `/new/`, `/wp/`
  and `/wordpress/` too.
- **The 404 count's false alarms on the shop are the browser's doing.** An iPhone
  asked for up to four `apple-touch-icon` files that were not there, and the
  shop's own pages for a missing script. Without those and the favicon, 1,530 of
  the 1,597 would not have been flagged.
- **On the data site most of the 14 were programs that drive a browser.** Ten
  asked for the same five files, such as `/ads.txt` and `/security.txt`, one for
  sign-up pages and one for a folder of an old web kit. Two look like people, with
  missing icons and a missing style file. So "ordinary" holds some robots too.
- **The rate rule flagged heavy page loads.** 64% of what its 251 clients on the
  shop asked for were images, styles and scripts. At 60 requests a minute it would
  have flagged 25% of the shop's ordinary visitors, and at 30, 63%.
- **The path list's one** was a request for a path that begins with `/wp-admin`,
  which the shop does not have.

## What it means

**On these two sites, `--block-from suspect` would have blocked no ordinary
visitor.** That was the open question about it, and the answer is good. But a
plain path list and CrowdSec's rule did as well or nearly so. What sets baitwire
apart is still the proof, a fake secret that comes back, and a log cannot show
that.

## What it does not show

- **Confirmations.** Nobody was served a trap, so nobody could send a fake secret
  back. For the same reason `--block-from trail` was not scored.
- **A site with traps.** Traps add links in `robots.txt` and in other traps, and
  crawlers may follow them. Here nobody was led to a trap.
- **Your site.** These are two sites. The shop's log is five days of 2019, and the
  883 on the data site are too few to rule out one in 250. The intervals say what
  chance does within a site, not how much sites differ.
- **Traps fitted to the site.** The plans are those of the lab's apps. `scan`
  would make others here, and leaves out a path that the app serves.
- **Who is a person.** A program that drives a browser may count as ordinary. And
  someone who loaded one file, or had them all cached, is in "other". But even if
  all of those were people, the traps would have flagged 2 of 257,129 on the shop.
- **Shared addresses.** Many people may share one, and one may have several. A
  block hits all who share it.
- **The site's own answers.** The two rules on not-found answers depend on which
  files a site lacks. "Ordinary" leaves out clients with mostly failed requests,
  which favours those two. The data site also answered some clients 429, which
  neither counts, and redirected plain HTTP, so a scanner that did not follow
  got no 404.
- **CrowdSec as people run it.** One of its rules was emulated.

## Run it yourself

On a log in the combined format, as nginx and Apache write it:

```sh
go run ./cmd/bwbench weblog access.log access.log.*.gz
```

It prints counts, never an address or a path from the log. [The
lab](../../lab/README.md#a-web-servers-logs) has the details. If you run it on a
site of yours, the numbers are [wanted](wanted.md#real-traffic-and-nobody-attacking).
