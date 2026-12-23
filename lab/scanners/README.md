# Scanners

Public scanners against a small app behind baitwire. Two questions: does an
automated scan raise an alert, and does one ever look like proof of an
attacker?

```sh
lab/scanners/run.sh go              # every scanner against one app
SCANNERS=nuclei lab/scanners/run.sh go rails
```

It needs Docker, Go and jq, and runs the same way on GitHub's runners
([the workflow](../../.github/workflows/scanners.yml)).

**Apps.** The nine [Standup ports](../targets/standup-ports/README.md) with
their flaw closed (`build.sh --shut`). Each has the plan `baitwire scan` made
from its source, `lab/plans/standup-*-shut.json`, unedited.

**Scanners.** Nuclei, ffuf, feroxbuster, Nikto and ZAP's full scan, pinned,
with their own defaults. The word lists are SecLists' `common.txt` and
`raft-medium-directories.txt`. `crawl` is the control: wget following links,
as a search engine does. It should raise nothing.

**What counts.** Written before the first run:

- *Noticed*: at least one alert. The first trap read is the time that counts.
- *Confirmed*: baitwire says the client sent a fake secret back. A scanner that
  only collects pages does not, so confirmations are expected to be rare.
- A scan stopped after 20 minutes counts with what it did until then.
- A scan that sent fewer than 10 requests is no scan: it is listed and not
  counted. The crawler is held to no such minimum.

Every scan has a fresh app, a fresh edge and a fresh secret, on a Docker
network with no way out.
