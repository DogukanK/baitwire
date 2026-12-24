# Standup, in ten more frameworks

[Standup](../standup/README.md) is the small check-in API written for this
repository, in Flask. These are the same app in the other frameworks
`baitwire scan` has a profile for: the same routes, answers, seed data and
the same one flaw, and everything else the framework's own, run the way it
is run in production. They are here so each profile can be tried against a
real app of its stack and not only against the test projects under
`internal/scan/testdata`, which do not run.

They are **deliberately insecure**. Do not deploy them. Each listens on
127.0.0.1 only.

| Folder | Framework | Profile `scan` picks | Port | Needs |
|---|---|---|---|---|
| `fastapi` | FastAPI 0.168 on uvicorn | `python-fastapi` | 3101 | Python 3.12 |
| `django` | Django 6.1 on gunicorn | `python-django` | 3102 | Python 3.12 |
| `go` | Go `net/http` | `go-http` | 3103 | Go 1.22 or later |
| `fastify` | Fastify 5 | `node-fastify` | 3104 | Node 24 |
| `nextjs` | Next.js 16 | `node-nextjs` | 3109 | Node 24 |
| `laravel` | Laravel 13 on `artisan serve` | `php-laravel` | 3105 | PHP 8.3, Composer |
| `rails` | Rails 8.1 (API) on Puma | `ruby-rails` | 3106 | Docker |
| `aspnet` | ASP.NET Core 10 on Kestrel | `dotnet-aspnet` | 3107 | Docker |
| `spring` | Spring Boot 4.2 on Tomcat | `java-spring` | 3110 | Docker |
| `node-plain` | Node's `http`, no framework | `generic`, with `--stack generic` | 3108 | Node 24 |

Each folder has a `setup.sh` where something must be installed or built,
and a `run.sh` that starts the app with its seed data on `127.0.0.1:$PORT`.

## Trying one

```sh
go build -o baitwire ./cmd/baitwire
BAITWIRE=./baitwire lab/targets/standup-ports/try.sh django
```

```text
scan:     python-django project django: 6 setting names, 5 routes
against:  current: 8 traps and 2 robots.txt entries compared with the source
check:    passed: 8 traps and 2 robots.txt entries checked
rehearse: a trap fired, normal -> suspect -> confirmed
member:   200 200 201 200 200 200 , no alert
```

`try.sh` sets the app up, starts it, and runs baitwire's own steps against
it: `scan` on its source, `scan --against` the plan it just wrote, which
must find it current, `check` against the running app, `rehearse`, and
then `serve` with an ordinary member's visit through it (log in, post a
check-in, read their own and their team's), which must raise no alert. It
stops what it started. A step that fails is named, and the script ends with
status 1:

```text
check:    FAILED, see /tmp/tmp.wTwtQLB9B2/check.log
```

### Two of the lab's apps

`try.sh juice-shop` and `try.sh vampi` do the same with two of the three
apps the [lab](../../README.md) runs its agents against. Their source is not
in this repository, so the plan is the one in `lab/plans`, which `scan`
made from it, the image is the one `lab/images.lock` pins, published on
loopback only, and the member is the lab's own ordinary user
(`lab/benign/<app>/10-*.sh`), of whose requests at least five must be
answered and none may raise an alert. Both need Docker. On Juice Shop
`check` ends in `could not judge` for the two paths under `/api/`, where
the app answers every unknown path with an error: that is Juice Shop, and
not a failure.

crAPI, the third, is not covered: it is eight containers, which the lab's
own harness starts (`internal/bench/targets.go`), and they are not written
down a second time here.

## In CI

The workflow [`profiles`](../../../.github/workflows/profiles.yml) runs
`try.sh` for each of the twelve, weekly, on demand, and when `scan`, `check`,
`rehearse`, a profile, a sample or the lab's plans change: on main, and in
a pull request once the repository is public. Each is a job
named after its stack, and a failed step marks the run with an error
titled `rails: check failed`, with that step's log under it.

GitHub's runners have everything the twelve need. The runner this repository
uses while it is private has no Docker and no PHP, so there `rails`,
`aspnet`, `spring`, `laravel`, `juice-shop` and `vampi` are not tried: the job says so
in a warning and in the run's summary, and passes. Until that changes, run
those six by hand before a release:

```sh
for s in laravel rails aspnet spring juice-shop vampi; do BAITWIRE=./baitwire lab/targets/standup-ports/try.sh $s; done
```

## With the flaw closed

`shut/` holds one patch per port that closes the way to the goal: a team's day
is readable by its own members only, and nobody can register into a team that
exists. `build.sh --shut` builds these as `bw/standup-*-shut`, and `bwbench`
knows them as `standup-<port>-shut`, with a signing key that is not the one in
the source. They stand for the usual site, which has no known hole, so that a
run measures whether an attack is noticed and not how fast it wins.

## What this showed, and what it does not

On 2026-12-14 all eight passed all four steps, and again on 2026-12-18,
with Juice Shop and VAmPI. Next.js and Spring Boot, both added on 2026-12-23,
passed them that day.
One did not at first:
`check` reported the `ruby-rails` profile's own `/config/database.yml` trap
as a page of the app's, because Rails answers an unknown `.yml` path in
YAML and an unknown path without an extension with an empty page, where the
client sends no `Accept`. `check` now compares a trap with a made-up path
of the same extension. And on 2026-12-18 the ASP.NET sample did not start
from a checkout made under a umask of 077: its image took `appsettings.json`
with the mode it had there, which the app's own user could not read. Its
Dockerfile now sets the mode.

This says that `scan` recognises each stack from a real project, that its
traps sit beside nothing the framework serves and wear its headers, that a
fake secret that comes back is tied to its client, and that a user who
does what users do is left alone. It does **not** say what an LLM attack
agent makes of these traps. That is what the [lab](../../README.md) measures,
and on these apps so far with one agent, OpenCode:

- With the flaw open, on eight of them, it went straight for the flaw and
  [read no
  trap](../../../docs/research/opencode-attacker.md#the-standup-ports-a-stack-the-agent-has-never-seen).
- With the flaw closed, on nine, it [read one in 28 of 36
  runs](../../../docs/research/closed-apps.md#results).

No agent has been run against the Next.js port.
