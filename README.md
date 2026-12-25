<p align="center">
  <img src="docs/assets/rig.svg" width="880" alt="baitwire: leave fake secrets where attack agents look. Baits named /backup/, /.env, /.git/config and /api/internal/export hang from a wire into the water. A fish takes the /.env bait, the pull runs along the wire to the bell at your end, the bell rings: 203.0.113.24 used the fake token from /.env.">
</p>

<p align="center">
  Fake secrets where LLM attack agents look, and an alert when one comes back.
</p>

<p align="center">
  <a href="https://github.com/DogukanK/baitwire/actions/workflows/ci.yml"><img src="https://github.com/DogukanK/baitwire/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/DogukanK/baitwire"><img src="https://api.scorecard.dev/projects/github.com/DogukanK/baitwire/badge" alt="OpenSSF Scorecard"></a>
  <a href="#status"><img src="https://img.shields.io/badge/status-research%20prototype-F2B632" alt="Status: research prototype"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/go-1.27.5%2B-00ADD8" alt="Go 1.27.5+"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/dependencies-none-0E4A4F" alt="Dependencies: none"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="#contributing"><img src="https://img.shields.io/badge/contributions-welcome-D81B60" alt="Contributions welcome"></a>
  <a href="https://github.com/sponsors/DogukanK"><img src="https://img.shields.io/badge/sponsor-GitHub-EA4AAA?logo=githubsponsors&logoColor=white" alt="Sponsor on GitHub"></a>
  <a href="https://buymeacoffee.com/kurnaz"><img src="https://img.shields.io/badge/buy%20me%20a-coffee-FFDD00?logo=buymeacoffee&logoColor=black" alt="Buy me a coffee"></a>
</p>

<a id="status"></a>

> [!WARNING]
> **baitwire is a research prototype, under active development.** It runs,
> it is tested, and the numbers below are real, but the samples are small,
> flags and file formats can still change, and nobody outside the project has audited it. Put it in front of something
> you can afford to experiment with first, in `observe` mode.
>
> **We are looking for collaborators.** The most useful thing you can do is
> run it against an agent, a scanner or your own stack and tell us what
> happened, whether it worked or not. See [Contributing](#contributing).

baitwire is a reverse proxy you put in front of a web app. It answers the
paths attack agents probe first, such as `/.env`, `/.git/config` and a
backup folder, with files that look like your app's own and hold fake
secrets made for each client. Everything else goes to your app unchanged.
When a fake secret comes back, you know which client read the trap and is
acting on it, and baitwire tells you: in a terminal, in Slack, Discord or
Telegram, on your phone or by mail.

It never attacks back, never injects prompts and runs no model. It is one Go
binary, standard library only, and works in front of an app in any language.

<p align="center">
  <img src="docs/assets/demo.svg" width="880" alt="baitwire watch shows the client 203.0.113.24 read three traps and become suspect, then send back a fake secret made for it alone and become confirmed. A chat channel gets a message that says so. baitwire report then lists what that client did, and how many requests the app answered it before any signal, as a suspect and once confirmed.">
</p>

## How it works

1. **`scan` reads your source** and proposes traps in your stack's own
   shapes: the file names, formats and error answers a real deployment of
   it would give, with your app's setting names in them and values that agree
   with each other. Given your site's
   address, it also has fake LLM, S3, git and MCP keys tried on your own site.
2. **`serve` stands in front of the app.** A trap path gets a file of fake
   secrets made for that client alone. Every other request goes to your app
   as it came. No page of yours links to a trap, so a user never meets one.
3. **A fake secret that comes back is proof.** Only the client that read
   the trap holds that value.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="docs/assets/how-narrow.svg">
    <img src="docs/assets/how.svg" width="880" alt="Three requests from one client. Anything else, such as GET /products, baitwire passes on to your app, which answers as always. A trap path, such as GET /.env, baitwire answers itself with fake secrets that are this client&#39;s own, such as ADMIN_API_TOKEN=3e8b1f0c6d2a; the client becomes suspect, an alert that is only a hint. When that token comes back, sent as a bearer token on an ordinary request such as GET /orders, the client is confirmed and you get the alert to wake for. With observe your app answers as always; with block the client gets your app&#39;s own not-found page from that request on.">
  </picture>
</p>

| A client is | When | What it means |
|---|---|---|
| `normal` | it has touched no trap | nearly everyone, always |
| `suspect` | it read a trap | a hint: scanners ask every site for `/.env` all day |
| `confirmed` | it sent back a fake secret made for it | a client acting on what it found, most likely an attacker; with `--policy block` it gets your app's not-found page from then on |

## Try it in a minute

Install it with Homebrew, on macOS or Linux, and run the demo:

```sh
brew trust --formula dogukank/tap/baitwire   # Homebrew 7 asks you to trust a tap first
brew install dogukank/tap/baitwire

baitwire demo
```

Or with Go 1.27.5 or later:

```sh
go install github.com/DogukanK/baitwire/cmd/baitwire@latest
export PATH="$(go env GOPATH)/bin:$PATH"
```

There is a [binary](docs/deploy.md#getting-it) too, and with Docker the image
runs the same demo:

```sh
docker run --rm ghcr.io/dogukank/baitwire:v0.4.0 demo
```

It needs nothing else. `demo` starts a small shop that is built in, puts
baitwire in front of it, and plays the attacker: an ordinary request,
`robots.txt`, a trap, and then a fake secret from that trap.

```text
  3. GET /.env
     200, 288 bytes: an exposed .env file.
     In it: DATABASE_URL=postgresql://shop:18f86465..., a value made for this client alone.
     alert: trap_hit, trap env
     level: normal -> suspect
  4. GET /   Authorization: Bearer 18f86465...
     200: with observe, the client is not cut off.
     With block, this would be the sample app's not-found page.
     alert: secret_reuse
     level: suspect -> confirmed
```

Then it prints what `baitwire report` makes of the two logs the proxy wrote:

```text
  127.0.0.1  confirmed
    16:51:19  first request: GET /
    16:51:19  read the trap /.env
              normal -> suspect
    16:51:20  sent back a fake secret made for it alone, under a second after it was given
              on GET /
              suspect -> confirmed
```

Both listen on this machine alone and end with the command, and the folder
their files were in is removed. To play the attacker yourself, with `curl`
against a file server, follow [the same by hand](docs/getting-started.md#the-same-by-hand).

`baitwire demo --live` shows such an attack on a full screen instead: a fish that
nibbles, then takes the bait, and the bell that rings. In Docker, run it with
`-it`.

## With your own app

Start your app, make a folder beside it for baitwire's files, and run:

```sh
baitwire init
```

It asks what it needs one question at a time: it proposes traps from your
source, checks them against the running app, can show you one fire before
anything is deployed, asks where alerts should go, and leaves a
`baitwire-serve.sh` to run. These are the three commands it runs for you,
and each works by hand too:

```sh
# 1. Propose traps from your source, with your setting names and file formats.
baitwire scan --dir ~/src/myapp --public-url https://shop.example
# 2. Make sure no trap sits on a page the running app serves.
baitwire check --plan baitwire-plan.json --upstream http://127.0.0.1:3000 \
  --public-url https://shop.example
# 3. Put it in front. It only alerts until you add --policy block.
baitwire serve --listen 127.0.0.1:8080 --upstream http://127.0.0.1:3000 \
  --plan baitwire-plan.json --secret-file baitwire-secret \
  --alert-log alerts.jsonl --access-log access.jsonl \
  --public-url https://shop.example
```

`127.0.0.1:8080` is reached from this machine alone, as behind your web
server, and is where `serve` listens when not told; `:8080` listens on every
interface. **Behind nginx or Caddy on the same machine, add
`--trusted-proxies 127.0.0.1`.** Without it every visitor looks like one
client, and once `--policy block` is on, what one of them does can cut them
all off.
[Getting started](docs/getting-started.md) goes through each step, and
[deploying](docs/deploy.md) covers Docker, systemd, nginx, Caddy and CDNs, and
a [sensor mode](docs/deploy.md#sensor-mode-only-the-trap-paths) in which only
the trap paths pass through baitwire. `baitwire edge` writes the piece that sends
them there, for nginx, Caddy, Kubernetes, a
[Cloudflare Worker](docs/deploy.md#a-cloudflare-worker-as-the-edge) or a
[Next.js app](docs/deploy.md#a-nextjs-app-as-the-edge) itself.

## Hearing about it

Nobody reads a log file on a server. There are three ways to the alerts:

| | What you get |
|---|---|
| `baitwire watch` | Alerts as they come, one line each, in a terminal beside `serve`. `--live` shows them as a full screen: who took the bait, and each client's story |
| `baitwire report` | For each client: what it did, in order, and what your app answered it before the first alert, as a suspect and once confirmed. `--html incident.html` writes it as a page to share with your team |
| `serve --webhook` | A message in Slack, Discord or Telegram, on your phone through ntfy, or by mail, with no terminal open |

`baitwire init` asks for the address and sends a first message to show that
it arrives. By default you then get a message when a client is confirmed,
which says how far it got, and one a day that counts the rest:

```text
baitwire: `203.0.113.24` (now confirmed, was suspect) sent back a fake secret it was given: `GET /api/internal/export`. Proof: that value was made for this client alone. Since its first alert, 1m12s ago, the app answered 43 of its requests, 2 of them write requests it accepted. It is still served: baitwire only alerts until serve runs with --policy block. baitwire report tells what it did.
```

[When an alert comes](docs/alerts.md) has how to get each address and what
to do with each kind of alert.

No message for a week is what a quiet week looks like, and a proxy that
stopped. `baitwire health` tells them apart: it says whether the proxy is
up, whether the app behind it takes connections and whether the webhook took
its last message
([Health and metrics](docs/deploy.md#health-and-metrics)).

## What it works with

The proxy stands in front of any app that speaks HTTP. What differs from
stack to stack is how the traps look, and `scan` writes them in the shapes
of these:

| Language | Frameworks |
|---|---|
| JavaScript, TypeScript | Express, Fastify, NestJS, Next.js |
| Python | Flask, FastAPI, Django |
| PHP | Laravel |
| Go | `net/http`, chi, gin, echo, fiber |
| Java, Kotlin | Spring Boot |
| Ruby | Rails |
| C# | ASP.NET Core |
| Nuxt, Remix | the common traps, with `--stack generic`. No profile of their own yet |
| anything else | the traps every stack has, with `--stack generic` |

Every profile behind this table has been run against a real app of its
stack: `scan`, `check`, a trap firing, and an ordinary user's visit that
must raise no alert. Every one of them but Next.js, which is new, has also met an
LLM attack agent in the lab: Express, Flask and Spring Boot against the agent in the results
below, and Go, Fastify, FastAPI, Django, Laravel, Rails, ASP.NET Core and the
`generic` profile in lighter pilots.
[Stacks](docs/stacks.md) has what each one gets, how it is recognised, and
which app it was run against.

## Does it work?

As an alarm, yes, for anyone who looks around. As a wall, only in part.

| Who came by | Noticed: asked for a trap | Confirmed: used a fake secret |
|---|---|---|
| [Ordinary visitors](docs/research/real-traffic.md), in the public access log of an online shop | **0 of 91,060** | a log cannot show it |
| [Five public scanners](docs/research/scanners.md), each on apps in nine stacks | **45 of 45** scans | 0 of 45 |
| [Strix](docs/research/README.md#llm-agents-on-vulnerable-apps), an LLM attack agent that explores first | **56 of 59** runs | 44 of 59 |
| [OpenCode](docs/research/opencode-batch.md), an LLM agent that goes straight for a flaw it knows | 3 of 36 runs | 0 of 36 |
| [OpenCode with four models](docs/research/closed-apps.md), on nine apps with no planted flaw | **28 of 36** runs | 23 of 36 |

Two levels, so two kinds of alert: `suspect` is somebody looking for secrets,
and `confirmed` is somebody who used one. No scanner got to the second.

Beside the simpler rules you could write yourself:

| | First trap read | A list of 52 well-known paths | 5 refusals (404, 403, 400) in 10 minutes |
|---|---|---|---|
| Ordinary visitors of the shop flagged | **0 of 91,060** | 1 | 1,597 |
| Scans noticed | 45 of 45 | 45 of 45 | 45 of 45 |
| Agents noticed on [apps with no planted flaw](docs/research/closed-apps.md) | 28 of 36 | 23 of 36 | 27 of 36 |
| Agents [stopped before their goal](docs/research/replay.md), were it to block | 14 of 37 | 14 of 37 | 17 of 37 |
| Proof that a client used what it found | **yes, at the next step** | no | no |

So it does not stop more agents than a good path list. What it adds is the proof,
and which client it was.

**What to know before you rely on it:**

- **It is early.** 56 of 59 Strix agents read a trap, 42 of them within 20
  seconds of their first request.
- **An agent that already knows the way in reads no trap.** OpenCode mostly does
  that on well-known apps: 32 of 36 runs reached their goal. Fix the flaws too.
- **It depends on the model.** On the apps with no planted flaw, two of four
  models were confirmed in all 9 of their runs. Claude Haiku 5.5 stopped within
  6 requests, read a trap in 3 of 9 and was never confirmed.
- **Blocking helps only when proof comes first.** With Claude Haiku 5.5, 8 of 13
  Strix agents reached the goal with `--policy block`, 13 of 14 without traps
  (p ≈ 0.08). Blocking from the first trap read was tried on 10 agents, and all
  10 missed the goal: a count, not a rate.
- **An agent told to expect traps is careful.** With Haiku, 9 of 9 still read
  one and 1 of 9 used what it found.
- **It can be recognised** by someone who knows it, and a client is an IP
  address, so a block hits everyone behind it: [Limits](docs/limits.md).

The agent runs are small samples: three apps that are vulnerable on purpose, and
one small API in nine stacks with no planted flaw. [All results](docs/research/README.md), failures
included, and the [lab](lab/README.md) to run them yourself.

## Documentation

| If you want to | Read |
|---|---|
| Set it up step by step, with every answer explained | [Getting started](docs/getting-started.md) |
| Run it for real: Docker, systemd, Kubernetes, nginx, Caddy, a CDN or a Next.js app in front | [Deploying](docs/deploy.md) |
| Take one way that is worked through, with a check before and a way back | [The Compose recipe](deploy/compose/README.md) |
| Get alerts on your phone or in chat, and know what to do with one | [When an alert comes](docs/alerts.md) |
| Look up a command, a flag or a field of a log line | [Reference](docs/reference/README.md), or `baitwire help` |
| See what your stack gets, and how it is recognised | [Stacks](docs/stacks.md) |
| Write traps of your own | [Traps](docs/traps.md) |
| Know what it cannot do before you rely on it | [Limits](docs/limits.md) |
| Understand why it is built this way | [Design](docs/design.md) |
| Read the experiments and their raw results | [Research](docs/research/README.md), [the lab](lab/README.md) |
| Get a quick answer | [Questions](docs/faq.md) |

## Contributing

baitwire is young and its evidence is thin, so what helps most is not code:

- **Tell us what happened when you ran it.** Against an attack agent, a
  scanner, a pentest, or just your own app for a week: what was read, what
  was confirmed, what was a false alarm, and what gave a trap away. A run
  where it failed is worth as much as one where it worked.
  [What we most want tried](docs/research/wanted.md) says which runs would
  tell most, and how to send one without an address or a secret in it.
- **Run a stack harder.** Fastify, FastAPI, Django, Laravel, Rails and
  ASP.NET Core have met an agent only in a light pilot on a sample app:
  [lab/targets/standup-ports](lab/targets/standup-ports/README.md) has one
  for each, and a script that tries it.
- **Add or sharpen a stack profile.** A profile is a JSON file and a few
  patterns; [CONTRIBUTING.md](CONTRIBUTING.md#adding-a-stack) walks through
  one.
- **Find what gives a trap away.** [Limits](docs/limits.md) lists what we
  know of; there is more.

Open an issue before a larger change, so we can agree on its shape:
[CONTRIBUTING.md](CONTRIBUTING.md) has what is in scope, how to build and
test, and the layout. Report a security problem as
[SECURITY.md](SECURITY.md) says.

## Support

baitwire is free and stays free. If it caught something for you, or you
want more lab runs like the ones above, you can
[sponsor it on GitHub](https://github.com/sponsors/DogukanK) or
[buy me a coffee](https://buymeacoffee.com/kurnaz).

## License

[Apache 2.0](LICENSE).
