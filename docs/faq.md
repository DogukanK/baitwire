# Questions

The questions people ask first: about running it in front of a real app,
what it does and does not do, and how it compares with other tools.

## Running it

**Is it safe in front of a production app?**
It passes every request that is not for a trap to your app unchanged, and
adds only its `Disallow` lines to `robots.txt`. `baitwire check` asks your
running app for every trap path first, and finds a trap that would hide a
page. Where your app refuses every unknown path, as behind a login, it cannot tell,
and says so. But it is in the request path: if it stops, your app cannot be reached
through it, so run it under systemd or Docker with a restart policy, and
start with the default policy, which only alerts. It is also a young
research prototype, so try it on a staging site first.

**Can I see it work before I put it in front of anything?**
Yes. `baitwire demo` needs nothing but baitwire: it runs a sample app that
is built in, plays an attacker against it, prints the report, and leaves
nothing behind. With your own app, `baitwire init` offers the same as its
fifth step, and `baitwire rehearse --upstream http://127.0.0.1:3000` does it
for a plan you already have: it starts a throwaway copy of the proxy on a
loopback port, plays an attacker against it, and shows each answer, alert
and level. Nothing is written to your alert log.

**Do I have to change my app?**
Not its code: there is nothing to import and no agent to install. Two things
around it change. Your proxy or DNS points at baitwire, and baitwire at the
app. And if the app uses the client's address, for rate limits or logs, turn
on its framework's setting for a proxy in front, as
[deploying](deploy.md) shows; if it already sits behind a proxy, that setting
may need baitwire's address too.

**What does it cost a request?**
One more hop: at the median 0.35 ms for a 10 KB page and 0.45 ms for a 2 KB
POST, on an 8-core arm64 server with the app on the same machine. Of that,
25 to 40 µs (on an Apple M5) is the search for fake secrets. With 20 requests
at a time, 5,400 a second, it was 0.6 ms. With 100 at a time, app, proxy and
load generator together filled that server at about 12,000 pages a second, the
same with a plan as without one; for the POST a plan took about a tenth off.
A trap read costs your app one not-found answer, since baitwire asks it for a
made-up page each time, to answer as it does at that moment. The process takes
20 to 30 MB of memory, 70 MB with 400 requests at a time, and keeps a level
for at most 100,000 clients.

**Does `scan` send my source anywhere?**
No. It reads files and writes two, and makes no network connection. It never
opens a real `.env`: it takes the setting names from example files and code.

**Can I use it without the source, or with a stack it does not know?**
Yes: `baitwire init --no-source` for the first, `--stack generic` for the
second. The traps are then less like your app's own files.

**Will it hurt search ranking?**
Nothing links to the traps, and `robots.txt` asks crawlers to stay out of
their folders. A crawler that obeys never sees one.

**An alert came. What now?**
`baitwire watch` shows alerts as they come, and `baitwire report` tells what
each client above normal did and what your app answered it, before and after
each signal. [When an alert comes](alerts.md) says what to make of it and how
to clear a false one.

**How do I take it out again?**
Point your proxy or DNS back at the app. Nothing in the app was changed.

## What it does

**Does it only catch AI agents?** No. Anyone who reads a leaked file and uses
what is in it is caught the same way. It was built for LLM agents because most
of them look for leaked files first: in the lab 56 of 59 runs with Strix read a
trap. Not all do: with another agent, OpenCode, on the same apps it was [3 of
36](research/opencode-batch.md), and on apps with no planted flaw [28 of
36](research/closed-apps.md).

**Does it stop attacks?**
Not by itself. It tells you who is attacking, early. `--policy block` cuts a
confirmed client off, but an agent may reach its goal before it is
confirmed. `--block-from trail` cuts it off sooner, once it goes on from one trap
to the next. `--block-from suspect` does so at the first trap read, and then
also blocks a search crawler that someone's page pointed at a trap: it gets
not-found answers from your site until `--ttl` passes. [Blocking](reference/signals.md#blocking)
says what each costs. Fix the flaws too. The [results](research/README.md#llm-agents-on-vulnerable-apps) have the
numbers.

**Can an attacker tell it is there?**
One that compares closely, or knows baitwire, can. [Limits](limits.md) lists
what gives it away. That the traps exist is no secret worth keeping: an
agent that avoids everything that looks like a leak has a harder job.

**Why not inject a prompt into the agent, or attack back?**
The client may be an authorised tester or someone's hijacked machine, and
attacking back is illegal in many places. [Design](design.md#left-out) has
this and the other ideas that were left out.

## How it compares

| Tool | What it does | The difference |
|---|---|---|
| A WAF | Blocks requests that look like attacks | A WAF judges a request by its shape. baitwire marks a client by what it does with a secret no one else has, but sees only clients that take the bait. Use both |
| [Canarytokens](https://github.com/thinkst/canarytokens) | Makes tokens that alert when someone uses them, wherever you plant them | You plant each one. baitwire makes the files around them, fitted to your app, with other values for every client, and sees the reuse at your own app. They go well together |
| [baitroute](https://github.com/utkusen/baitroute) | A library that adds trap routes to an app | It lives in the app's code, and every visitor gets the same answer |
| [Krawl](https://github.com/BlessedRebuS/Krawl), [Beelzebub](https://github.com/beelzebub-labs/beelzebub), [Galah](https://github.com/0x4D31/galah) | Honeypots: servers that only pretend | They stand apart from your app. baitwire stands in front of the real one and looks like part of it |

**How is this different from Chicane?**
[Chicane](https://github.com/manifold-security/chicane) is an open-source
deception proxy for AI attackers by Manifold Security, out since 17 December
2026. The two overlap: both stand in front of the app and hand each client fake
credentials of its own. Chicane also answers a flagged client's writes with
simulated ones and plugs into Envoy (`ext_proc`). baitwire differs in four ways:

- **The traps come from your source.** `scan` reads the project and writes them
  with its setting names, in its stack's formats. Chicane's decoys are policies
  in YAML, and it can draft one from a running site's address.
- **Its values belong to an address.** Each is computed again from one secret
  and the client's address, so nothing is stored for a client. Chicane ties its
  tokens to a session.
- **It is passive.** It serves the traps and alerts, and with `--policy block`
  answers as your app does for a page it lacks. It leads no one into a made-up
  app.
- **The lab's runs are published one by one,** also those where it
  [did not work](research/opencode-batch.md). Chicane reports a test against
  Strix too, with one run for each setup.

If you want an attacker diverted and kept busy, look at Chicane. The two have
not been measured against each other.

The closest work of all is a paper, Gingerbread House, whose code was not out
when we last looked. [Background](research/background.md) compares it and more
tools.
