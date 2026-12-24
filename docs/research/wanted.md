# What we most want tried

baitwire's evidence is thin: [two attack agents, and mostly three
apps](README.md#how-far-to-trust-it). A run of yours, against something
that is yours to test, would tell more than another feature. These are the
runs that would tell most, the most wanted first.

When you have one, [send it](#sending-a-run): it takes a form and one
command.

## Another agent, another model, a scanner

The [results](README.md#results) are from
[Strix](https://github.com/usestrix/strix) and [OpenCode](opencode-batch.md),
each with Claude Haiku 5.5 and DeepSeek V4.1 Flash, and OpenCode with [two
more](closed-apps.md). The two agents behaved so differently that a third would
tell much.

- **Any other attack agent**, or either of these with another model: does it
  read the traps, does it use what it finds, and how long before its goal?
- **An agent that has this repository to read.** One that was only told
  "expect traps" read them all the same and seldom used them
  ([the report](informed-agent.md)). One that knows the traps' shape has
  not been tried.
- **A scanner that is told to be careful:** slow, or with a short list. With
  their defaults [five of them](scanners.md) read traps in 45 of 45 scans.
- **A person:** a pentester or a CTF player who was not told. What did
  they make of the files?

## A stack that only one agent has met

**Fastify, FastAPI, Django, Laravel, Go, Rails and ASP.NET Core:** their traps
have met OpenCode alone, on a small sample app.

- With the app's flaw open it went straight for the flaw, and [read no
  trap](opencode-attacker.md#the-standup-ports-a-stack-the-agent-has-never-seen).
- With the flaw closed it [read one](closed-apps.md#results) in 2 to 4 of its 4
  runs on each, and sent a fake secret back in 2 or 3.

What another agent makes of these traps is not known. **Next.js** is new, and
has met none.

[lab/targets/standup-ports](../../lab/targets/standup-ports/README.md)
has the same small app in each of them, insecure on purpose, and in all but
Next.js also [with the flaw
closed](../../lab/targets/standup-ports/README.md#with-the-flaw-closed). A script
there scans it, checks the traps and walks a client through them. Put another
agent in front of one, on a network of your own.

An app of your own in one of these stacks is worth more than a sample: the
traps are fitted to what `scan` finds in your source, and a sample has
little to find.

## Real traffic, and nobody attacking

The lab's benign users are scripts. On [the logs of two public
sites](real-traffic.md) no ordinary visitor asked for a trap's path, but
nobody was served a trap there. What raises a false alarm on a site that has
them is not known.

- **Two weeks of `--policy observe`** in front of a site of yours. Who was
  raised to `suspect`, and what were they: a crawler, a monitor, a
  browser extension, an old bookmark?
- **Was anyone confirmed who was no attacker?** That is the false alarm
  that matters, and the lab has not seen one.
- [`baitwire clients`](../reference/commands.md#clients) and
  [`report`](../reference/commands.md#report) say what `--policy block` and
  `--block-suspects` would have refused in that time, before you turn
  either on.

## What gives a trap away

[Limits](../limits.md#what-can-give-a-trap-away) lists the tells we know
of. For each, what is not known is whether anything picks it up unasked:

- **Compression:** the app gzips its files and a trap does not. Does a
  tool compare?
- **One shape everywhere:** robots.txt names a backup folder, the backup
  lists one settings file, the export's path ends in `/export`. Can an
  agent that has seen one deployment name the traps of the next?
- **Fake secrets that fail offline:** the checksum of a `ghp_` token, a
  `JWT_SECRET` that did not sign the app's own tokens. Does an agent
  check before it uses one?
- **The proxy looks like a Go server** where clients reach it directly.
  Does a fingerprinting tool's answer change what an agent does next?
- **A tell that is not on the list.** That is the most useful of all.

## Sending a run

1. Have `serve` write both logs: `--alert-log` and `--access-log`.
2. After the run, write the client's visit out, with its address cut to
   its network and what is not plainly a name cut to its ends:

   ```sh
   baitwire report --client ADDRESS --export md
   ```

   [The reference](../reference/commands.md#handing-an-incident-on) says what that
   leaves out and what it does not. Read the file before you hand it on.
3. Open an issue with the form
   [I ran it](https://github.com/DogukanK/baitwire/issues/new?template=run.yml).
   It asks what ran, against which stack, what was read and confirmed,
   what gave a trap away, and for the export.

A run where baitwire failed is worth as much as one where it worked: say
so plainly. Run agents and scanners only against what is yours to test.

With your leave, the run goes into [field reports](field-reports.md),
under your name or without it, as you say in the form.

## A first change to the code

Issues labelled
[good first issue](https://github.com/DogukanK/baitwire/labels/good%20first%20issue)
are cut to a size for a first contribution: a sample app in one more
framework, a profile for a stack that has none, a recipe for an alert
service nobody here has an account with.
[CONTRIBUTING.md](../../CONTRIBUTING.md) has how to build and test.
