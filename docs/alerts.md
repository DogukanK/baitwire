# When an alert comes

What an alert tells you, what to look at next, and how to clear a false one.
The exact rules behind each signal are in the
[reference](reference/signals.md#signals-and-levels).

The page uses three names for the [traps](traps.md): the **settings files**
that hold fake secrets (`/.env` and a config file), the **backup folder** that
lists one of them, and the **export endpoint**, a locked API path the settings
point to. In the logs a trap is a `decoy`, named by its id in the plan.

To see alerts as they come, in a terminal beside `serve`:

```sh
baitwire watch
```

```text
time UTC  client           level                 what it did
23:29:16  203.0.113.24     normal -> suspect     read the trap /.git/config
23:29:29  203.0.113.24     suspect -> confirmed  sent back a fake secret made for it alone, on GET /api/internal/export
```

Where `serve` logs to standard output, pipe it in: `docker logs -f --tail 0
baitwire 2>/dev/null | baitwire watch --alert-log -`.

`baitwire watch --live` shows the same on a full screen: the clients, confirmed
ones first, and what each did
([how](reference/commands.md#the-live-screen)).

## Being told when you are not looking

Nobody keeps a terminal open on a server. Give `serve` an address and it
sends the alerts there too: `baitwire init` asks for it, sends a first
message to show that it arrives, and writes the flags below into the script
it leaves. By hand:

```sh
echo 'https://hooks.slack.com/services/T000/B000/XXXX' > baitwire-webhook
chmod 600 baitwire-webhook
baitwire serve ... --webhook @baitwire-webhook --webhook-level confirmed --webhook-digest 24h
```

The address is a secret, since whoever has it can post there: keep it in a
file that only `serve` reads, out of git, and name the file after an `@`.

| To | The address | How to get it |
|---|---|---|
| Slack | `https://hooks.slack.com/services/...` | Create an app at api.slack.com/apps, turn on Incoming Webhooks, add one to a channel |
| Discord | `https://discord.com/api/webhooks/...` | Channel settings, Integrations, Webhooks, New Webhook, Copy Webhook URL |
| Telegram | `https://api.telegram.org/botTOKEN/sendMessage?chat_id=ID` | Make a bot with @BotFather for the token. Write to the bot once, then open `https://api.telegram.org/botTOKEN/getUpdates`: `chat.id` in it is the ID |
| A phone, by ntfy | `https://ntfy.sh/TOPIC` | Pick a long topic name nobody would guess and subscribe to it in the ntfy app. A confirmation arrives with priority `urgent` |
| Email | `smtp://USER:PASSWORD@HOST:587/?from=ADDRESS&to=ADDRESS` | Your mail provider's SMTP settings; `smtps://` and port 465 where it wants TLS from the start |
| Your own code | any `https://` URL | It gets each alert line as JSON; add `--webhook-format slack` for Mattermost or Rocket.Chat, `ntfy` for an ntfy server of your own |

What arrives when a client is confirmed says who, what it did, how far it
got, and what becomes of it:

```text
baitwire: `203.0.113.24` (now confirmed, was suspect) sent back a fake secret it was given: `GET /api/internal/export`. Proof: that value was made for this client alone. Since its first alert, 1m12s ago, the app answered 43 of its requests, 2 of them write requests it accepted. It is still served: baitwire only alerts until serve runs with --policy block. baitwire report tells what it did.
```

**How much to be told.** On a public address scanners ask for `/.env` all
day, and each of them is a `suspect` alert that needs nothing from you.
`--webhook-level confirmed` sends the message above, and after it only
what that client does next, at most once an hour for each signal, and its
release. `--webhook-digest 24h` adds one a day that counts the rest:

```text
baitwire, the last 24h: 5,812 requests, 37 alerts. 14 clients read a trap and did no more (suspect). Confirmed: `203.0.113.24`. Most read: `/.env` (9), `/.git/config` (4), `/backup/` (2).
```

**When very many are confirmed at once,** as from an attacker with a whole
IPv6 network, the first ten in ten minutes come one by one. After that the
messages of one network are gathered into one a minute that counts them, and
a network not heard of yet still gets a message of its own. The alert log
has a line for each. [How it folds](reference/logs.md#webhook-messages).

The daily message is also how you know the proxy is still up: a channel
that only hears of confirmed clients is silent for weeks either way.
Without `--webhook-level`, every client that reads a trap makes a message
too, once an hour at most. The alert log always has every line; what each
format sends, and how a message that fails is tried again, is in the
[reference](reference/logs.md#webhook-messages).

**Knowing that they arrive.** An address that worked in March can be dead
in June: the channel was archived, the token rotated. `serve` notes a
message the webhook did not take in the alert log, under the alert's `id`:
each one that confirmed a client, and the others at most once a minute, in
a line that counts those it left out. The next digest says how many there
were. With the admin listener on
(`--admin 127.0.0.1:9091`):

```sh
baitwire webhook            # how the deliveries went, and how many alerts are held
baitwire webhook --test     # one message now: does it arrive?
baitwire webhook --resend   # the alerts that did not, once more
```

[`baitwire health`](reference/commands.md#health) ends with 1 while the last message
was not delivered, so a cron job or a monitor can tell you before an
attacker does.

## What the signals mean

| Signal | What the client did | What to do |
|---|---|---|
| `trap_hit` | Asked for a trap. `ids` are the fake secrets it was given, if that trap holds any | Nothing for one or two: scanners ask every site for `/.env` all day. Look closer when a client [follows the trail](#a-suspect-that-follows-the-trail) |
| `secret_reuse` | Sent back a fake secret that only it was given | [Look now](#a-confirmed-client). This hardly happens by accident |
| `masked_secret` | Sent back a fake secret of its own with the middle hidden, as `4f9c2a...5a41` (only with [`--detect-masked`](reference/signals.md#a-masked-secret)) | The same, and you know one thing more: its tools hide secrets from its model, so it is an agent, not a person or a scanner. `mask_forms` says how it was masked, which differs from one agent tool to another |
| `trap_unlocked` | Opened the locked export endpoint with its fake token | The same |
| `trail` | Read a trap, and went on from it to the export endpoint or to a second trap of another kind that holds secrets. It stays a suspect | [Look at it](#a-suspect-that-follows-the-trail): this is what an agent does, and some scanners |
| `foreign_secret` | Sent a fake secret that another client was given | [Find the other client](#a-secret-from-another-client). Often one attacker with two addresses |
| `stale_secret` | Sent back a fake secret its address was given [more than a period ago](reference/signals.md#an-expired-secret) | Nothing at once: whoever kept it may be someone else than read it. Look at what else the client does |
| `body_unsearched` | Sent a body that was not searched whole, since the [search budget](reference/commands.md#what-searching-costs) was used up: by this client itself, or by others while it was above normal or sent a small body. The body went to the app and may hold a fake secret nobody saw | Look in the access log for what else it sent. Many large uploads of its own can do this; a flood just before one more request is worth a closer look |
| `released` | Nothing: you released it through the admin listener | |

These do not weigh the same, and each line says so in its `evidence`: a
trap read is `trap_read`, a hint; a request for the locked trap is
`trail_followed`, strong, since only another trap names that path; a fake
secret sent back is `secret_reused`, proof. `watch` and the messages say
it in a sentence under the line that changes a client's level, so "read a
trap" and "sent back a fake secret" do not look alike in a channel.

```mermaid
flowchart LR
    accTitle: How strong each signal is
    accDescr: A trap read is only a hint, since scanners do it all day. Following the trail is strong, since only a trap names that path. A fake secret sent back is proof, since the client acted on what it read.
    R["<b>trap_read</b><br/>a hint<br/><i>scanners do this all day</i>"] --> T["<b>trail_followed</b><br/>strong<br/><i>only a trap names that path</i>"]
    T --> S["<b>secret_reused</b><br/>proof<br/><i>it acted on what it read</i>"]
    class S hot
```

`level` is what baitwire now thinks of the client, and `from` is what it
thought before. To be paged once per client, page on lines where `level` is
`confirmed` and `from` is not:

```sh
jq -c 'select(.level == "confirmed" and .from != "confirmed")' alerts.jsonl
```

## A confirmed client

baitwire tells you that someone is attacking, not whether they got in. In
the lab an agent often reached its goal within minutes of its first trap, so
look at what else it did:

1. **See what it did.** In the folder with the logs:

   ```sh
   baitwire report
   ```

   ```text
   203.0.113.24  confirmed
     23:28:07  first request: GET /
     23:29:16  read the trap /.git/config
               normal -> suspect
     23:29:16  then 7 more trap reads, over 4 s
               at /.git/HEAD /.env /openapi.json /.git/config
     23:29:29  sent back a fake secret made for it alone, 12 s after it was given
               on GET /api/internal/export
               suspect -> confirmed

     What the app answered it, traps left out (170 requests in all, 17 of them for traps, over 2 min 33 s):
       before any signal  17 requests, 23:28:07 to 23:29:16
             1  POST   /api/login  200
             1  GET    /api/teams/engineering/day/*  200
                and refused 1 with 400, 2 with 401, 5 with 404
       as a suspect       16 requests, 23:29:16 to 23:29:20
             2  GET    /robots.txt  200
                and refused 14 with 404
       once confirmed     120 requests, 23:30:16 to 23:30:40
           118  GET    /api/teams/*/day/*  200
                and refused 2 with 401
   ```

   This one is from a lab run, shortened: an agent that found a broken access
   check before it touched a trap, and used it on real data only after it was
   confirmed. The last stretch is what `--policy block` would have refused.
   Logins, admin routes, other users' ids in a path, and the write requests
   `report` marks as accepted by the app are the lines to read first. It
   marks a request of any method but `GET`, `HEAD`, `OPTIONS` and `TRACE`
   that the app answered 2xx, and
   apart from those the ones it answered with a redirect, which a login page
   also gives a request it turned away. Either way it shows the answer, not
   what changed: check those requests in your app's own audit log.
   [`report`](reference/commands.md#report) names its flags. It reads the two files
   `serve` writes, `alerts.jsonl` and `access.jsonl`. Where the logs go to
   standard output instead, as under [Docker](deploy.md#with-docker) and
   [systemd](deploy.md#with-systemd), pipe that in:

   ```sh
   docker logs baitwire 2>/dev/null | baitwire report --alert-log - --access-log -
   ```

   The same with `jq`, where baitwire is not at hand:

   ```sh
   jq -r --slurpfile plan baitwire-plan.json '
     [$plan[0].decoys[].path] as $traps
     | select(.client == "203.0.113.24" and .status < 400)
     | select(.path | IN($traps[]) | not)
     | "\(.ts) \(.method) \(.path) \(.status)"' access.jsonl
   ```

   An IPv6 client is a /64 in the alerts and a full address in the access
   log: `report` joins them, and in `jq` use
   `(.client | startswith("2001:db8:1:2:"))`.
   To show it to others, see [Share what happened](#share-what-happened).

2. **Stop it, if it is not yours.** Block the address in your firewall or in
   the proxy in front (`deny 203.0.113.24;` in nginx), which works at once.
   Behind a NAT that cuts off everyone there. `--policy block` cuts off the
   clients confirmed from then on. Turning it on takes a restart: add
   `--keep-levels` with it, and `serve` reads from the alert log who was
   confirmed, so this client is blocked from the first request. An address
   that many of your users share, as an office's, can be
   [alerted on and never blocked](reference/signals.md#addresses-that-are-never-blocked). Without
   that flag a restart forgets every level, and the client is blocked only
   once it sends a fake secret again.
3. **Check whether it is yours.** A penetration tester, a bug-bounty hunter
   or your own scanner does the same. Let such an address through with
   [`baitwire allow`](#clearing-a-false-alarm), which also releases the
   client.
4. **Fix what it found.** The traps hold nothing real, so there is no secret
   of yours to rotate because of them. Rotate real ones if the first step
   shows that it reached them.

## A suspect that follows the trail

A scanner asks for `/.env` and moves on. An agent reads the file and goes
where it points: to the backup folder, then to the export endpoint. The
settings in the traps give that endpoint's address with a value made for the
client (`?tenant=…`, or an id in the path), so going to it as written confirms the client. One that
drops the value, or takes the path from an API document, stays a suspect.
That path is in nothing but traps, so asking for it is the best sign short
of a used secret. Once a client that had read a trap asks for it, or reads a
second trap of another kind that holds secrets, one alert with the signal
`trail` says so, in `watch` and in your chat too. `baitwire report` lists the suspects with such a client
first; in `jq`, this lists the clients that did, with how often:

```sh
jq -r 'select(.signal == "trap_hit" and .decoy == "export") | .client' alerts.jsonl |
  sort | uniq -c
```

And this counts the different traps each client read, most first:

```sh
jq -r 'select(.signal == "trap_hit") | [.client, .decoy] | @tsv' alerts.jsonl |
  sort -u | cut -f1 | uniq -c | sort -rn
```

In the [lab](research/README.md#llm-agents-on-vulnerable-apps) 25 of 27 agents that read a trap went
there, and none of 42 scripted benign users did, which were repeats of the same
seven scripts per app. An API scanner that requests every path of an API
document can, since `/openapi.json` names the endpoint on some stacks.

Treat such a client as you would a confirmed one. `--block-from trail` blocks
it from there on, and `--block-from suspect` from the first trap read; read
[what each costs](reference/signals.md#blocking) first.

## A secret from another client

`foreign_secret` carries the ids of the secrets that came back. The trap
that handed one out is an earlier line with the same id:

```sh
jq -c 'select(.ids != null and (.ids | index("4c74d59ba483")))' alerts.jsonl
```

The first line names the client that read the trap. Where `serve` still
remembers it, the alert itself does so too, in `made_for`, and `watch`,
`report` and the message say it in words:

```text
the value was made for 203.0.113.24, which read /.env 40 s before; sent by 198.51.100.7
```

`baitwire clients` and `report` say of the first client that its value was
used by another address. Two addresses with the
same id are usually one attacker that moved, or two that share what they
find. It does not confirm the second client, because a web page or a message
can make anyone's browser send a secret its author read.

## Clearing a false alarm

This needs `serve` to be running with `--admin 127.0.0.1:9091`. The admin
listener has no password and answers anyone with an account on the machine,
so run `serve` with it on a machine that is yours alone, from the first day:
a restart to add it puts every client back to normal, the confirmed ones
too, unless `serve` runs with `--keep-levels`. Where other people have an
account, leave it off; there a restart is the way to clear a client, it
clears them all, and it clears none where `--keep-levels` is set: the alert
log still says who was confirmed. With it, on the same
machine:

```sh
baitwire clients                         # who is above normal, why, until when, and whether blocked
baitwire clients --release 203.0.113.24
```

The client is back to normal and, if it was blocked, reaches the app again.

If it will read traps again, as a scanner or an uptime check of yours
does, mark it once instead, where `serve` runs with `--allow-file`:

```sh
baitwire allow --add 203.0.113.24 --note "our nightly scanner"
```

That writes the client and your note to the allow file, has `serve` read
it, and releases the client. From then on it meets no trap and raises no
alert. `baitwire report` names the clients that look like one of these,
under "On a schedule": suspects that came back to one trap at a steady
pace and sent no write the app took. It cannot know whose they are. Let through only what you
know to be yours: an attacker on the list is one you no longer see.
Without `--allow-file`, the address goes into `--allow`, with a restart.

To hand an incident on, to a colleague or to the people who run the
client's network, write it out without what should not travel: whatever
in a path is not plainly a name cut to its ends, query strings gone, and
the address as its network.

```sh
baitwire report --client 203.0.113.24 --export md > incident.md
```

[What it leaves out, and what it does not](reference/commands.md#handing-an-incident-on).

If something benign was confirmed, please
[tell us](../CONTRIBUTING.md): it should not happen.

## Share what happened

The people who have to act on an attack were not at your terminal. This
writes the report as a page they can read in a minute:

```sh
baitwire report --html incident.html
```

It opens with the one line that matters, then shows each client as a
timeline: the traps it read, the fake secrets it sent back and how soon, what
your app answered it before and after, and what `--policy block` would have
refused. It is one file. It runs no script and loads nothing, and what the
attacker sent is shown as text, so it is safe to open and to attach.

It names addresses and paths. For someone outside your team, add `--redact`:
each client is then its network, and what may be a secret in a path is cut.
Read the page before you send it.
[What it holds](reference/commands.md#a-page-to-share).

## Keeping the logs

The alert log has ids, never the fake secrets' values, also where a client
put one in the path. The access log has paths as they were sent, and of a
query the names only: `?token=k3x9` is written `token=*`, so a reset token
or a signed URL's signature does not travel with the logs. A token your app
takes in the path is still there. `--log-query-values` keeps the values,
for a lab or an investigation: then treat that log as you treat the tokens.
Both logs hold IP addresses, paths and what each client called itself, and
the alert log the host it asked for. That is personal data in many places:
keep them as long as you need them for this and no longer. If you report
the address to its network's abuse contact, send the alert lines and the
access log lines of the same minutes, with their times in UTC. A
`foreign_secret` line names a second client: take that out first.
