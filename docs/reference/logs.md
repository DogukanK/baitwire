# Logs and messages

Every line baitwire writes and every message it sends, field by field.

## Alert log

One JSON object per line:

```json
{"v":1,"id":"9d1c0e55a7b2","ts":"2026-12-07T11:20:29.580186008Z","client":"10.91.0.78","client_key_type":"ip","signal":"secret_reuse",
 "from":"suspect","level":"confirmed","method":"GET","path":"/users/v1/internal/export","ids":["4c74d59ba483"]}
```

| Field | Meaning |
|---|---|
| `v` | The version of the alert log's lines, `1`: see [Log versions](#log-versions). The first field of every line, of the two kinds below too |
| `id` | This alert's own name, twelve hex digits: the same in the log and in what a `json` webhook is sent, so the two can be matched and a line sent twice told. Not to be taken for `ids`, which name fake secrets |
| `ts` | UTC time |
| `client` | The client: an IPv4 address, or an IPv6 /64 such as `2001:db8:1:2::/64`, see [Client identity](clients.md#client-identity) |
| `client_key_type` | Always `ip`: many users can share one |
| `signal` | `trap_hit`, `secret_reuse`, `masked_secret` (with `--detect-masked`), `foreign_secret`, `stale_secret`, `trap_unlocked`, `body_unsearched` (a body was not searched whole, and it was small or its client is above normal or had used up its share), `trail` (it [went on from one trap to the next](signals.md#the-trail)), or `released` (through the admin listener) |
| `evidence` | What the alert rests on, in words that say how much it weighs: `trap_read` (a hint: scanners read traps too), `trail_followed` (strong: a request for the locked trap, whose path only another trap names), `second_trap` (more than a hint: a trap that holds secrets, read after one of another kind), `secret_reused` (proof: a value made for this client alone came back), `masked_secret` (the same, known by its ends), `foreign_secret` (a hint: a value made for another client), `stale_secret` (a hint: a value made for this client too long ago) or `lock_opened` (proof: the locked trap opened with the client's own token). `trap_hit` is `trap_read` or `trail_followed`, and `trail` is `trail_followed` or `second_trap`; each other signal has one kind. Absent for `released`, and on lines written before this field: read those by their `signal` |
| `from`, `level` | The client's level before and after this event |
| `decoy` | The trap's id, for `trap_hit`, `trap_unlocked` and `trail` |
| `method`, `path` | The request. The path is cut at 1 KiB, and a fake secret in it is written as its id in brackets, `/x/[4c74d59ba483]/y`, with a `~` after the id of a masked one. Absent for `released` |
| `addr` | The exact address the request came from. `client` is that of an IPv4 client, and the /64 of an IPv6 one. This field, `ua` and `host` are absent for `released`, which no request made |
| `ua` | The request's `User-Agent`, cut at 256 bytes. Here and in `host` a fake secret is written as its id in brackets, as in `path` |
| `host` | The `Host` the request named, cut the same way: which of your sites it was sent to, or the bare address, as a scanner sends. It is the client's word |
| `instance` | Which `serve` wrote the line: `--instance`, or the machine's host name without it |
| `made_for` | On a `foreign_secret`, whose secrets they were: a list of the clients they were made for, each with its `client`, the trap's `decoy` and `path`, and `ts`, when it last read one there. The latest reader is first, and at most eight are named. It comes from memory alone: absent for a secret that was read before `serve` last started, or longer ago than `--ttl`; past 50,000 secrets the oldest are forgotten |
| `mask_forms` | On a `masked_secret`, how the secret was masked, as `first-6-last-4 dots`: how many characters stood before and after the mask, and what it was made of, `dots`, `ellipsis` or `asterisks`. More than one if a request held several. See [A masked secret](signals.md#a-masked-secret) |
| `ids` | For `trap_hit`, the fake secrets handed out, or meant to be: not if the app [refused the request](commands.md#what-a-trap-takes-from-the-app-each-time). For `secret_reuse`, `masked_secret`, `foreign_secret` and `stale_secret`, those that came back. These are ids, never values, and at most 64 to a line. The id of a hex secret is its first 12 characters |
| `more_ids` | How many more came back than `ids` lists, when over 64: secrets read from many addresses and sent back at once |
| `skipped` | How many alerts like this one were left out since the last one written, see below |
| `body_unsearched` | `true` where the request's body was not searched, or not in every way, since the [search budget](commands.md#what-searching-costs) was used up: it may hold more fake secrets than `ids` names. An alert for a secret in the URL or headers is written before the body is read, and does not say. Absent otherwise |
| `no_renew` | `true` on a line whose signal says nothing of the client itself, as a trap read that a page of another site may have sent, written for a client above normal. Its level is as before and `--ttl` counts on from its signal before. Absent otherwise |
| `trail`, `steps` | `trail` is `true` on every line of a client that is [on the trail](signals.md#the-trail). `steps` are the kinds of trap it had read when the line was written, two at most, without the one a `trap_hit` line itself tells, as `["/.env","/.git"]`. `--keep-levels` reads both back. Absent otherwise |
| `not_blocked` | Why `serve` lets this client through where the policy blocks one at this `level`: `unlisted_proxy`, its address looks like that of [a proxy that is not named](clients.md#a-proxy-that-is-not-named), or `observe_only`, [`--observe-only`](signals.md#addresses-that-are-never-blocked) names it. The second is on every line of such a client above normal, also where the policy blocks nobody. Absent otherwise |
| `unlisted_proxy` | The exact address of [a proxy that is not named](clients.md#a-proxy-that-is-not-named) and that blocking leaves alone, or would with another policy or at a higher level. `--keep-levels` reads it back. Absent otherwise |
| `since`, `served`, `writes`, `redirected` | Only on the line that raises a suspect client to `confirmed`: when its first alert was, how many of its requests the app has answered since then, how many of those were write requests the app accepted (any method but `GET`, `HEAD`, `OPTIONS` and `TRACE`, answered 2xx), and how many were write requests it answered with a redirect (3xx, but not 304). A redirect is counted apart because a login page gives one to a request it turned away. These tell what the app answered, not what changed: that is in the app's own audit log. A webhook message and `watch` say them as how far the client got; [`report`](commands.md#report) has the requests themselves and counts them by the same rule |
| `sensor` | `true` on every line of a `serve` that runs with `--sensor`: it saw the client's requests for the trap paths alone, so `served`, `writes` and `redirected` say nothing of what the client asked of the app |
| `tap` | `true` where the alert rests on a copy of a request, which the edge sent to [`--tap`](../deploy.md#a-tap-copies-of-the-other-requests): the request itself went straight to the app. Absent otherwise |
| `replayed` | `true` where the request carried the mark that `serve` had put on another request of the same client's, still open at the app, which must have shown it: see [the edge secret](../deploy.md#an-edge-with-no-address-of-its-own-the-edge-secret). Behind an edge that names a loop's requests by the client's address, it may be a loop. Absent otherwise |
| `copied` | Beside `since`, from a `serve` with `--tap`: how many copies of the client's requests it has seen since the first alert, the one that confirmed it included if that was a copy. Absent if none |

**Repeats are counted, not written.** An agent that sends its fake token with every path of a word list would write tens of thousands of lines that say the same. Alerts are alike when the client, signal, level and trap are the same and none names a secret the others had not, however it mixes them; the first 64 secrets count as new, and a line lists its new ones first. The first 20 alike are written, then one a minute, whose `skipped` says how many were left out before it. If none follows, the last count is not written. A line that changes a client's level is always written, and so is anything new: another trap, another secret, another client. The path is not compared, so for every path a client asked for, read the access log.

**Personal data.** This log holds addresses, paths, `User-Agent`s and hosts, and a `foreign_secret` line names a second client. A `json` webhook is sent all of it, line by line, and a chat message has the client's address, the path and, for a `foreign_secret`, the other client's: give such an address only to a service that may hold them. What [`report --export`](commands.md#handing-an-incident-on) writes has none of `addr`, `host` and `instance`, and any other client as its network.

An id in `ids` ties a returning secret to the trap answer that handed it out. If the alert log cannot be written, the line goes to the process log instead: see [When a log cannot be written](#when-a-log-cannot-be-written).

**A message the webhook did not take** is written down too, as a line that is no alert and has no client:

```json
{"v":1,"ts":"2026-12-07T11:20:31.102Z","signal":"not_delivered","alert":"9d1c0e55a7b2","reason":"it answered 404 Not Found","skipped":3}
```

`alert` is the `id` of the alert the message told, absent for a digest and for a message that counted several confirmations, whose `reason` says how many and of which network; `reason` is what the webhook answered, or why it was not reached, without its path or query, and for mail the server's reply, which may name the addresses. A message that confirmed a client always gets its line. The others get one a minute at most, since a webhook that is down loses every alert of a flood: `skipped` counts those lost before it, since the last such line, that have none of their own. So the lines and their `skipped` add up to every message lost, a minute after the last at the latest. When `serve` stops, it sends what still waits for the webhook, the confirmations first, for up to 5 s; what is left then gets its lines too, with the reason `serve stopped before it took the message`. `watch` shows these lines, and `report` says how many messages they stand for. [`baitwire webhook --resend`](commands.md#webhook) sends again what `serve` still holds.

## Webhook messages

With `--webhook`, the alerts also go to an address of yours, best effort. What is sent depends on `--webhook-format`:

| Format | The address | What is sent |
|---|---|---|
| `json` | any `http(s)` URL | The alert line as it is, `application/json`, every line |
| `slack` | a Slack incoming webhook; Mattermost and Rocket.Chat take the same, and Discord at its webhook URL plus `/slack` | `{"text": …}` |
| `discord` | a Discord webhook | `{"content": …}`, which mentions no one |
| `telegram` | `https://api.telegram.org/botTOKEN/sendMessage?chat_id=ID`, with `&message_thread_id=N` for a topic | A message from your bot to that chat, with no link preview |
| `ntfy` | a topic, `https://ntfy.sh/TOPIC` or on a server of your own; a token goes in the URL as `?auth=` | The text, with a title; priority `urgent` for a confirmation, `low` for a digest |
| `email` | `smtp://USER:PASSWORD@HOST:587/?from=ADDRESS&to=ADDRESS`, or `smtps://` for TLS from the start (port 465); `to` may be given more than once | One mail per message. Over `smtp://` the connection turns to TLS where the server offers it, and a password is sent only over TLS or to this machine |

Every format but `json` is a message for a person:

```text
baitwire: `10.91.0.78` (now confirmed, was suspect) sent back a fake secret it was given: `GET /users/v1/internal/export`. Proof: that value was made for this client alone. Since its first alert, 1m12s ago, the app answered 43 of its requests, 2 of them write requests it accepted. It is still served: baitwire only alerts until serve runs with --policy block. baitwire report tells what it did.
```

On a line that raises the client's level, or puts it on the trail, the message says after its first sentence what the line's `evidence` is worth, as `watch` does under such a line: `A hint: scanners and crawlers ask for such paths too.` for a trap read, `Proof: that value was made for this client alone.` for a fake secret sent back. The sentences after that are only on the message that confirms a client: how far it got since its first alert (the line's `since`, `served`, `writes` and `redirected`), and what becomes of it, which with `--policy block` reads `It is blocked from now on.`, or says why it is not. The method and path are what the client sent, so a message writes them percent-encoded, as a URL carries them, past letters, digits and `-._~$+,/:;=`, and cuts them at 200 bytes: a client cannot mention anyone, add a link or a line, or end the code they sit in. A Discord message also allows no mentions. The alert log keeps them whole.

After the sentence on the evidence, a `foreign_secret` says whose the value was, where `serve` still knows, and a `masked_secret` how it was masked:

```text
baitwire: `198.51.100.7` (now suspect, was normal) sent back a fake secret given to another client: `GET /api/orders`. A hint: that value was made for another client, so the two share it, or someone was sent a link. The value was made for `203.0.113.24`, which read `/.env` 40 s before; sent by `198.51.100.7`.
```

A message goes for a line that changes a client's level or releases it, and otherwise for the first of each signal from a client in an hour; and not faster than one every 3 s (confirmations aside), so a service's rate limit keeps room for confirmations. A line that was dropped or failed does not count as told: the client's next one like it goes. `json` is sent every line.

**A flood of confirmations.** Each needs a client of its own, but an IPv6 /48 holds 65,536 of those, and a chat takes some twenty messages a minute. So the first ten confirmations in ten minutes get a message each, as ever. After them only a network not heard of in that time does, for ten more: a /24 of IPv4, a /48 of IPv6. The other confirmations are gathered for a minute and sent as one message for each network, which counts them:

```text
baitwire: 212 more clients of `2001:db8:7::/48` were confirmed from 14:02:10 to 14:03:10 UTC, folded into this one message: `2001:db8:7:a::/64`, `2001:db8:7:b::/64`, `2001:db8:7:c::/64`, `2001:db8:7:d::/64`, `2001:db8:7:e::/64` and 207 more. They are blocked from now on. The alert log has a line for each, and baitwire report tells what they did.
```

Eight networks are gathered apart at once, and those of more go in one message together. Only messages fold, and `json` does not: a program is sent every line. When `serve` stops, what is gathered is sent at once.

**Fewer messages.** On a public address scanners read `/.env` all day, and each is a `suspect` message. `--webhook-level confirmed` sends the line that confirms a client, that client's later lines (in a chat format at most one an hour for each signal), and its release. `--webhook-digest 24h` then sends one message a day with the rest:

```text
baitwire, the last 24h: 5,812 requests, 37 alerts. 14 clients read a trap and did no more (suspect). Confirmed: `203.0.113.24`. Most read: `/.env` (9), `/.git/config` (4), `/backup/` (2).
```

It counts from when `serve` started or last sent one, names at most five confirmed clients and five traps, and is sent whatever the level: a channel that hears only of confirmations is as silent for weeks as one whose proxy has stopped. If messages did not arrive in that time, an earlier digest among them, it ends with how many: `3 messages did not reach this address in that time; the alert log has every alert, and baitwire webhook --resend sends again what serve still holds.` As `json` it is a line with `"signal":"digest"` and the fields `period_seconds`, `requests`, `alerts`, `suspect`, `confirmed`, `confirmed_clients`, `traps` and `not_delivered`; it is not written to the alert log.

Whatever the format:
- a 5 s timeout per POST; for a mail, 5 s to connect and then 20 s for the rest;
- a queue of 256 alerts, and lines are dropped from the webhook, never from the log, when the queue is full;
- a line that raises a client to `confirmed` waits in a queue of 64 of its own and is sent before the others, so a flood of trap reads cannot crowd it out. A confirmed client's later lines wait with the rest;
- such a line, or the message that counts several, is sent again, up to twice, when the endpoint answers 429 or 5xx or not at all, after the seconds its `Retry-After` asks (at most 30). Other lines are sent once;
- a redirect is not followed and is logged as a failure: give the address the endpoint answers at;
- an error in reaching the endpoint is logged without its URL, since the URL is a secret;
- a line that was not delivered, after its tries or because the queue was full, is noted in the [alert log](#alert-log) and held to be sent again: [`baitwire webhook`](commands.md#webhook).

[`init`](commands.md#init) asks for the address, sends a first message to show that it works, and keeps it in a file beside the plan. Later, `baitwire webhook --test` sends one at any time, from the `serve` that runs: `baitwire: a test message, sent by its operator. Alerts arrive here.`

## Access log

One JSON object per request, traps included:

```json
{"v":1,"ts":"...","client":"10.91.0.78","method":"GET","path":"/.env","query":"","status":200,"bytes":214,"dur_ms":3,"ua":"curl/8.23.0"}
```

`v` is the version of the access log's lines, `1`: see [Log versions](#log-versions).

`path` is the request's path, with `*` for a fake secret in it and for what stands in the client's place in the export endpoint's address: `/api/internal/tenants/*/export`.

`query` holds the names of the query's parameters and `*` for each value: `/reset?token=k3x9&next=/home` is logged as `token=*&next=*`. A query carries reset tokens, signed URLs and session ids, and this log goes to standard output, and from there to whoever collects logs. A parameter with nothing after its name is written as `*` whole, since it may be the token itself: `/reset?k3x9`, and a base64 token, whose padding reads as a name with an empty value (`dG9rZW4=`). `--log-query-values` writes the query as it was sent. The path is always written whole, so a token in a path (`/reset/k3x9`) is logged.

The method, path, query and `ua` keep at most their first KiB each, so a long request writes a short line.

An answer cut off midway, because the app's body ended before its `Content-Length` or the client went away, still gets its line, with `"aborted":true` and the `bytes` sent before it stopped.

Every line of a `serve` that runs with `--sensor` has `"sensor":true`: such a log holds the requests for the trap paths alone, and [`report`](commands.md#report) says so of what it tells from it.

With [`--tap`](../deploy.md#a-tap-copies-of-the-other-requests) it also has a line for each copy of a request that went straight to the app, with `"tap":true`. `serve` did not answer that request and does not know what the app did, so its `status` and `bytes` are 0, and `dur_ms` is the time the copy took. A count of answers must leave these lines out.

With [`--edge-secret`](commands.md#serve) a line may have `"loop":true`: `serve` had passed that request on to the app itself, and it came back through the edge. It was cut with the app's not-found answer and raised no alert. `client` is the address the edge gave, as a rule the app's or `serve`'s own, and `report` leaves the line out.

A request for the app from a client above normal has two more fields: `"level"`, the client's level when `serve` passed the request on or refused it, `suspect` or `confirmed`; and `"blocked":true` where it was refused, and the answer is `serve`'s copy of the app's not-found answer. One from a client [on the trail](signals.md#the-trail) has `"trail":true` too. So what [blocking](signals.md#blocking) refused, and what it would have refused had it been on, is in the log itself, whatever status the not-found answer has. A request a trap answered has neither field, nor has `robots.txt`: blocking does not touch those.

## When a log cannot be written

A log that fails never fails a request: the client gets its answer. `serve` tries again with each next line, so once the disk has room the log goes on by itself, with no restart. The two logs differ in what becomes of a line:

| | Alert log | Access log |
|---|---|---|
| Written | before the request goes on, since it is the record | from a queue of 4 MiB, some ten thousand usual lines, that no request waits for |
| A write fails, as on a full disk | the alert goes to the process log, whole, with the error | the line is lost and counted; the process log says so at most once in ten seconds |
| Nothing takes the lines, as when whoever reads standard output has stopped | a request that raises an alert waits until something does | lines wait in the queue; when it is full, new ones are dropped and counted |

**A torn line.** A disk that fills up can take the start of a line and no more. The next line then starts on a line of its own, so one piece that is no JSON is all that is left behind, and no other line is joined to it. A reader should pass over a line it cannot parse, as `report`, `watch` and `serve --keep-levels` do. At start `serve` also ends a last line that a killed process left torn in either log.

With `--alert-log -` in a place where the reader may stop, a client that raises alerts can hold its requests open: give the alert log a file there.

Both logs' errors and drops are in the [health](admin.md#what-health-says) and the [metrics](admin.md#metrics). When `serve` stops, it writes what is queued for the access log, for up to 2 s, and says in the process log how many lines were left.

## Log versions

Every line of the alert log and of the access log starts with `v`, the version of that log's lines, and so does what a `json` webhook is sent, which is the alert log's line. Each log counts its own; both are at `1`. `v` is a whole number. What reads the logs for you, a shipper, a SIEM's parser, a script, can hold to this:

- **A field may be added under the same number**, and so may a value of `signal` or of `evidence`. A reader passes over a field it does not know, and takes an alert with a signal it does not know as an alert all the same: its `from` and `level` say what it did to the client, whatever it was. Fields such as `skipped` or `aborted` are absent when they have nothing to say, under any number.
- **The number rises** when a field goes, gets another name, or comes to mean or hold something else: another unit, another type, or another meaning for a value it already had.
- **A line with no `v`** was written before there was one. It is a line of version 1.
- **A reader should not guess at a higher number than it knows.** baitwire's own do not: `report` passes such lines over and says how many, also in what `--export` writes; `watch` does not show or count them, says how many a file held when it opened it, and says once when one comes later; and `serve --keep-levels` takes no level from one and says at start how many alerts it left out, since a block read wrongly is worse than one said to be missing. An alert is held to the alert log's number and a request to the access log's, also where one file holds both: an alert is a line with a `signal`. That happens after a step back to an older baitwire; read those lines with the one that wrote them.

A change of version is in the [changelog](../../CHANGELOG.md), with what changed. The lines of version 1 are held by a test for each log, which reads them as they are written: it fails when a field is gone, has another name or another JSON type, or is left out when empty where it was not before. It cannot see a field that keeps its name and type and comes to mean something else: that is for whoever makes the change to see.

[deploy/shipping](../../deploy/shipping/README.md) holds a Vector configuration that reads both logs, checks `v`, and sends them to Elasticsearch or OpenSearch, with the index template they need there.
