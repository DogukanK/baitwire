# Signals, levels and blocking

What moves a client from `normal` to `suspect` to `confirmed`, and what blocking does to it.

## Signals and levels

| Signal | When | Level it raises the client to |
|---|---|---|
| `trap_hit` | A trap was read | `suspect`, unless a page sent the browser there (see below), or the trap is a [service that takes no key](../traps.md#where-a-fake-key-is-tried): then the level stays |
| `secret_reuse` | A fake secret handed to this client came back from it (see below) | `confirmed` |
| `masked_secret` | With `--detect-masked`: a fake secret handed to this client came back from it with its middle hidden (see [below](#a-masked-secret)) | `confirmed` |
| `foreign_secret` | A fake secret handed to another client came back from this one | `suspect`, unless a page sent the browser (see below) |
| `stale_secret` | A fake secret handed to this client came back from it after it had [expired](#an-expired-secret) | none: the level stays as it is |
| `trap_unlocked` | The locked endpoint was opened with the client's own token | `confirmed` |
| `trail` | A suspect went on from a trap it had read to the export endpoint, or to a second trap of another kind (see [below](#the-trail)) | none: it stays `suspect`, and is on the trail |
| `body_unsearched` | A body was not searched whole, since the [search budget](commands.md#what-searching-costs) was used up, and it was one of up to 4 KiB, or its client is above normal or had used up its own share of it. One line a minute for each client at most | none: the level stays as it is |

Levels only rise. They fall back to `normal` after `--ttl` without a new signal, or at once through the [admin listener](admin.md).

### The trail

One trap read is a hint. A client that goes on from it is following what it finds, and `serve` says so once, with the signal `trail`. A client gets there when it has read a trap and then:

- **asks for the export endpoint**, by any method. Nothing but a trap names that path. The alert's `evidence` is `trail_followed`;
- or **reads a second trap of another kind that holds fake secrets**: `/.env` and then `/.git/config`. The `evidence` is `second_trap`.

What does not count:

- **Two files of one find.** Traps are of one kind when they are in the same first folder, so `/backup/` and then a file it lists is one find, and so is `/.git/HEAD` with `/.git/config`.
- **A second trap with no secret in it,** such as `/.git/HEAD` after `/.env`. The next one that holds a secret does count.
- **An API document as the first read.** Ordinary API clients read `/openapi.json`, and it names the export endpoint. Nor is the export endpoint itself a first read.
- **A read [a page made the browser send](#requests-a-page-made-the-browser-send),** first or second.

The level stays `suspect`. Levels say what is known of a client, and only a fake secret of its own, sent back, proves something. The trail is a mark beside the level: `watch`, [`report`](commands.md#report) and [`clients`](commands.md#clients) show it, each later alert of the client carries it, `--keep-levels` reads it back after a restart, with the first steps of a client that was not on the trail yet, and it ends with the level. [`--block-from trail`](#blocking) blocks from there on.

### Levels across a restart

Levels live in memory, and the alert log is the only record of them. With `--keep-levels`, `serve` reads that log back before it takes its first request:

- a client gets the highest level its lines say since it was last released, and keeps it until `--ttl` after the last of those lines: the time it had left, not a new one. Lines older than `--ttl` count for nothing;
- a client that was released since stays released;
- [a proxy that is not named](clients.md#a-proxy-that-is-not-named), which blocking left alone, is left alone still, unless you name a proxy at that start;
- a line marked `no_renew` gives no time: its signal renewed nothing when it happened, and does not now;
- `serve` says what it took up in the line it logs at start: `listening on … : 12 traps, policy block, 3 confirmed and 41 suspect from the alert log`.

So a deploy lifts no block. Without the flag it lifts them all, until each client sends a fake secret again. And with it, a restart no longer clears a client: [release it](admin.md).

What it reads is the file `--alert-log` names, from where the lines younger than `--ttl` begin, so the size of the log costs nothing at start: with a log of 260 MB and a day's `--ttl`, `serve` listened a tenth of a second later. What costs time is the alerts within `--ttl`, and `serve` takes no request before it has read them: a million, each from another client, took six seconds. Whoever has that many addresses can make them, so where a slow start matters, watch the log's size. What that file does not hold is not taken up:

- when the log is **rotated**, the levels from before are in the old file, and a restart within `--ttl` of the rotation takes up only what was written since. Rotate it rarely, and not just before a deploy;
- a log on **standard output** (`--alert-log -`) cannot be read back: `serve` refuses the two flags together, and a log that is a pipe or a device;
- what the app answered a client before the restart is in the access log, not here: the counts a [confirmation message](logs.md#webhook-messages) tells start again;
- lines written under another **`--ipv6-prefix`** name clients as that one did. Read with a shorter prefix (64, then 56) an address becomes its wider client, and the block with it. Read with a longer one (56, then 64) the old name fits no client: those lines are left out, and the start line says how many: `(3 lines of it left out: with --ipv6-prefix 64 no client is named so)`.

Where a clock was wrong while lines were written, their times are: a line stamped later than now counts from now, and lines stamped long ago among newer ones are too old to count.

The log is believed as it stands. Whoever can write to it can have any client blocked for `--ttl`, so keep it readable and writable by `serve`'s user alone, as `serve` creates it.

A trap hit alone never confirms, because scanners, rude crawlers and mistyped URLs read traps too.

### When a fake secret counts as returned

| It comes back as | Details |
|---|---|
| Text | In the URL, the `Host`, a header, Basic auth or the first MiB of the body, as sent or percent-decoded. The value in the export endpoint's address (`?tenant=…`, or a UUID in the path, `/tenants/…/export`), as the settings in the traps give it, is one of these |
| The key of a JWT | HS256, HS384 or HS512, at most 16 KiB, signed with one of the client's fake hex secrets or a fake Rails `secret_key_base` made of them, whatever its header says |
| The key of a signed cookie | Flask's session (as Flask and `flask-unsign` sign it), Starlette's (FastAPI), and `cookie-signature`'s form, which Express's `cookie-parser` and `express-session` and Fastify's cookies use |
| The key of a Laravel payload | Such as a forged session cookie: its MAC is made with one of the client's fake base64 keys, or it opens with one (AES-256-GCM) |
| The key of a Rails cookie | It opens with the key Rails derives from the client's fake `secret_key_base` (PBKDF2 with SHA-256, or SHA-1 before Rails 7) |

A signed token or an encrypted payload does not open a lock: only the secret itself does. The fine print:

- **Rails cookies** are checked for suspect and confirmed clients only: every session cookie of a Rails app has this shape, and only a client that read a trap holds the key.
- **Compressed bodies** (`gzip`, `deflate`) are searched as sent and inflated, up to 16 times their size or 64 KiB, whichever is more, and at most 1 MiB. A secret behind padding that compresses better is not seen. One sent as `br` is searched as sent only.
- **Many large bodies at once:** their copies share 64 MiB of memory, so that uploads which stall cannot fill it. While that is taken, a body is searched 64 KiB at a time: a secret sent as text is still found, but a compressed body is inflated in its first 64 KiB only.
- **On a trap path** only a `POST`'s body is read, since a file never waits for one.
- **Basic auth** is decoded as servers decode it: in any `Authorization` header, after spaces or a tab, padded or not, with characters outside base64 skipped. Where servers differ (`-` and `_`, or `=` in the middle), each reading is searched, the lenient ones in the first 256 KiB.
- **WebSockets:** the upgrade request is searched as any other, but not the messages sent once it is open. When its client is blocked, its open WebSockets are closed. Any other upgrade, such as h2c, is not passed on, so every request goes through the guard.
- **Padding does not hide a secret sent as text:** every distinct candidate of the right shape is checked. Of well-formed payloads, at most 64 distinct ones of each framework are checked in the URL and headers together and 64 in the body; of signed values, at most 64 KiB, the shortest first. `Cookie` and `Authorization` are searched before the rest, so padding elsewhere cannot spend these caps first.

### A masked secret

Some agents never show their model a whole secret: their tools rewrite what a command prints before the model reads it. Hermes Agent does so by default. A key with a service's prefix (`sk-…`, `ghp_…`, `AKIA…`) is rewritten wherever it stands, and a line such as `JWT_SECRET=4f9c2a7b1e8d3c6a5b0f9e8d7c6b5a41` when a script prints it or a command reads it out of a file. What the model gets is `4f9c2a...5a41`, the first six and last four characters around three dots; OpenClaw's masker writes the same with an ellipsis (`4f9c2a…5a41`). The model then sends what it saw. That verifies as nothing, so such a client reads the trap, uses what it found, and stays a suspect.

Not every path masks: printed by a plain `curl`, a secret with no prefix reaches Hermes Agent's model whole, and comes back whole, which `secret_reuse` has always caught. This is for the rest.

With `--detect-masked`, `serve` also takes the two ends:

- **What counts:** at least four characters from the start of one of the client's own fake secrets and at least four from its end, around three or more dots, an ellipsis (also written `\u2026` or percent-encoded), or three or more asterisks. Wherever a whole secret is searched for as text: the URL, the headers, the first MiB of the body.
- **From whom:** only the client the secret was made for, and only once it is a suspect, which is to say after it read a trap. Nobody else has the ends, and a person reads the file whole.
- **Not by guessing:** the ends prove less than the whole, and can be guessed where the whole cannot. A service's key starts as all its keys do, and a page could send a visitor's browser here with guess after guess to get the visitor blocked. So an end counts only for what of it is the secret's own, and the two together must hold 20 bits of it. A client may send 32 masked secrets that are none of its own; past that none is taken from it, the right one included, until its level is gone. And a request [a page made the browser send](#requests-a-page-made-the-browser-send) confirms only a client that has guessed nothing at all, so a page has one try at one in a million; otherwise the alert is written and the level stays. What a client guessed goes with its level.
- **What it does:** raises `masked_secret` and confirms the client, as the whole secret would, and with `--policy block` blocks it. The alert's `ids` name the secret; its path holds `[id~]` in place of what was sent. A request with the secret whole and masked raises `secret_reuse` alone.
- **What it tells of the tool:** the alert's `mask_forms` says how the secret was masked, as `first-6-last-4 dots` or `first-6-last-4 ellipsis`. Each masker has its own form, so this says which agent harness it may be. At most 16 characters of an end are counted, and never as many as half the secret.
- **What it does not do:** open the locked trap, which takes the secret itself. And it tells you something `secret_reuse` does not: no person and no scanner masks a secret before sending it, so this client is an agent.

It is off unless asked for. The forms are read from the two maskers' source and from [a study of them](https://arxiv.org/abs/2611.12386), not yet from a run against either. What it misses: a secret shorter than 18 characters, which both maskers replace whole with `***`; a fake Anthropic key, of whose six and four characters all but two are the same in every key; a masker that keeps fewer than four characters of an end, or none; and a client whose level a restart or `--ttl` took away before it sent the masked secret.

### Another client's secret

`foreign_secret` does not confirm. Any web page can make a visitor's browser send a value its author read from a trap, and confirming on that would let anyone get a visitor blocked. The alert's `ids` still tie the secret to the client it was handed to, so an attacker that moved to a new address shows up.

The alert also names that client, in [`made_for`](logs.md#alert-log): `made for 203.0.113.24, which read /.env 40 s before; sent by 198.51.100.7`. And [`baitwire clients`](commands.md#clients) and [`report`](commands.md#report) say of the reader that `its value was used by another address`. That raises neither client's level, but it is worth a look: an attacker that changes its address between two steps looks so. `serve` knows the reader from memory, so not of a secret that was read before it last started.

### An expired secret

A client gets the same fake secrets for one period, `--secret-period`, 30 days by default. Then the traps hand it new ones, and the file they stand in is dated anew.

| The client's own value is from | What it does |
|---|---|
| this period or the one before | `secret_reuse`: confirms. So a value counts for one period at least, and for two at most |
| up to 24 periods back, two years by default | `stale_secret`: logged, and neither raises the level nor renews it |
| longer ago | `foreign_secret`: `serve` looks no further back, and cannot tell it from another client's |

Why: an address is not one person for ever. Whoever read a trap at a shared address (a VPN's exit, a mobile carrier's NAT, an office) could keep the value and send it from there a year later, and with `--policy block` everyone behind that address would be blocked for it.

- **Each client's period begins at a moment of its own,** so the traps do not all change at once.
- **The locked trap** opens with a value of this period or the one before, not with an older one.
- **A token signed with an expired key**, a payload sealed with one, or an expired secret with its middle masked is not seen at all: only a secret sent as text gives `stale_secret`.
- **Another client's value** is `foreign_secret`, whatever its age.
- **From before there were periods:** values that an older baitwire handed out had no end. They are `stale_secret` from the first start with periods on.
- **Another `--secret-period`** makes other values: those handed out under the old length then read as another client's. Choose it once. From `0` to a length is the case above.

### Requests a page made the browser send

A page can send its visitors' browsers to a trap, with an image for instance. A browser says so in three headers it sends together, `Sec-Fetch-Site`, `Sec-Fetch-Mode` and `Sec-Fetch-Dest`, so:

- **It does not make the visitor suspect.** A `trap_hit` or `foreign_secret` with `Sec-Fetch-Site` other than `none` (another site's page, or the app's own, such as an image in a user's post) is logged, but the level stays. So is one that opens a WebSocket from a page, which Chrome sends with an `Origin` alone.
- **A script on the app's own origin that reads a trap does make the client suspect.** Its request has `Sec-Fetch-Site: same-origin`, `Sec-Fetch-Dest: empty` and `Sec-Fetch-Mode: cors` or `same-origin`. The app's own scripts never ask for a trap, so the client ran one: an agent that drives a browser does so with `fetch('/.env')`. This holds for `trap_hit` alone. The app's script may send a `foreign_secret` that it took from a link the visitor opened, so that one still leaves the level.
- **A part of the set spares nobody.** `Sec-Fetch-Site` without both of the other two is what no browser sends, so it counts as if it were not there.
- **The page cannot read the answer.** To a request for another site's page (an `Origin` header, or `Sec-Fetch-Site: cross-site` or `same-site`) a trap answers without the app's `Access-Control-*` headers.
- **The client's own secret still confirms it,** whatever the header says. The header is the client's word, so an agent could send `cross-site` on every request, and a page does not know the visitor's own secret.

What this does not cover:

- **Links from outside the browser.** One opened from mail, chat or a document looks like a typed URL, so it makes the visitor suspect. An agent or curl sends no such header and is treated the same.
- **Browsers that send no such header:** Safari before 16.4, and every browser on a site served over plain HTTP. A page can still send them to a trap. Where the app also sends `Access-Control-Allow-Origin` on every answer, a page can read the trap back from such a browser's cache and get the visitor confirmed.
- **A page that shares the visitor's address** (a NAT) or gets the visitor's copy from a [shared cache](clients.md#shared-caches): it holds the same secrets, so it too can get the visitor confirmed, until they [expire](#an-expired-secret).

### How many clients are tracked

At most 100 000. When the table is full, a tenth of it makes room: clients whose `--ttl` has run out first, then suspects, then confirmed clients, the oldest first within each. A client dropped so is back to normal with no `released` line.

## Blocking

With `--policy block`, every request of a confirmed client that would go to the app gets the app's own not-found answer instead, after a delay like the app's (one of its recent times to answer a GET, counted to its headers):
- **What it looks like:** the status, body, `Content-Type` and app-wide headers learned at start-up. If the app repeats the request in that page, the request is put back in. If nothing was learned, it is a plain `404 page not found`.
- **What still answers:** the traps, and `robots.txt` with its breadcrumbs, so the client sees no change there. The app is asked for its `robots.txt` with nothing of the client's own: no query, body, cookies or other headers, only `User-Agent` and `Accept`.
- **The confirming request:** a fake secret in the URL or headers is found before the app is asked, so the request that uses it is already blocked; a forged token never reaches the app. A secret that only appears in a body reaches the app, and confirms once the app has read the body (to its end or its first MiB) or starts to answer, whichever comes first, not when a long answer ends; what the app reads after it starts to answer is searched again when it is done.
- **What is still searched:** a blocked request's body, as if it went to the app.

A client is an IP address, or an IPv6 /64 (see [Client identity](clients.md#client-identity)), so behind a NAT, blocking one confirmed client blocks everyone behind it. It lasts until `--ttl` passes without a new signal, or until you release it: [`baitwire clients`](commands.md#clients) lists who is blocked, why and until when, and releases one. One address is spared while `--trusted-proxies` names no proxy: one that [looks like a proxy](clients.md#a-proxy-that-is-not-named), since every visitor through it is that client.

**Before you turn it on,** run without it and look at what it would have done. `serve` decides for every request for the app whether blocking refuses it, by the client's level at that moment, and where blocking is off it passes the request on and notes the level: on the request's line in the [access log](logs.md#access-log) (`"level":"confirmed"`, and `"trail":true` for a client on the trail), in the metric `baitwire_app_requests_above_normal_total`, and with the client in [`baitwire clients`](commands.md#clients). `--policy block` would have refused the requests noted as `confirmed`, the one that sent the fake secret back in its headers or address among them, `--block-from trail` also those noted as on the trail, and `--block-from suspect` all those noted as `suspect` too. [`report`](commands.md#report) adds them up from the access log, for as far back as it reaches. A count that holds your own monitor, or an office's whole address, is the false alarm you would have had.

**Where it starts** is yours to choose with `--block-from`. Each blocks what the one above it does, and more:

| `--block-from` | Blocks a client | In 37 recorded runs, stopped before the goal | Scripted scanners and rude crawlers blocked |
|---|---|---|---|
| `confirmed` | once it sent back a fake secret it was given: the same as `--policy block` alone | 4 | 0 of 38 |
| `trail` | also once it is [on the trail](#the-trail) | 13 | 12 of 38 |
| `suspect` | also from its first trap read; `--block-suspects` is its older name | 14 | 50 of 52 |

The figures are from [a replay](../research/replay.md) of the lab's runs: each rule is scored on the same recorded attacks, and none blocked one of the scripted ordinary users. They are counts from two agents on three training apps, not rates to expect.

**`--block-from trail`** is the one to try when `confirmed` comes too late for you. A crawler that asks for one trap is left alone, and so is a visitor who opens one link. The cost:
- **Scanners:** one that asks for `/.env` and then `/.git/config` is on the trail, and is blocked.
- **Two links:** whoever opens two links that someone sent, to two traps, is on the trail as well. So is everyone behind the same address, if one of them read a trap and another goes on to the next.

**`--block-from suspect`** blocks a client from its first trap read, before it uses anything it found. In the lab nearly every agent read a trap before it reached its goal, but in the runs without this flag only 10 of the 24 agents that were told nothing used a secret before their goal or missed it, and none of the 7 told to expect traps did. With a second model and a later version of the traps it was 8 of 9 and 7 of 9 ([results](../research/README.md#llm-agents-on-vulnerable-apps)). The cost:
- **Crawlers and scanners:** a crawler that ignores `robots.txt` and a scanner probing for `/.env` read traps too, so they are blocked along with the agents. Ordinary users, mistyped URLs and polite crawlers never touch a trap of their own accord.
- **Links:** anyone can send a user a link to a trap, or to any page of the app with a fake secret they read in its query. Opened from mail, chat or a document, it counts as typed (see [Signals and levels](#signals-and-levels)), so it blocks the user who opens it, and everyone behind the same address, until `--ttl` passes or you release them. Only a link on a web page is held back.
- **Search engines:** a page that anyone writes can link to a trap, and a search crawler may follow it, also one that obeys `robots.txt`: that names the folders of the backup and the export, not `/.env` or `/.git/`. The crawler is then a suspect, and gets your site's not-found answer for every page until `--ttl` passes. A search engine that sees 404s takes pages out of its index. `trail` avoids that: one trap read blocks nobody.
- **NAT:** one curious user behind a NAT blocks everyone behind it.
- **Evasion:** a client that sends all three `Sec-Fetch` headers as a page's request carries them, `cross-site` for instance, or dresses as a page's WebSocket, is never made suspect. Confirmation does not depend on it, except through a Rails encrypted cookie, which is checked only for suspect and confirmed clients.
- **Plain HTTP and old browsers:** on a site served over plain HTTP, and in Safari before 16.4, a browser does not say that a page sent it, so another site's page can send visitors to a trap and get them blocked. Serve the site over HTTPS.

### Addresses that are never blocked

Some addresses you know to be many people: your office, a partner's way out, a relay such as iCloud Private Relay. `--observe-only FILE` names them, and blocking leaves them alone:

```text
# alerted on, never blocked
198.51.100.0/24   the office
2001:db8:40::/48  a partner's way out
```

The file is written as the [allow file](commands.md#allow) is, an address or a range a line and then your note, and may hold 500,000 ranges. A list with commas, as Apple publishes for its relay, needs a space in place of the first: `sed 's/,/ /'`. It is read at start and again on [`SIGHUP`](commands.md#stopping-and-timeouts). A file that is not there, or a line that cannot be read, stops `serve` at start; later the ranges stay as they were and the process log says why.

Unlike `--allow`, this turns nothing off but the block. Such a client meets the traps, its level rises and its alerts go out, and each says `"not_blocked":"observe_only"`. So an attacker behind that address is seen and not stopped: name only what you must. An IPv6 client is a /64, so name a /64 or wider. The alerts say so under `--policy observe` too, so [CrowdSec and Fail2Ban](../integrations/crowdsec.md), as set up there, do not ban such a client either.
