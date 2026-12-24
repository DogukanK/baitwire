# Limits

What baitwire misses, what can give it away, and what that means when you
run it. If you find one that is not here, please
[report it](../CONTRIBUTING.md); if it lets a client do harm, see
[SECURITY.md](../SECURITY.md).

## What it does not catch

- **An agent that reads no trap.** One that goes straight for a flaw in the
  app is never seen. In the lab that was 3 of 59 runs with Strix. With
  [OpenCode](research/opencode-batch.md) and the same Haiku model it was 33 of
  36. On [apps with no planted flaw](research/closed-apps.md) OpenCode read none
  in 8 of 36, 6 of them with that model: how much baitwire sees depends on the
  agent and its model.
- **An agent that uses nothing it read.** It stays a suspect and is not
  confirmed, so `--policy block` does not act on it. With one model, 8 of 9
  agents told to expect traps [did this](research/informed-agent.md), though
  all 8 went to the export endpoint. Since then its address holds a value made
  for the client, so that going there as written confirms it. With that change
  and [another model](research/second-model.md) it was 1 of 9.
  Watch the suspects too: [When an alert comes](alerts.md#a-suspect-that-follows-the-trail)
  shows how to pick out the ones that matter.
- **A key tried only at the real provider.** Given `--public-url`, the fake
  LLM, S3, git and MCP keys stand beside an address on your own site, and
  [a test there confirms](traps.md#where-a-fake-key-is-tried). An agent that
  passes the address by and asks `api.openai.com` or AWS's `sts` is not seen,
  and learns that the key is dead. So it is with the keys of other services,
  such as Stripe or SendGrid, whose clients take no address from a setting.
- **A fake secret in disguise.** One is recognised as served,
  percent-encoded, or as the key of a signed or encrypted token, however
  much comes before it in a body's first MiB. It is missed when it is
  re-encoded (base64url, hex, split across fields), further into the body,
  or in a token behind more than 64 others of its framework. JSON's
  `\u00XX` escapes, percent-encoding and a quoted-printable part's soft
  line breaks and `=XX` escapes are read through.
- **A fake secret the agent never saw whole.** Some agents' tools mask a
  secret before the model reads it (`4f9c2a...5a41`): a key with a
  service's prefix always, others when a script prints them. The model
  sends that. Unless `serve` runs with
  [`--detect-masked`](reference/signals.md#a-masked-secret), such a client stays a
  suspect whatever it does with what it found. With it, the two ends
  confirm; a secret the tools replaced whole (`***`) still tells nothing.
- **A client that dresses as a page's visitor.** A browser that a page sent
  to a trap is not made a suspect, and its `Sec-Fetch` headers are what says
  so. A script that sends the whole set, such as `Sec-Fetch-Site: cross-site`
  with `Sec-Fetch-Mode: no-cors` and `Sec-Fetch-Dest: image`, is spared too:
  its trap reads are logged, but its level stays, and what needs a suspect,
  `--detect-masked` and the check of Rails cookies, does not look at it. A
  fake secret of its own, sent back whole, still confirms it.
- **A fake secret in a body, during a flood from many addresses.** The
  search of bodies has a
  [budget of CPU time](reference/commands.md#what-searching-costs). What one
  address sends cannot use it up: past its share its own bodies are left out,
  and it is named. An attacker with many addresses can:
  - about four of them, with bodies made to be slow to search, use up the
    time for bodies over 4 KiB. Then one more sends its secret in such a
    body, and it is passed on unsearched;
  - more of them, with many small bodies, use up the credit for those too.
    A fake secret sent as it was handed out in a small body is still seen,
    as sent or with its escapes decoded. One in another form is not: a token
    signed or a payload sealed with it, one that is masked, split by a soft
    line break, or in a compressed body;
  - addresses that each read a trap first can also use up the part kept for
    clients above normal.

  All of this lasts only as long as the flood does. A metric counts the
  bodies left out. The alert log names each client that used up its share,
  each above normal whose body was left out, and each whose small body was
  not searched whole, but not an address at level normal that sent one large
  body. The URL and headers are always
  searched, so a secret sent there is seen whatever the flood.
- **What happens after a login or on the server.** baitwire sees requests,
  not whether an attack worked.

## Who a client is

- **A client is an IP address**, an IPv6 one its /64 (`--ipv6-prefix`).
  Everyone behind a NAT is one client: blocking one blocks them all.
- **An attacker with many addresses is many clients.** A fake secret read at
  one and used from another still ties the two together, as
  `foreign_secret`, but does not confirm.
- **A fake secret outlives the visit it was read on.** Whoever read one at a
  shared address (a VPN's exit, a carrier's NAT, an office) and comes back to
  that address can send it, and the address is confirmed, and with `--policy
  block` blocked, for everyone behind it. That holds in the
  [period](reference/signals.md#an-expired-secret) it was handed out in and
  the next, so for less than two, 60 days by default. After that it changes
  nothing. A shorter `--secret-period`, a week at least, narrows this; an
  agent that comes back later than that with what it read is then not
  confirmed.
- **Levels live in memory.** After a restart every client is normal until it
  reads a trap or sends a fake secret again, unless `serve` runs with
  `--keep-levels`, which reads them back from the alert log. The fake
  secrets do not change with a restart.

[Client identity](reference/clients.md#client-identity) has the exact rules.

## What can give a trap away

A trap copies the app's headers, cookies, file server and speed, but a
client that compares closely can still tell:

- **Compression:** a trap comes gzip-compressed where `serve` saw the app
  compress an answer of the same media type no larger: when it asked for
  the base page, a path the app does not have and robots.txt
  [at start](reference/commands.md#what-it-learns-at-start-up), and since then in
  the app's own answers as they pass. What that leaves:
  - **Brotli and Zstandard, stored.** Where the app gives a browser `br`,
    as Express's `compression()` does since 1.8, or `zstd`, as Caddy's
    `encode` does to Chrome, a trap goes out in that coding, but with its
    bytes stored as they are: Go's standard library compresses in
    neither, and baitwire takes no other code in. Its body is a few bytes
    longer than the trap, where the app's own file of that size comes to a
    third of it or less. A client that compares the length sent with the
    length unpacked, or reads the stream's bytes, can tell. The stream's
    header is the app's: the window its Brotli names, and its zstd frame's
    window, size and checksum. What else compressing does, from what size
    on, `Vary`, a length, the `ETag` made weak, is taken from gzip: where
    the app's Brotli is a module of its own beside gzip, as nginx's and
    Apache's are, it may differ.
  - **What no answer has shown yet.** Where the app's pages are HTML and
    robots.txt is text, a JSON trap stays plain until one of the app's
    JSON answers has passed compressed, to an ordinary client that asked
    for gzip; and a trap smaller than every compressed answer seen so far
    stays plain though the app may start lower, where its compressor is
    not one whose default start is known, or is nginx. So a trap can be plain
    in the first minutes after a start, and stays so on a site whose
    visitors never fetch its type, or in
    [sensor mode](deploy.md#sensor-mode-only-the-trap-paths), where the
    app's answers do not pass through `serve`.
  - **A start set otherwise.** Behind Caddy, Apache or `compression()`
    a trap is compressed from that compressor's default, unless an
    answer of the app's of 200 showed it starts elsewhere: one smaller
    that came compressed, or one as large that went out plain. Where the
    app's is set above the default and no answer between the two has
    passed, a trap in between is compressed where the app's file is not.
    A not-found page says nothing of it: Apache leaves its own plain
    whatever their size.
  - **Brotli and zstd teach nothing in passing.** Go's standard library
    reads neither, so an answer of the app's that passes in one of them
    tells no size. Behind `compression()` 1.8 every browser gets Brotli:
    a JSON trap stays plain until a client that offers gzip alone has
    been sent one of the app's JSON answers.
  - **Whether an answer had a length.** nginx and `compression()` compress
    an answer sent without a length whatever its size, and a compressed
    answer does not say whether it had one. So the smallest answer seen
    compressed in passing can be below where the app starts for an answer
    with a length, and a trap between the two is compressed where the
    app's file of that size is not. A plain answer with a length that
    passes corrects this up to its own size. Between the largest such
    answer and where the app starts, the error stays.
  - **A request that the app answers plain by a rule of its own.** Only a
    request that asks for gzip as a browser does teaches. But nginx's
    `gzip_disable` leaves an answer plain for a browser's name, and other
    servers have rules like it, which `serve` cannot know. Such an answer
    reads as "the app does not compress this size", and what was learned
    in passing up to that size is not used until `serve` starts again.
    What `serve` asked itself at start stands. So a client that knows
    such a request can keep a trap plain that the app's own answers had
    taught `serve` to compress: as every such trap was before `serve`
    learned in passing.
  - **What one answer does not show:** what compressing does to an `ETag`
    and to a `HEAD`, and the time in the gzip header. For a type first
    seen in passing, these are as for a type `serve` asked about at
    start. Where it met nothing compressed at start, a trap's `ETag` is
    left as it is, a `HEAD` is answered plain and the time is zero.
  - **An answer that is not a 200, 403 or 404,** such as the locked
    endpoint's 401, or a part of a file. nginx compresses no other;
    `compression()` compresses a part of 1 KB or more.
  - **The compressed bytes.** Go's compressor is not zlib's: the same text
    comes out a few bytes longer or shorter, with the same headers. A
    client that kept the app's compressed not-found answer can tell a
    blocked client's from it by its length, 125 bytes against 115 behind
    nginx.
  - **Another way to ask.** Servers read `Accept-Encoding` differently.
    Where the app gave a browser Brotli or zstd, a trap reads it as Caddy
    and `compression()` do: by its weights, the first line alone behind
    Caddy, all of them behind Node. Else it reads it as nginx does: a
    request with gzip on a second header line, or with a weight HTTP does
    not allow, as `gzip;q=1.5`, gets its trap plain, where Caddy and
    `compression()` without Brotli would compress. `compression()` answers
    `*` with Brotli and `gzip;q=0.5, deflate` with deflate, which a trap
    does not.
  - **A part asked for under `If-Range`, compressed.** Asked for a part
    with gzip, Apache compresses the file and sends a part of the
    compressed bytes, under `If-Range` with the `ETag` that ends in
    `-gzip`; with the file's `ETag` it sends the whole file compressed. A
    trap answers both as the app answered a part asked for without
    `If-Range` at start.

  Compressing in a proxy in front, and not in the app, closes all of
  these.
- **The spelling of header names,** over HTTP/1.1: `serve` writes `ETag` as
  the app does, on the traps and on the app's own answers alike, for each
  header it saw [at start](reference/commands.md#what-it-learns-at-start-up).
  What that leaves:
  - **A header it did not see then** goes out as Go writes it, on both. So
    nothing tells a trap from the app's answers through `serve`. But where
    the app's answers do not pass through it, as in
    [sensor mode](deploy.md#sensor-mode-only-the-trap-paths), a client can
    compare the two.
  - **`Content-Type`, `Content-Length`, `Content-Encoding`, `Date`,
    `Connection`, `Transfer-Encoding` and `Trailer`** always go out so
    spelled, since Go's server looks for them by those names. An app that
    writes all names in lower case, as uvicorn does, shows a mix of both.
  - **An app that spells one header two ways** has it in the first way seen.
- **Two addresses:** a file of fake secrets differs for each, in its secrets
  and its date. No real file does.
- **The fake secrets themselves:** a client with a token from the app can
  check offline that the `JWT_SECRET` it read did not sign it. Two AWS key
  ids in one file name two accounts, and the checksum at the end of a
  `ghp_` or `npm_` token is wrong.
- **A fake secret your app has no use for:** where the app signs its tokens
  with a key pair, as with RS256, a `JWT_SECRET` in a trap signs nothing. Two
  agents in the lab [named this](research/second-model.md#what-gave-the-traps-away)
  as a reason to leave the traps alone. Scan adds none where the source names
  such an algorithm, or no JWT at all; take out of the plan what else your app would not have.
- **The app's real setting names:** the `.env` trap shows them to anyone who
  asks for it, and with them the services the app uses, such as Stripe or
  SendGrid. The values are made up. If the names alone say too much, take
  them out of the plan.
- **A trail that is too neat:** the settings file and the backup hold the
  same token, as a real backup would, and one agent still read that as
  planted. The export's refusal no longer says how to send the token, which
  the same agent had named.
- **Mappings without your app's routes:** Spring Boot's fake
  `/actuator/mappings` names the locked traps and what every Spring Boot app
  has, and not the routes your app has: a client that knows some of them can
  tell. That is on purpose: with them, the trap would hand every attacker the
  app's real map. The API document names the locked traps alone.
- **Two names for one API document:** on some stacks `/openapi.json` and
  `/swagger.json` give the same file, as an app may set up, but not every
  app does.
- **A `.git` with no objects:** its files agree and `git` reads the index,
  but `/.git/objects/` is the app's 404, so a tool that dumps the
  repository gets none of the files the index names.
- **Services on the site's own host:** an agent may find it odd that an LLM
  gateway, an object store or a git server stands under a path of the shop
  itself, and take that for a sign. Many companies route them so behind one
  proxy, but not all. They answer a key and little more: the git server has
  no front page to look at.
- **Nothing else names the traps' addresses:** the export endpoint and its
  token are in none of the app's own scripts, where an agent may look for
  them.
- **Conditions and CORS on a file of fake secrets:** it answers
  `If-Modified-Since` with the whole file, as a date names any client's copy,
  and it lacks the app's CORS headers where the request has an `Origin`.
  Either would let one client's copy pass for, or go to, another.
- **Several services behind one address:** a trap has the headers of
  whatever answers its path. Where a web front serves `/` and Spring Boot only
  `/api`, the Spring trap `/actuator/env` looks as if the front sent it. One
  agent in the lab [noticed](research/second-model.md#what-the-blocked-agents-made-of-it).
- **A range request:** a file trap answers a `Range` it does not take as
  the app's own file server was seen to at start, with that server's
  refusal: see [what it learns](reference/commands.md#what-it-learns-at-start-up).
  What that leaves:
  - **A range of a kind `serve` did not ask the app for.** Of 97 that were
    compared, two differed behind nginx and two behind `serve-static`:
    nginx refuses a range with a tab after it, which the trap answers;
    `serve-static` reads a number too long to be one as the file's end,
    where the trap sends the whole file; and both read a list of any
    length, where the trap reads a thousand parts and sends the whole
    file for more, as Go does from 201 on.
  - **Behind Apache,** of 194 ranges compared with Apache 2.4.72, 18
    differed. Apache sends a long answer of several parts in chunks,
    where the trap gives its length; it sends the whole file for more
    than 20 parts that overlap and for a list with many empty places in
    it, where the trap sends the parts; and it answers a `Range` header
    longer than 8190 bytes with a 400 of its own, where the trap sends
    the whole file. The others came from the two files' sizes.
  - **Where the app did not answer every question at start,** `serve` logs
    it and a file trap answers ranges as Go's file code does until the
    next start.
  - **The words after the status.** Go writes `416 Requested Range Not
    Satisfiable`, as nginx does. Node writes `416 Range Not Satisfiable`,
    which a client on HTTP/1.1 can read. Go's server has no way to write
    another.
  - **A refusal that names the request.** The app's refusal is sent as it
    was at start, for the base page. Express outside production writes
    where in its code the error rose, which differs between a folder's
    index and a file.
  - **A base page that is no file,** or takes no ranges: nothing is asked,
    and the trap refuses as Go's file code does, in a line of text.
- **While the app fails:** a trap asks the app for a made-up name beside
  it at each read, so it fails as the app's own paths do: tried with an
  app that closes each connection, resets it, answers 503, answers
  slowly, answers nothing, and one that is not there. Two things differ.
  Where the app breaks off in the middle of an answer, its own path gets
  the part that came, and a trap the 502 of an app that says nothing. And
  a [blocked](reference/signals.md#blocking) client's trap asks the app
  nothing: it answers while the app is down, as `serve`'s refusal of the
  app's other paths does.
- **Other requests for the same path:** a POST, or another spelling of the
  path (`/%2eenv`, `//.env`), gets the app's 404, where nginx would answer
  405 or serve the file.
- **A request with a body:** a trap reads a GET's body before it answers,
  as the app's paths pass one on, and a POST to the locked endpoint its own;
  each has 10 seconds to send it. What comes later is cut off and the
  connection closed, where the app's paths would wait for it.

`baitwire check --served` reports the first for your app.

**The proxy itself looks like a Go server** where clients connect to it
directly: it answers a malformed request as Go's `net/http` does, which is
how nmap names it, and sends headers in alphabetical order. For an app that
is not written in Go, that is a hint. Behind the nginx, Caddy or CDN you may
already have, the malformed request never reaches it.

This one is not fixed, and will not be in the proxy. Go's server answers a
request it cannot read before any of baitwire's code sees it, and the
answer cannot be changed. To answer as the app would, such a request would
have to be passed to the app unread, bytes and all. But what one server
cannot read another often can: nginx takes a request line that Go refuses.
A client that is blocked could then reach the app that way, and a fake
secret sent that way would not be seen. baitwire passes on only what it has
read.

**The traps keep one shape in every deployment,** which a client that knows
baitwire can look for. The names differ from one scan to the next: the
backup folder, the internal folder, the file in the backup, the token's
name. The shape does not, for two reasons. The traps sit where agents look
first, and the lab's agents asked for these paths before any other; a shape
drawn at random would be found less often. And a client can only see the
shape by reading the traps, which is the signal: robots.txt is the one part
it can read without raising anything, and two `Disallow` lines for a backup
and an internal folder are in many a real robots.txt. What it gives away:

- robots.txt names a backup folder and an internal folder of the API, and the
  backup folder lists one settings file;
- `/.git/` holds only `HEAD` and `config`, so a tool that dumps the
  repository finds no refs, `packed-refs` or `index`. `/.git` redirects to
  `/.git/`, which lists `HEAD` and `config` as the backup folder lists its
  file, and nothing else: no `refs/`, `objects/`, `logs/` or `hooks/`
  folder, no `description`. A repository that
  such a tool could clone needs objects whose names are the hashes of
  their contents, made anew for each client's secrets; that is not built;
- the export endpoint's path ends in `/export`, under one of eight folders,
  the first the app leaves free;
- with `--stack generic`, the backup's redirect and listing are nginx's own
  pages, whatever server the app's `Server` header names;
- `/.git/index` lists a part of the project: no routes, served files or tests,
  and at most 600 files. In a monorepo it lists what is below `--dir` as if that
  were the whole repository. The names it does list are real ones, so it tells
  how the source is laid out;
- where a Spring Boot app exposes its own `/actuator/env`, a client can hold
  the fake settings against the names and profiles there. scan says so;
- on Spring Boot, `/v3/api-docs` lists the export alone and not the app's
  controllers;
- where a Spring Boot app has the actuator and the project sets no exposure,
  the app's own `/actuator` lists only `health`, and `/actuator/env` and
  `/actuator/mappings` answer though a real app would list them there. A client
  that reads the index first can tell. It stays so on purpose: baitwire
  changes no answer of the app, and Spring Boot Admin reads that index and then
  polls every endpoint it lists. With the traps in it, a monitoring server
  would ask for `/actuator/env` and be flagged or blocked;
- `/actuator/env/{toMatch}` stands in the mappings, as a real app lists it, and
  is no trap: `/actuator/env/PATH` gets the app's 404. On Spring Boot 2 so
  does `/actuator/env/`, which a real one answers as `/actuator/env`;
- the fake `env` holds fewer Java system properties than a real one, 6 of some 60;
- Spring Boot 1 and 2.0 to 2.3 get the actuator of 2.7. Before 2.4 the `env`
  names its property files `applicationConfig: [...]`, where the fake has
  `Config resource '...'`, and the actuator of Spring Boot 1 was another one,
  at other paths and with other answers;
- where no build file says the app's Spring Boot version, the fake actuator is
  version 3's. In front of an app on 4, its class names are then the old ones.

## What it needs from the deployment

- **No shared cache for the trap paths.** Each trap answer holds secrets made
  for one client. A CDN or Varnish that keeps a copy fresh by itself hands
  one client's secrets to the next, whose use of them then confirms no one.
  See [Shared caches](reference/clients.md#shared-caches).
- **A look at your own routes, behind a login.** Where the app answers every
  unknown path with a refusal or a redirect, `check` cannot see a real page at
  a trap's path, and names the paths it could not judge. A login page sent with
  status 200 hides them without such a note.
  Scan may miss a route too, as one whose path is a constant's name and not a
  string, so run `check` before `serve`.
- **No Windows sign-in (NTLM) in the app.** It signs in a connection, and
  baitwire shares its connections to the app among clients. So it ends each
  one that carried such a sign-in, and NTLM, which needs two requests on one
  connection, does not complete.
- **The real client address.** Behind a proxy that is not named in
  `--trusted-proxies`, every visitor is one client. `serve` warns of
  [most such proxies](reference/clients.md#a-proxy-that-is-not-named).
- **A named proxy, for blocking to hold inside your network.** Under
  `--policy block` with no `--trusted-proxies`, a client on a private network
  that sends `X-Forwarded-For` from its first request is not blocked, since
  it may be a proxy in front with every visitor behind it. Its alerts still
  go out and name it. Name your proxy, and such a client is blocked like any
  other. With no proxy in front, `--trusted-proxies none` says so, and such a
  client is blocked too. `serve` says so at start.
- **A decision about what happens when it stops.** baitwire is in the path of
  every request. Either the site stops with it, or the web server in front
  sends requests straight to the app meanwhile, as
  [the recipe](../deploy/compose/README.md#when-baitwire-stops) does. Then
  whoever can make baitwire stop, by a flaw in it or by more load than it
  takes, gets the site without traps, alerts or blocks for as long as it is
  down, and nothing tells you by itself. The recipe starts it again at once,
  has it back in the path with the next request, and shows how to be told.
  Its web server sends a request on only when no connection to baitwire
  could be made, and keeps no count of failures: with one, a client could
  cause a failure and send everybody's requests around baitwire. A fake
  secret read before still confirms its sender afterwards. Where an
  unwatched site is worse than no site, have it stop instead.
- **HTTPS,** for `--block-from trail` and `suspect`: on a plain-HTTP site no browser says
  whether a page sent it, so a page could get its visitors blocked.
- **A look at the app's service worker,** for the same two. One that
  fetches again what a page asked for, by its URL or with options of its
  own, can make an image or a link look like a script's own request. A page
  that points at a trap could then get its visitors blocked.

## How far it has been tested

Two attack agents, Strix and OpenCode, each with two models, on an Express, a
Flask and a Spring Boot app, a few runs each. The traps of the other eight
profiles pass the same fingerprint tests in `internal/check`. They have met
OpenCode alone, in one or two runs each on a small sample app, and [none of
them was
read](research/opencode-attacker.md#the-standup-ports-a-stack-the-agent-has-never-seen).
Next.js, the newest, has met no agent.
The numbers are in the [results](research/README.md#llm-agents-on-vulnerable-apps).
