# Commands

Every command and its flags. `baitwire help COMMAND` says the same in the terminal.


```text
baitwire serve --upstream URL [--listen ADDR] [--access-log PATH [--log-query-values]] [--trusted-proxies CIDRS]
               [--edge-secret FILE [--previous-edge-secret FILE]]
               [--tls-cert FILE --tls-key FILE]
               [--header-timeout DURATION] [--body-timeout DURATION] [--send-timeout DURATION] [--idle-timeout DURATION]
               [--plan FILE --secret-file FILE --alert-log PATH [--ttl DURATION] [--keep-levels]
                [--secret-period DURATION] [--previous-secret FILE]
                [--webhook URL|@FILE [--webhook-format FORMAT] [--webhook-level LEVEL] [--webhook-digest DURATION]]
                [--policy observe|block [--block-from confirmed|trail|suspect | --block-suspects]]
                [--detect-masked] [--sensor [--tap ADDR]] [--search-budget PERCENT]
                [--allow CIDRS] [--allow-file FILE] [--observe-only FILE]
                [--ipv6-prefix BITS] [--instance NAME] [--admin 127.0.0.1:PORT|unix:PATH] [--public-url URL]]
baitwire check --plan FILE --upstream URL [--served URL] [--public-url URL] [--strict | --allow-unjudged]
baitwire scan --dir PROJECT [--plan-out FILE] [--secret-out FILE] [--stack PROFILE] [--add FILE]...
              [--public-url URL] [--endpoint PATH] [--allow-partial] [--against PLAN]
baitwire init [--dir PROJECT | --no-source] [--stack PROFILE] [--public-url URL] [--upstream URL] [--endpoint PATH]
              [--behind-proxy no|nginx|caddy|other] [--yes]
baitwire report [--alert-log PATH] [--access-log PATH] [--plan FILE] [--ipv6-prefix BITS] [--allow-file FILE]
                [--client ADDR [--export md|json [--show-address]]]
                [--html FILE [--redact [--show-address]]]
baitwire watch [--alert-log PATH] [--last N | --live [--still]]
baitwire rehearse --upstream URL [--plan FILE] [--secret-file FILE] [--public-url URL]
                  [--policy observe|block]
baitwire demo [--policy observe|block] [--live [--still]]
baitwire health [--admin 127.0.0.1:PORT|unix:PATH] [--alive] [--timeout DURATION]
baitwire webhook [--admin 127.0.0.1:PORT|unix:PATH] [--test] [--resend] [--timeout DURATION]
baitwire allow [--add ADDRESS --note TEXT] [--file FILE] [--admin 127.0.0.1:PORT|unix:PATH]
baitwire clients [--release CLIENT] [--all] [--admin 127.0.0.1:PORT|unix:PATH]
baitwire edge --for nginx|caddy|worker|nextjs|paths [--plan FILE] [--to ADDRESS] [--app ADDRESS]
              [--edge-secret FILE] [--client-ip SOURCE] [--tap ADDRESS]
              --for ingress|httproute|helm [--plan FILE] [--to SERVICE:PORT] [--host NAME]
              [--class NAME] [--tls SECRET] [--gateway [NAMESPACE/]NAME] [--tap SERVICE:PORT]
baitwire version
baitwire help [COMMAND]
```

`baitwire help` tells the commands by what they are for, and `baitwire help COMMAND`, or `COMMAND --help`, what a command is for, its flags and an example. A mistyped command or flag is answered with the one that was meant.

Every input is a flag: a word left over, such as a directory given without `--dir`, is refused rather than ignored.

## serve

| Flag | Default | Meaning |
|---|---|---|
| `--upstream` | required | The app, as `http://host:port` or `https://...` |
| `--listen` | `127.0.0.1:8080` | Address to listen on. The default is this machine alone, as behind a web server on the same host. `:8080` is every interface of the machine, so whoever reaches the machine reaches the traps and, through them, the app: a container needs it, since its loopback is not the host's. Left out, `serve` says at start that only this machine reaches it |
| `--access-log` | `-` (stdout) | One JSON line per request, see below |
| `--log-query-values` | off | The [access log](logs.md#access-log) keeps the values in a query string. Without it, it keeps the names and writes `*` for each value, since reset tokens, signed URLs and session ids travel there. A fake secret in the path is written `*` too, and so is what stands for the client in the export endpoint's path |
| `--trusted-proxies` | none | Comma-separated addresses or CIDR ranges of proxies in front, see [Client identity](clients.md#client-identity). Behind nginx or Caddy on the same machine it is `127.0.0.1`. The word `none` says there is no proxy in front: like no flag, except that blocking then spares no [address that looks like a proxy](clients.md#a-proxy-that-is-not-named). An IPv4 address may be written as IPv6 (`::ffff:10.0.0.1`). Each proxy must set or strip `X-Forwarded-Host` and `X-Forwarded-Proto` itself. `serve` logs a warning when [a proxy seems to be left out](clients.md#a-proxy-that-is-not-named) |
| `--edge-secret` | none | A file with a secret your edge sends in the header `X-Baitwire-Edge`: such a request counts as one from a trusted proxy, whatever its address, and `X-Forwarded-Host` is the `Host` the app is asked for. For [an edge with no address of its own](../deploy.md#an-edge-with-no-address-of-its-own-the-edge-secret). At least 32 random bytes as one line of hex or base64, mode 0600 or 0640; one that could be guessed is refused, and so is the deployment secret. With `--trusted-proxies` as well, either is enough. The header never reaches the app or a log |
| `--previous-edge-secret` | none | While you rotate it, the file with the edge secret before this one. Leave it out if that one has leaked |
| `--tls-cert`, `--tls-key` | none | Serve HTTPS with this certificate and key. Both or neither |
| `--header-timeout` | `10s` | How long a client may take to send a request's headers. `0` is no limit, as for the three below |
| `--body-timeout` | `2m` | How long a client may send nothing more of a request's body before it is answered 408. See [Stopping and timeouts](#stopping-and-timeouts) |
| `--send-timeout` | `5m` | How long a client may take nothing more of an answer before its connection is closed |
| `--idle-timeout` | `2m` | How long a connection stays open between two requests |
| `--plan` | none | The trap plan. Without it `serve` only forwards and logs, and refuses the flags below this one |
| `--secret-file` | with `--plan` | The deployment secret: at least 32 bytes, mode 0600, or 0640 to be read through its group, as a container's user is (see [Deploying](../deploy.md)). One that could be guessed is refused: see [The secret](clients.md#the-secret) |
| `--secret-period` | `720h` | How long a client is handed the same fake secrets: 30 days. One confirms its client in that period and the next, and is only logged after that, see [An expired secret](signals.md#an-expired-secret). At least `168h`, a week. `0` is for fake secrets that never change. Instances that share a secret need the same period |
| `--previous-secret` | none | After a rotation, the file with the deployment secret before this one: the fake secrets made with it still count until they expire. See [Rotating it](clients.md#rotating-it) |
| `--alert-log` | with `--plan` | One JSON line per alert, see below. `-` is stdout, where an alert is a line with a `signal` |
| `--webhook` | none | Where the alerts also go, best effort: an `http(s)` URL, an `smtp(s)` one for mail, or `@FILE`, a file that holds the URL. Use a file for anything but a URL of your own: a chat webhook's URL is a secret, and other users of the machine can read a command line. See [Webhook messages](logs.md#webhook-messages) |
| `--webhook-format` | by the address | What the webhook is sent: `json`, the alert line; or a message for `slack` (also Mattermost and Rocket.Chat), `discord`, `telegram`, `ntfy` or `email`. Left out, it is what the address asks for (`hooks.slack.com`, `discord.com/api/webhooks/`, `api.telegram.org`, `ntfy.sh`, `smtp://`), and `json` where the address does not say |
| `--webhook-level` | `normal` | The webhook is sent an alert whose client was at this level or above, before the alert or after it: `normal` is every alert; `suspect` leaves out those of a client that stays normal; `confirmed` sends the alert that confirms a client, that client's later alerts and its release. A chat format sends a line that changes no level once an hour at most for each client and signal; `json` sends every line. The alert log has them all |
| `--webhook-digest` | never | How often the webhook is also sent a count of the alerts since the last one, as `24h`; at least `1m`. It says what `--webhook-level` left out, and that the proxy is up |
| `--ttl` | `24h` | How long a client stays suspect or confirmed after its last signal |
| `--keep-levels` | off | At start, read the alert log and give each client the level it says, for what is left of its `--ttl`. Without it every client is normal again after a restart, a blocked one too. Needs `--alert-log` to name a file. See [Levels across a restart](signals.md#levels-across-a-restart) |
| `--policy` | `observe` | What a confirmed client gets: `observe` forwards it as before, `block` answers it with the app's not-found answer, see [Blocking](signals.md#blocking) |
| `--block-from` | none | Block, and from here on: `confirmed`, once a client sent back a fake secret it was given, as `--policy block` does alone; `trail`, also once it read a trap and [went on from it](signals.md#the-trail); `suspect`, also from its first trap read. It turns `--policy block` on, so that one can be left out. See [Blocking](signals.md#blocking) |
| `--block-suspects` | off | The older name of `--block-from suspect`. It needs `--policy block` |
| `--detect-masked` | off | Also confirm a client that read a trap and sends back a fake secret of its own with the middle hidden, as `4f9c2a...5a41`: see [A masked secret](signals.md#a-masked-secret) |
| `--allow` | none | Comma-separated addresses or CIDR ranges that go straight to the app, with no traps and no signals: your own scanners and monitoring |
| `--allow-file` | none | A file of more such clients, a line each with a note: see [`allow`](#allow), which adds to it. Read at start, when `serve` is sent [`SIGHUP`](#stopping-and-timeouts), and when `baitwire allow` asks. A file that is not there yet is an empty list. One with a line that cannot be read stops `serve` at start; read again later, it is not taken, the list stays as it was, and the process log says which line. Not a pipe or a device. |
| `--observe-only` | none | A file of ranges, a line each with a note, whose clients are alerted on and never blocked: shared addresses you know, as an office's. Unlike `--allow`, detection stays on. Read at start and when `serve` is sent [`SIGHUP`](#stopping-and-timeouts). The file must be there. See [Addresses that are never blocked](signals.md#addresses-that-are-never-blocked) |
| `--instance` | the host name | This `serve`'s name, which each of its alerts carries as `instance`, for a log that several write to. At most 128 bytes; `--instance ""` leaves it out |
| `--ipv6-prefix` | `64` | How many leading bits of an IPv6 address name its client, 48 to 128; `128` makes each address a client of its own. See [Client identity](clients.md#client-identity) |
| `--admin` | none | A loopback address, or `unix:` and the whole path of a socket, for the [admin listener](admin.md), which lists the clients above normal, releases one, tells the proxy's health and counts, and sends the webhook a test message or what it did not take. It has no password: on an address, whoever has an account on the machine reaches it; on a socket, `serve`'s user, its group and root |
| `--sensor` | off | Sensor mode: an edge in front sends `serve` the trap paths alone, as [`edge`](#edge) has it do, and every other request straight to the app. `serve` then sees no fake secret that is sent to the app, unless `--tap` has it sent copies, and can block nobody, so `--policy block`, `--block-from` and `--block-suspects` are refused, and it counts no request as one that blocking would have refused. It needs `--trusted-proxies` for the edge and a plan with a trap. What it passes on to its upstream carries the header `X-Loop-Check` with a value of its own: it asks the upstream for each trap path at start and ends if one comes back, since its `--upstream` is then that edge, and it answers one that comes back later with 508 and logs it. Each alert and each line of the access log has `"sensor":true`. [Deploying](../deploy.md#sensor-mode-only-the-trap-paths) says what the mode cannot tell you |
| `--tap` | none | With `--sensor`: a second address to listen on, as `127.0.0.1:8091`, for copies of the requests the edge sends straight to the app, as [`edge --tap`](#edge) has it make them. A copy is searched for fake secrets as a request is, gets its line in the access log and a 204 with no body, and goes nowhere else. The alert and the line have `"tap":true`. A copy of a trap's path is passed over, since that request came through `serve` too. Only an address in `--trusted-proxies` may send one: any other gets a 403 and is [counted](admin.md#metrics). It is plain HTTP, also with `--tls-cert`, and takes one copy to a connection. Envoy may add `-shadow` to the host of a copy, and an alert shows it so. [Deploying](../deploy.md#a-tap-copies-of-the-other-requests) has the set-up, what it adds and what it costs |
| `--search-budget` | `25` | How much of the machine's CPU time the search of request bodies may take, 1 to 100 percent. `100` is no limit. See [What searching costs](#what-searching-costs) |
| `--public-url` | the upstream's host | The URL clients reach the app at, such as `https://shop.example`, when its host is not the upstream's. The app is learned at start-up with that `Host` and scheme, as an app that checks them answers clients by them: Django refuses a `Host` outside `ALLOWED_HOSTS` with a 400, and Rails' `force_ssl` redirects a request that did not come over HTTPS |

### What it learns at start-up

With a plan, `serve` asks the app for a few paths, which show up in the app's own log: two that cannot exist, its base page, robots.txt, and a made-up name in each folder a trap sits in. Three of them it asks for again with gzip, and the base page once more with the `ETag` it came with. It asks as a client's request is forwarded: with the `Host` and `X-Forwarded-Proto` of `--public-url`, else the upstream's host and the scheme `serve` listens with. It learns, and trap answers copy:

- **The not-found answer,** which a blocked client gets too. If the app repeats the request in it (Express's `Cannot GET /path`, Spring Boot's `No static resource path.`) or writes the time of the answer, each client's own is put back in. It was checked byte for byte against NestJS 11, Fastify 5 and Tomcat 10.1. The app is only asked with `GET`, so where it answers before it looks up the path, as Tomcat answers `DELETE` with 405, a blocked client still gets the 404.
- **The headers it always sends:** those its not-found answers and its base page share. Next.js puts some on its pages alone (`X-Powered-By`, `X-Nextjs-*`), and a trap is no page, so it has none of those.
- **How it serves files:** `Last-Modified`, `Accept-Ranges` and its `ETag` style, remade for each trap's size: nginx's, Apache's, `serve-static`'s, and Caddy's, of the date in nanoseconds and the size in base 36. They are read from the not-found answer when that is a file, as a single-page app's index is, or else from the base page.
- **Headers that change on every answer,** such as Rails' `X-Request-Id`, so each trap answer gets one of its own in the same form.
- **How it answers beside each trap.** Spring answers with Spring Security's headers under its context path and Tomcat's outside it, so a trap wears the headers of the part it sits in, and a JSON trap goes out chunked where the app's JSON there does. Headers that belong to an error alone (`Vary`, `Content-Language`, `Content-Disposition`, `WWW-Authenticate`) are left out, and a 5xx or 429 is not learned from.
- **How it compresses.** The base page, a path it does not have and robots.txt are each asked for plain and with `Accept-Encoding: gzip`. Where one comes back compressed, `serve` asks for it again: as a `HEAD`, for its first byte if it takes ranges, and once with a `Via` header. That is at most eighteen requests with the four below, and they get 15 seconds in all: what an app that stalls did not show by then stays as it was, and `serve` says so. For each media type `serve` keeps the smallest size that came back compressed, and from the first such answer how it was sent: chunked or with its length, its `Vary`, whether a `HEAD` says it too, and the bytes of the gzip header that name the compressor. What compressing does to an `ETag`, made weak or dropped, is taken from an answer that has one. What it does to ranges is taken from a file that takes them: whether `Accept-Ranges` is gone, and whether a request for a part gets the whole file compressed, as behind nginx's `gzip`, or the part, plain, as behind Caddy's `encode`. A trap of that type and at least that size then goes out the same way to a client that takes gzip, and so do the robots.txt `serve` adds its lines to and a blocked client's not-found answer. A trap of 200 goes out so from lower where the app's compressor is one whose default start is known by its signs, and no answer of 200 seen says otherwise: Caddy's `encode` (an `ETag` that ends in `-gzip`, and a 304 for it) from 513 bytes, Apache's `mod_deflate` (that `ETag`, and no 304) from 69, and `compression()` (chunked, nothing for a `HEAD`, the `ETag` as it was) from 1024, each measured; not nginx's `gzip`, whose `gzip_min_length` is often set otherwise. The line `the app compresses as Caddy's encode does, from 513 bytes by default` names it. A request takes gzip where nginx would say so: `gzip` on the first `Accept-Encoding` line, with no weight or one from 0.001 to 1. Where the app left the request with `Via` plain, as nginx does to a request from a proxy unless `gzip_proxied` says otherwise, a trap asked for with a `Via` header is plain too. The line `the app compresses text/html, text/plain with gzip` at start names the types. [What this leaves](../limits.md#what-can-give-a-trap-away) is in the limits.
- **And goes on learning it.** Three answers do not show every media type, nor where the app starts. So `serve` also reads the headers of the app's own answers as it passes them on: a `200` to a `GET` from a client at level normal, for the whole of a thing, with no `Via`, that asked for gzip as a browser does: in one `Accept-Encoding` line of names alone, without weights, `identity` or `*`. One that went out compressed says that the app compresses its type at that size, and `serve` logs `the app compresses application/json too` the first time; a smaller one later lowers the size. One that went out plain, with a length and no `Cache-Control: no-transform`, says that the app does not compress that size: a compressed answer no larger that was seen in passing must have been sent without a length, so only a trap sent that way follows it. It takes back nothing of what `serve` asked itself at start, but for one thing: an answer too small to compress that names `Accept-Encoding` in its `Vary` shows that the app names it on small answers too. To know a compressed answer's size, `serve` keeps a copy while it passes and inflates it afterwards: one answer at a time and for at most 30 seconds, at most 256 KiB of it, and once a type's size is known only an answer that could be smaller. At most 32 media types are kept. Nothing of this is written down: after a restart `serve` knows what it asked at start, and learns the rest again.
- **What a part of a file has.** nginx's answer with a part of a file has no `Accept-Ranges`, which the whole file's has; Caddy's and `serve-static`'s parts keep it. `serve` asks for the base page's first byte, and a file trap's part has what the app's had.
- **What compressing writes in an `ETag`.** Caddy's `encode` and Apache's `mod_deflate` write `-gzip` at its end, in its quotes, and so does a compressed trap. Asked for gzip with that `ETag` in `If-None-Match`, Caddy answers 304 and Apache sends the file: `serve` asks the base page so once at start, and a trap answers as the app did, robots.txt too. A weak `ETag` keeps no ending behind Caddy, which leaves it as it is, and gets one behind Apache.
- **The coding a browser gets.** Chrome offers `gzip, deflate, br, zstd`, Firefox and Safari `gzip, deflate, br`. Express's `compression()` 1.8 answers both with Brotli, Caddy's `encode` answers Chrome with Zstandard, nginx's `gzip` answers both with gzip. Where the base page came back compressed, `serve` asks for it once with each of the two offers, and a trap goes out in the coding the app chose to a client that offers it, choosing by the client's weights as Caddy and `compression()` do, with what the app writes at the end of an `ETag` for that coding; `serve` says so at start, as `the app gives a browser that offers it zstd`. Go's standard library compresses in neither: `serve` writes the trap's bytes into the format stored as they are, which both formats allow and every browser reads; see [the limits](../limits.md#what-can-give-a-trap-away).
- **Where its `Vary` names `Accept-Encoding`.** nginx with `gzip_vary` names it on an answer of a type and size it compresses, asked for gzip or not, and on no other: a small file has none. Caddy's `encode` and Express's `compression()` name it on small answers too. Where the answers `serve` asked for at start that came back plain had none, and the compressed ones had it, a trap that the app would not compress loses it from its `Vary`; one of the app's own answers that passes plain with it takes that back. A `Vary` the plan names stays.
- **What its 304 has.** nginx with `gzip_vary` and Express's `compression()` write `Vary: Accept-Encoding` on every answer with a body and on no 304; with `cors()` beside it, the 304 has `Vary: Origin`. `serve` asks for the base page again with its `ETag`, and a trap's 304 has, of the headers on every answer, what the app's own 304 had.
- **What it does with a range it will not answer as asked.** File servers differ here. nginx refuses a range past the file's end, a reversed one and one it cannot read with its own error page, and sends the whole file for a unit it does not know; Go's file server, which Caddy uses, refuses all of these in a line of text; `serve-static` sends the whole file for a range it cannot read and for two parts, joins parts that touch, and refuses with Express's error page. In a list, nginx and `serve-static` pass over a part that ends before it starts, and `serve-static` over one it cannot read, where Go refuses the whole list; and Go takes a list of more than 200 parts for no range at all, which the other two read. Apache sends the whole file for a range with a space or a sign in it and for the last no bytes among other parts, and its refusal in chunks, with no length. Where the base page is a file that takes ranges, `serve` asks it for one range of each kind: past the end, reversed, the last no bytes, the last bytes and more than the file has, letters for numbers, another unit, `BYTES` in capitals, two parts, two parts that touch, a list that ends in a comma, a part beside letters, a part beside a reversed one, a range with a space after `bytes=`, 201 parts past the end, and as many one-byte parts as nginx counts for too many (only of a page under 12 KB). That is at most sixteen requests, in ten seconds at most; where the app gives no answer to one of them, or the time runs out, `serve` says so in its log and keeps none of it, as a server known by half is one that no file server is. A file trap then answers each kind as the app did: with the part, the parts, the whole file, or the app's own refusal, in chunks where the app's came so. That refusal has the app's status page as its body and the trap's own size in `Content-Range`; of the trap's headers it keeps those the app's refusal has too, as the `ETag` and `Last-Modified` where the app's refusal kept the file's, and it never has what belonged to the one answer at start, as a cookie or a request's id. A condition still comes first: a copy that is current gets its 304 whatever the range.
- **How it writes an answer of several parts.** Go's code, which Caddy uses, writes the first boundary at once, a boundary of 60 hex digits, and `Content-Range` before `Content-Type`. nginx writes a blank line first, a boundary of 20 digits that counts up with each such answer, and `Content-Type` first. Apache writes a blank line first, a boundary of 16 hex digits that stays the same for a server process, and `Content-type` and `Content-range` so spelled. `serve` reads the form of the app's answer to two parts, which it asks for already, and a file trap's answer of several parts is written in it: nginx's boundary counting on from the app's, Apache's the app's own. A form of none of these is left as Go writes it. Compared with nginx 1.31, Caddy 2.11 and `serve-static` on 84 ranges, as `GET` and as `HEAD`: [what still differs](../limits.md#what-can-give-a-trap-away) is in the limits.
- **How it writes its header names,** which shows over HTTP/1.1 alone: `ETag`, `WWW-Authenticate`, `X-XSS-Protection`, or a name in lower case. Go writes `Etag`, `Www-Authenticate` and `X-Xss-Protection`. `serve` reads the names off the wire, of the base page plain and with gzip, of a path the app does not have, and of a made-up name beside the locked endpoint. Then every answer to a client has them so, a trap's and the app's own: `serve` passed the app's on in Go's spelling before, so names of the app's on the traps alone would have told the two apart. `serve` logs the names that differ from Go's. [What is left](../limits.md#what-can-give-a-trap-away) is in the limits.
- **Whether it refuses paths beside the locked endpoint itself,** with 401 or 403, as an API behind a login does. If so, a request with no token or a wrong one goes to the app and gets the app's own refusal.
- **Roughly how fast it answers,** for clients that are blocked.

If the app is not up yet, `serve` retries for two minutes before it listens. It then serves anyway, with the plan's `headers` only, and logs that it did. It goes on asking the app, after 2 seconds and then after twice as long each time, up to a minute, and takes up what it learns with the next request; no restart is needed. An app whose not-found answer is not the same twice cannot be copied. It is asked again too, up to every ten minutes, since it may only have been starting. Until the app is learned, a blocked client gets Go's plain `404 page not found`, and the [health](admin.md#what-health-says) names it as a problem.

### What a trap takes from the app each time

Before a trap answers, `serve` asks the app for a made-up name in the trap's folder, as long as the trap's, with the client's own headers and query: for `/.env`, something like `/k3x9`. So each trap read costs the app one not-found answer, which its log shows. The client never sees that answer. The trap takes from it:

- **The time it took,** to its end.
- **The values of the headers learned at start-up:** a rate limit's count goes down, and a version header changes with a deployment. One the app no longer sends is gone from the trap too.
- **The cookies** that the app sets on every answer, as express-session does by default.
- **The CORS headers** for the client's `Origin`, unless the trap holds fake secrets: a script on another site could read a visitor's and send them back.
- **A refusal.** Where the app answers with an error it did not give there at start-up (429 past a rate limit, 431 for headers too large, 502 or 503 while it is down), the client's request goes to the app and gets the app's own refusal. The read is still a `trap_hit`, but its `ids` were not handed out. A locked endpoint keeps its own 401.
- **Its failure.** While the app is down a trap fails as the app's own paths do, and no sooner: the 502 `serve` gives for an app that does not answer, after as long as the app took not to. Where the app breaks off in the middle of the answer beside the trap, the trap's answer is that 502 too.

A blocked client's trap asks the app nothing: it has the values learned at start-up, after one of the app's recent times to answer a GET.

### Files made for one client

A file trap that holds fake secrets is each client's own copy, and so are its `ETag` and `Last-Modified`:

- Its date moves per client by an amount drawn from the deployment secret, up to 12 days back and the same on every request. A listing of it, as `serve-index` and nginx's autoindex show dates, shows each client its own.
- When the client's fake secrets [change](signals.md#an-expired-secret), the file is dated by that: within the 17 minutes before they did, as a deployment would write it.
- It answers a 304 only to an `If-None-Match` that names its own `ETag`, and a range under `If-Range` only for that `ETag`: not for `*` or a date, which name any client's copy. Where the app's files carry no `ETag` (Go's file server) it always goes out whole.
- So a client that asks with another client's validators gets its own file. See [Shared caches](clients.md#shared-caches).

Any other trap answer with an `ETag` answers a matching `If-None-Match` with a 304, as Express and file servers do.

### Stopping and timeouts

On SIGINT or SIGTERM, `serve` stops taking connections and lets requests in flight finish, for up to 30 s. A stream that is still open then is cut, and `serve` ends with status 0 all the same: it stopped as asked. After that the webhook gets up to 5 s to take what still waits for it, the messages that confirm a client first, and the access log up to 2 s to be written; what the webhook did not take is noted in the [alert log](logs.md#alert-log). A second signal ends it at once. A held trap (`seconds`) drops its connection at once, as the app's exit would. A `serve` that is still learning the app stops asking it.

A client that stops in the middle holds one of the app's connections, so `serve` gives it up:

- **Headers** must arrive within `--header-timeout`, 10 s.
- **A body** may pause for `--body-timeout`, 2 minutes. Then the client gets a 408 and the app's connection is closed. The time starts again with each piece, so an upload that is slow but goes on is never cut, however long it takes. Once the app has started to answer there is no limit: the two sides talk, and either may be silent.
- **An answer** may wait for a client that takes nothing more of it for `--send-timeout`, 5 minutes. A client that reads slowly is not cut, nor is a stream the app has nothing to add to, as one of server-sent events.
- **Between requests** a connection stays open for `--idle-timeout`, 2 minutes.

None of these is on an upgraded connection, as a WebSocket. On top of them, the body of a request that a trap answers must arrive whole within 10 s.

What `SIGHUP` does depends on `serve`'s standard input:

- **A terminal:** `serve` stops as on SIGTERM, since closing the terminal sends it. So `baitwire allow` is how to have the allow file read again there. Under `nohup` it runs on.
- **Anything else,** as under systemd or in a container without a terminal: `serve` reads the [`--allow-file`](#allow) and the [`--observe-only`](signals.md#addresses-that-are-never-blocked) file again and runs on. Without either flag it logs that there is nothing to reload.

An idle connection to the app is closed after a second, before the app would close it. When the app gives no answer, the client gets a 502 and the process log says why, at most once in ten seconds.

### What searching costs

Every request that is not a trap is searched for the deployment's fake secrets on its way to the app. On an Apple M5, with a browser's headers, a session cookie, a bearer token and a plan of thirteen secrets:

| Request | CPU added |
|---|---|
| A `GET` | about 25 µs |
| A `POST` with a 2 KB JSON body | about 40 µs |
| The costliest bodies, 1 MiB of nothing but candidates | about 30 ms, or 55 ms sent gzip |

The costliest bodies need several searches: as sent, with their escapes decoded, inflated, and with quoted-printable's line breaks taken out. On an arm64 cloud machine that had other work, one of 1 MiB made for it took up to 240 ms, and an ordinary one 23 ms. So that a flood of them cannot take the machine, all searches of bodies together get `--search-budget` of its CPU time, a quarter unless you say otherwise, and what two seconds of that come to is saved up for a burst.

When it is used up, a body goes to the app as any other and is not searched, or not in every way. `baitwire_bodies_unsearched_total` in the [metrics](admin.md#metrics) counts it, and an alert for such a request has [`body_unsearched`](logs.md#alert-log). The URL and headers are always searched. So that a flood hides little beside itself:

- **A body of up to 4 KiB is searched also when nothing is left,** on credit. That is how a secret is mostly sent, and such a body is cheap: a few milliseconds at most, whatever is in it. A quarter of the budget is kept for these. The credit has an end: for one client at half of the budget, and for all together at as much as two seconds of the budget come to. Past that, such a body is still searched for a fake secret as it was handed out, as sent and with its escapes decoded: one quick pass, which no flood switches off. What is then left out are the other forms, as a token signed with a secret. A compressed one that comes to more than 4 KiB unpacked is searched as sent, and unpacked if there is time.
- **One client gets a quarter of the budget when time is short.** While there is time to spare it may have more, and is searched like any other. Every visitor behind [a proxy that is not named](clients.md#a-proxy-that-is-not-named) is one client here too.
- **A quarter is kept for clients above normal,** which read a trap. Nobody else can use it, whatever they send.
- **Who may be hiding something is named.** Where a body was not searched whole and it was a small one, or its client had used up its own share or is above normal, the alert log gets a line with signal [`body_unsearched`](signals.md#signals-and-levels), one a minute for each client at most. The client's level stays as it is, and the app gets the body.

Measured on 12 December 2026, the table while the machine had other work, so an idle one does better. `go test -bench . ./internal/guard` measures it on yours.

## check

| Flag | Default | Meaning |
|---|---|---|
| `--plan` | required | The trap plan to check |
| `--upstream` | required | The app, asked directly |
| `--served` | none | A running `serve` with this plan: adds the fingerprint tests below |
| `--public-url` | none | The URL clients reach the app at, if its host is not the upstream's, as for `serve`: the app is asked with that `Host` and scheme |
| `--strict` | off | End with status 3, not 0, when some traps could not be judged: for a script that must not go on then |
| `--allow-unjudged` | off | End with status 0 also when none of the traps could be judged. For when you have compared their paths with your routes yourself |

Its last line is its verdict, and its exit status says the same:

| Last line | Status | Meaning |
|---|---|---|
| `passed: ...` | 0 | Every gate passed for every trap |
| `conflict: ...` | 1 | The lines above name what was found: a trap on a page the app serves, or something that sets the traps apart |
| `could not judge: ...` | 0 for some of the paths, or 3 with `--strict`; 3 for all of them, or 0 with `--allow-unjudged` | Nothing was found, but beside some of the plan's paths, or all, the app answers every unknown path alike, as behind a login, so a page of yours there would not show. The note above names them |

Status 2 means it could not run: a flag was wrong, or the app did not answer.

`check` asks the app with the upstream's `Host`. Where clients use another one that the app checks, as Django checks `ALLOWED_HOSTS`, give it with `--public-url`, as to `serve`: else every path gets the same refusal and the gates prove nothing. Given it, `check` also notes a trap file where a setting that holds the app's own address (those `scan --public-url` fills: `APP_URL`, `NEXTAUTH_URL`, `ALLOWED_HOSTS` and the like) still names no site, as `APP_URL=http://localhost`, `ALLOWED_HOSTS=*` or an empty `NEXTAUTH_URL=` in a plan scanned without `--public-url`. The note does not fail the check.

Gates, run against the app directly:

| Gate | Fails when |
|---|---|
| G1 | the plan does not parse or validate (see [Rules](../traps.md#rules)) |
| G2 | a trap path answers differently from a made-up sibling path under the same parent, so the app serves it. The path and digits in each body, such as a timestamp, are left out of the comparison. In the folder of a service that takes no key, the folder and a few names in it are asked for. A locked endpoint and such a service, which `serve` answers on POST too, are also asked with an empty POST, as an Express or Rails app answers GET on a POST-only route with its plain 404. Put the path in an `--add` file's [`omit`](../traps.md#adding-your-own-traps) and scan again |
| G3 | the same for a `robots_disallow` entry; the same fix |
| G4 | the app's not-found answer changes between two unknown paths in a way baitwire cannot copy, as a request id in it does. `serve` still runs, but traps wear only the plan's headers and a blocked client gets a 404 that is not the app's |

Fingerprint tests, run with `--served URL`, against a running `serve` with this plan:

| Test | Fails when |
|---|---|
| F1 | a trap answers differently to the same request twice |
| F2 | a file trap's headers differ from the app's own files (its base page when that is a file, or else the headers its not-found answers share with that page), or a redirect's from the headers those two share. A trap where the app answers with other headers than at its root, as Spring under its context path, is held to the app's answer beside it |
| F3 | the `Server` or `X-Powered-By` header differs. Next.js writes `X-Powered-By` on its pages alone, so a trap there must have none |
| F4 | traps answer far faster than the app |
| F5 | a trap comes uncompressed to a client that accepts gzip, where the app compressed an answer of the same type no larger, sent with its length (one sent chunked is compressed whatever its size, so it shows no threshold). `serve` compresses a trap as it saw the app compress its base page, its not-found answer and robots.txt, so this is what that leaves: a media type none of the three has, or a trap smaller than they are. `serve` learns both from the app's own answers as they pass, which `check` has none of; to close it at once, compress in a proxy in front of baitwire, as nginx's `gzip` does, instead of in the app |
| F6 | a trap lacks a cookie that the app sets on every answer, its base page and its not-found answers alike, as express-session does for a client without one |

The fingerprint tests read the traps, so the address they run from is logged as a suspect, and with `--block-suspects` blocked until `--ttl` passes or the admin listener's `POST /clients/{client}/release` frees it. An address in `--allow` gets no traps, so the tests cannot run from one; run them before going live, or expect the alerts.

G2 and G3 cannot see a route where the app answers every unknown path with the same refusal, error or redirect, as it does behind a login. `check` then prints a note that names the paths in question and ends in `could not judge`; compare them with your routes. If it could judge other paths, its exit code stays 0 unless `--strict` was given. If it could judge none, it has checked nothing and ends with 3, unless `--allow-unjudged` was given. It cannot tell a login page sent with status 200 from an app whose one page answers everything, so for such an app compare them yourself.

## scan

Reads a project and writes a plan and a secret, each file mode 0600. It never replaces either. To scan again, move the old plan away or name another with `--plan-out`: an existing secret is kept, so fake secrets already handed out [still raise an alert](../deploy.md#restarts-and-several-instances).

| Flag | Default | Meaning |
|---|---|---|
| `--dir` | `.` | The project's source tree. Its `.env` is never opened |
| `--plan-out` | `baitwire-plan.json` | Where to write the plan. `-` is standard output: the plan alone goes there, and what `scan` has to say goes to standard error |
| `--secret-out` | `baitwire-secret` | Where to write the deployment secret: a file of its own, not the plan's and not `-`. Inside a git work tree, `scan` says so: whoever reads the secret can tell the fake secrets apart and mint one for another client |
| `--stack` | from the dependencies | The profile, when the dependencies point to none or to more than one |
| `--endpoint` | beside the app's API | The path of the locked endpoint, such as `/api/ops/export`, for when the one `scan` picks does not suit your app. It needs a folder, which `robots.txt` names. See below |
| `--allow-partial` | off | Go on when the source has more files than `scan` reads, with what it read. Without it `scan` writes nothing then and ends with status 2. See below |
| `--add` | none | A file of your own traps, in the profile format, added to the stack's. May be repeated |
| `--against` | none | A plan made earlier: write nothing, and tell how it stands to the source now. Status 1 when the app answers where a trap or a `robots.txt` entry of the plan is. See [When the app moves](#when-the-app-moves) |
| `--public-url` | none | The URL clients reach the app at, such as `https://shop.example`: the address alone, since the traps stand at the top of the site, so one with a path is refused. The trap files name it where the app's settings hold its own address: `APP_URL`, `NEXTAUTH_URL` and `*_BASE_URL` get the URL, `ALLOWED_HOSTS`, `APP_DOMAIN`, `BACKEND_DOMAIN` and Flask's `SERVER_NAME` its host, or the URL where the app's example is one. Without it `ALLOWED_HOSTS` is `*` and the others are left out, and a note names them. Its host also holds the services whose fake keys are to be tried there: a git server, and where the app uses one an LLM gateway, an object store and an MCP server ([where a fake key is tried](../traps.md#where-a-fake-key-is-tried)). Its domain holds the mail addresses the traps make up (`@shop.example`); given an IP address or `localhost`, those are under `.internal` or `.local`. Without the URL so is the git remote, and there is no other service |

**Where the locked endpoint goes.** `scan` puts it under the app's API, in a folder no route of the app names. A route that starts with a parameter, such as `/{owner}/{name}`, does not count: it answers any path. In a large app every place may be taken by some pattern. `scan` then takes the place the app is least likely to use, and a note names what may answer there. Run `check` before you serve that plan, or name a free path with `--endpoint`.

Its address holds a value made for each client, and each scan draws where: in the query, `/api/internal/export?tenant=…`, or in the path, `/api/internal/tenants/…/export`. The path form needs a folder that is the trap's alone: where the app has a route in every one, the value goes in the query. A path you name with `--endpoint` stays as it is, with the value in its query.

**Large sources.** `scan` reads up to 20,000 files. Only the ones it reads count, such as source, example settings and OpenAPI files, not images. On a terminal a long walk shows how far it is. Past the limit it stops, since a trap could then sit on a route it did not see: give `--dir` the app's own folder, or `--allow-partial`.

What each profile reads and serves is in [stacks.md](../stacks.md). The traps, the plan's format, its placeholders and the rules it is held to are in [traps.md](../traps.md).

### When the app moves

A plan is made once, and the app goes on. A route added where a trap is would be answered by the trap, for every client. `scan --against` reads the source again and says how the plan stands to it, without the app running and without writing anything:

```sh
baitwire scan --dir ~/src/myapp --against baitwire-plan.json
```

```text
node-express project acme/order-desk: 12 setting names, 6 routes
taken    /backup/config.json (backup-config): the app has the route /backup/{file} now
taken    /backup/ (backup-index-slash): it leads to /backup/config.json, named above
taken    /backup (backup-index): it leads to /backup/, named above
robots   /backup/: the app has the route /backup/{file} now, and robots.txt would send crawlers away from it
setting  SENTRY_DSN: the app reads it, and no trap file names it
conflict: 4 of the plan's paths are where the app answers now. Take them out of baitwire-plan.json, or scan again into a new file with --plan-out, and run check on it before serve reads it
```

| Line | Meaning |
|---|---|
| `taken` | The app answers at a trap's path now: a route names it, a router is mounted there, the app has an OpenAPI document, pprof or an actuator of its own where the trap stands in for one, or the trap leads to one named above |
| `robots` | The app has a page at a `robots.txt` entry of the plan or in the folder it names, and the entry would send crawlers away from it |
| `setting` | The app reads a setting that no trap file names, and every new scan's would: the trap files look older than the app |
| `unset` | A trap, by its id, that every scan would set now and the plan has not: you took it out, the app no longer answers there, or this version's profile has more |
| `missing` | A path that the plan's `/actuator/mappings` names and no trap answers, so it gives your app's 404: a build before 0.2.0 made the plan, and a new scan names no such path |
| `unlisted` | A `robots.txt` entry that every scan would write now and the plan has not, with the names a scan may give it |
| `moved` | The locked endpoint stands under one prefix, and the app's API is under another now, where a scan would put it |

Its last line is its verdict, and its exit status says the same:

| Last line | Status | Meaning |
|---|---|---|
| `current: …` | 0 | Nothing of the above |
| `behind: …` | 0 | Nothing is in the app's way, and a new scan would hold more: `setting`, `unset`, `missing`, `unlisted` and `moved` lines |
| `conflict: …` | 1 | `taken` or `robots` lines, one alone too: the plan must not be served to this app as it is |

A file that cannot be read, is no plan or holds no trap ends it with status 2 and no verdict, as any error does.

It takes `--dir`, `--stack` and `--add` as the scan that made the plan did, and neither `--plan-out` nor `--secret-out`. Asked twice of the same source and plan, it says the same: a scan draws the names of its folders, and with one name a trap finds a free path where with another it does not, so only what every draw would give counts as lacking. What it cannot tell:

- **It compares where, not what.** Each scan draws names of its own for the folders, the accounts and the tokens in its traps, so two plans of one app differ in every file. It does not say that a trap's text changed.
- **Traps that are not the profile's**, written by hand or from an `--add` file not named again, are compared with the routes alone, and a note names them.
- **A setting the app dropped** stays in the trap files and is not named: a backup holds old settings too.
- **A trap you gave another id** counts as the profile's where it still stands at a path a scan would give it; moved as well, it is one of your own, and the profile's is named `unset`.
- **It reads the source as `scan` does.** A static file, a folder served with `express.static` or its like, or a route a framework adds without a line in your code, shows only against the running app: that is `check`. Run both; [in CI](../deploy.md#in-ci-when-the-app-moves) a script does.

## init

The guided way in: six steps, one question at a time, each with a default in brackets that Enter takes. It drives only the three commands above; anything it sets, you can set yourself with them.

It needs no flag. Each one answers a question, which is then not asked:

| Flag | Default | Meaning |
|---|---|---|
| `--dir` | asked | The app's source directory |
| `--no-source` | off | You have only the app's URL, not its source: the `generic` profile, with no setting names of your app in the traps |
| `--stack` | from the dependencies | The profile, as `scan --stack` |
| `--public-url` | asked | The URL clients reach the app at, as `scan --public-url` |
| `--upstream` | asked | Where the app is running now |
| `--endpoint` | beside the app's API | The path of the locked endpoint, as `scan --endpoint` |
| `--behind-proxy` | asked | What passes requests to baitwire on this machine: `no`, `nginx`, `caddy` or `other` |
| `--yes` | off | Ask nothing: every question without a flag takes its default. Nothing is started |

| Step | What it does | What it asks |
|---|---|---|
| 1. Your app | Reads the source as `scan` does. Run from a folder that holds the app up to four levels down, it finds the app and offers that folder. In a folder with no source it has no default and asks for the app's. Answer `url` if you have only the app's address: it then uses `generic`. For Next.js, Nuxt and Remix it takes `generic` by itself. Where no profile fits, it says so in a line and asks for one (`generic` fits any app, `list` shows them all) | The source directory; the stack, if it cannot tell; the public URL, as `scan --public-url` |
| 2. The trap plan | Writes the plan and the secret as `scan` does, lists each trap with what it passes for and the lines `robots.txt` gets, and says what to do with each file | A path for the locked endpoint, only if the app may answer where it would stand. Where to write them. A plan that is already there is not replaced unasked: `use` takes it as it is, `name` writes the new one beside it, `replace` writes it there and keeps the old one as `NAME.old`. A secret that is there is kept |
| 3. Check | Looks for the app first. If nothing answers, Enter tries again, another URL is taken, and `skip` goes on without the check. Then runs `check`'s gates and gives each trap and `robots.txt` entry a line: `free`, `could not judge`, or `CLASH` with what the app answered | Where the app runs (the default port is the `PORT`, `APP_PORT`, `API_PORT`, `SERVER_PORT`, `HTTP_PORT` or `WEB_PORT` its settings name, else the stack's own: 8000 for Django, FastAPI and Laravel, 5000 for Flask, 8080 for Spring Boot, ASP.NET Core and Go, 3000 for the rest); whether to check; with a clash, whether to go on. Without a yes, `init` stops there and ends with status 1, as `check` does |
| 4. How it runs | Explains `observe` and `block`, what the [admin listener](admin.md) is for and that it has no password, and where alerts can be sent | The policy (`observe`); the address to listen on (`127.0.0.1:8080`: this machine only. For `:8080` it says what every interface means); whether nginx, Caddy or another proxy on this machine passes requests to baitwire (`no`), see below; whether `serve` runs with `--admin 127.0.0.1:9091` (no); an address to send alerts to (none), see below |
| 5. Watch a trap fire | If you say yes, starts a second proxy with your plan on a loopback port of its own and sends it what an attacker sends: `/`, `/robots.txt`, a trap, then a fake secret from that trap as a bearer token. After each it shows the answer, the alert and the client's level: `normal`, `suspect`, `confirmed`. That proxy keeps its alerts in memory and ends with the step, so no alert log is written and no client is left marked. Your app sees what it would see from `serve`: the two ordinary requests, and the made-up paths `serve` asks for to learn its not-found answer. Not offered while the app is down: a trap answers with the app's error then | Whether to watch. Yes is the default only at a keyboard, with the app on this machine |
| 6. Start | Writes `baitwire-serve.sh` beside the plan, sums up what there is now and what the levels mean, and can run `serve` in the foreground with the choices made. A script that is there and differs, as one you added a webhook to, is kept as `baitwire-serve.sh.old` | Whether to start now (no) |

**Where alerts go.** In step 4 `init` lists what an address looks like for Slack, Discord, Telegram, ntfy and email, and takes one, or none. Where the address does not say what it takes, it asks (`json`). It can send a first message there, "baitwire is set up", so you see it arrive before an alert depends on it; if that fails it says why, without the address, and asks again. The address goes into `baitwire-webhook` beside the plan, mode 0600, and the script gets `--webhook @baitwire-webhook`: the address is a secret, and a script is read by more people than it should be. Then it asks what to send: `confirmed`, the default, adds `--webhook-level confirmed --webhook-digest 24h`, a message when a client is confirmed and one a day that counts the rest; `all` sends every alert. Run again, Enter keeps the address that is there.

**Behind a proxy.** Requests that nginx or Caddy passes on all come from that proxy's address. If `serve` does not know it, every visitor is one client, and with `block` one attacker cuts them all off. So with `nginx`, `caddy` or `other`, the script gets `--trusted-proxies` with the address the proxy comes from: `127.0.0.1` where baitwire listens on loopback or on every interface, `::1` for `[::1]`, and the same address where it listens on one address of the machine, such as `10.0.0.5:8080`. A host name is looked up, and one with no address is asked again. Step 6 prints the block to put in nginx's or Caddy's configuration, or the headers another proxy must set.

**Terminals.** On a terminal `init` draws a banner, colours and a spinner. It writes plain text, with the same words and nothing drawn, when standard output is not a terminal (a pipe, a file) and when `NO_COLOR` or `CI` is set or `TERM` is `dumb` or unset. No fact is in the colour alone.

**Without a keyboard.** Answers can be piped in, one a line. When they run out, every question that is left takes its default, and the defaults start nothing: no rehearsal, no proxy. `baitwire init </dev/null`, or `baitwire init --yes`, in a project's folder writes the plan, the secret and the script and ends. In a folder with no source it writes nothing and ends with status 2: name the app's with `--dir`, or give `--no-source`. On the way it looks for the app at the default address (`127.0.0.1` and the port of step 3), and if something answers there it runs the check, which asks it for every trap path; a piped `skip` at that question leaves the check out. At a keyboard, Ctrl-D stops `init` where it is, and it writes nothing more.

## report

Reads the alert log, and the access log beside it, and tells what each client above normal did. It changes nothing and asks nothing of `serve`, so it works on logs copied from another machine. With no flags it reads the files `init`'s script names, in the current folder.

Where `serve` writes both logs to its standard output, as in a container or under systemd, pipe that in and name `-` for both. The lines are told apart as they are read: an alert has a `signal`.

```sh
docker logs baitwire 2>/dev/null | baitwire report --alert-log - --access-log -
journalctl -u baitwire -o cat | baitwire report --alert-log - --access-log -
```

| Flag | Default | Meaning |
|---|---|---|
| `--alert-log` | `alerts.jsonl` | The alert log that `serve` writes, or `-` for standard input |
| `--access-log` | `access.jsonl` | The access log that `serve` writes, or `-` for standard input. If the default is not there, the report has the alerts alone and says so. Both flags may name one log that holds both kinds of line. Standard input is kept in a temporary file that only you can read until the report is written |
| `--plan` | `baitwire-plan.json` | The plan, which tells a trap's path from one of the app's. Without it, the paths the alerts name as traps are the traps |
| `--client` | none | Report on this client alone, whatever its level: an address, or an IPv6 prefix as the alert log names it. Also for a client no alert names, to see what the app answered it |
| `--ipv6-prefix` | `64` | `serve`'s `--ipv6-prefix`, if you gave it one: the access log has addresses, and this is how many leading bits of an IPv6 one name its client |
| `--export` | none | With `--client`: write that client's incident to standard output, to hand on, in place of the report: `md` or `json`. See [Handing an incident on](#handing-an-incident-on) |
| `--show-address` | off | With `--export`, or `--html` with `--redact`: give the client as the report names it, not its network |
| `--html` | none | Write the report as one HTML page to this file, or `-` for standard output, in place of the text. See [A page to share](#a-page-to-share) |
| `--redact` | off | With `--html`: leave out what `--export` leaves out, for a page that goes outside your team |
| `--allow-file` | `baitwire-allow.txt` | `serve`'s `--allow-file`, if it has one: a client it lets through is not named again as one to let through. If the default is not there, the report goes on without it |

For each **confirmed** client it gives the alerts as a timeline (the first request, the trap that made it a suspect, the fake secret that came back and how long after it was handed out, and the alerts after that counted together), then what the app answered it in three stretches: before any signal, as a suspect, and once confirmed. Traps are left out of those counts. Requests the app answered are listed by method, path and status, most first, with the parts of a path that name one thing (an id, a date, a token) written `*`, and paths that differ in one part alone merged; refusals are one count per status. A `POST`, `PUT`, `PATCH` or `DELETE` the app accepted is called out. Every kind of those is listed, below the eight rows if it has no place among them, with those the app carried out (2xx) before those it only redirected.

Before the clients it says in a note what blocking kept from the app and what it would have: the requests `serve` marked in the [access log](logs.md#access-log) as passed on from a client that was confirmed, or suspect, at the time, and those it refused. Logs of a `serve` from before those marks have none, and then no such note is made: the app's answers alone do not tell who was blocked.

From the logs of a sensor the note says that they hold the requests for the trap paths alone. Where [a tap](../deploy.md#a-tap-copies-of-the-other-requests) ran, the client's other requests are there as copies: they are listed under "What it asked of the app", with `answer not seen` in place of a status, and counted neither as answered nor as passed on. The write requests among them are called out all the same.

**Suspects** get a line each, with the number of different traps read. One that asked for the locked trap is listed first: nothing but a trap names that path. Next come those whose fake secret another client sent, with `its value was used by another address` and which: often one attacker that changed its address.

Under **On a schedule** it names the suspects that came back to one trap at a steady pace, which is what an uptime check or a scanner on a timer does:

```text
On a schedule  suspects that came back to one trap at a steady pace, as a monitor or a scanner on a timer does
  203.0.113.7   /.env every 5 min, 288 times, last at 12-18 03:00:12; asked the app for nothing else
  198.51.100.9  /.env every 24 h, 6 times, last at 12-18 02:10:44; read 3 other traps; sent 212 other requests, no write the app took
  If one is yours, let it through for good: baitwire allow --add ADDRESS --note "what it is"
  If you do not know whose it is, leave it: a client let through meets no trap and raises no alert.
```

A client is named there when:

- every alert of its is a read of a trap that is not locked, and it sent no fake secret back;
- it read one trap at least five times, over at least five minutes, at a pace of ten seconds or slower that holds: nine gaps in ten are that long, to a tenth, or two or three times it, as when a beat was missed, and the reads at that pace fill two thirds of the time from the first to the last. A burst does not pass, however long, nor a burst and a late read;
- the access log shows no write the app took from it (answered 2xx, or with a redirect). A check, or a scanner that only looks, sends none.

What else it did is on its line: other traps, and other requests if an access log was read. That says how it came, not whose it is: a pace is the client's to choose, so the report proposes and you decide. A client the allow file names is left out, and counted.

A client is told by the highest level it reached since it was last released, not by its last alert: one that was confirmed and came back after `--ttl`, or after a restart, as a suspect is still listed as confirmed.

The access log has addresses and the alert log [clients](clients.md#client-identity); `report` names the client of an address as `serve` does, so an IPv6 /64, an IPv4 client reached over NAT64 and an IPv4-mapped address are each joined to their alerts. Times are UTC.

What a client sent is shown as text: a path, method or User-Agent with a control character, an escape sequence or bytes that are no UTF-8 has those written as their codes (`\u001b`), so a request cannot redraw your terminal or forge a line of the report. Nor can it bury what it did under what it asked for in vain: a refusal is counted by its status and keeps no path, a stretch keeps 2000 kinds of read and 2000 kinds of write apart and says how many requests were past that, and every kind of write the app accepted is listed, also below the eight rows shown. A line of a log that is longer than a mebibyte is no line `serve` wrote: it is passed over and counted, not held.

### A page to share

```sh
baitwire report --html incident.html
baitwire report --client 203.0.113.24 --html incident.html --redact
```

`--html` writes the same account as one page to open in a browser, to attach to a ticket or to print. At the top it has the line that matters most (`203.0.113.24 used the fake secret from /.env 40 s after reading it.`), the time the logs cover, and how many clients are confirmed, suspect and normal. Then each client above normal has:

- **a line to look at**: a mark for each trap it read and for each fake secret that came back, over a band for each stretch: before any signal, as a suspect, once confirmed. Each band has a scale of its own, so ten seconds of attack after a quiet day can still be read;
- **a timeline**: the first request, each trap with the ids of the fake secrets it gave, each fake secret that came back with the trap it is from, how long after it was given and on which request, and each change of level. The same signal at the same path is counted on one line until the level changes;
- **what the app answered** in each stretch, as in the text;
- **what blocking changes**: the requests blocking refused, and those `--policy block`, `--block-from trail` and `--block-from suspect` would have refused. Logs from before `serve` marked requests are counted by the times of the alerts, and the page says so.

The alert log does not keep in which header or field a fake secret was sent, so the page tells the request, and that it was in the path where it was.

With no `--client`, the page shows at most 50 confirmed clients and 20 suspects, says how many it left out, and only counts the clients no alert names. A client's timeline has at most 60 lines that change no level, and a text from the logs is cut at 240 characters.

Nearly all the text in the logs was sent by an attacker. On the page it is text only: never a link, a style or a script. The page has no script, loads nothing from anywhere, and carries a `Content-Security-Policy` that forbids both. The file can be read by you alone until you change that, and `--html` does not write over a file that is no HTML page.

**Outside your team, add `--redact`.** Without it the page has addresses and paths as the report prints them. With it, it leaves out what [`--export`](#handing-an-incident-on) does, by the same rules: each client is its network, and what in a path is not plainly a name is cut to its ends. The page ends with that list. Query strings are on neither.

### Handing an incident on

The report is for your terminal: it names the client's address and quotes the paths it sent. `--export` writes one client's part of the logs for someone else: a colleague, a ticket, the people who run the client's network.

```sh
baitwire report --client 203.0.113.24 --export md > incident.md
baitwire report --client 203.0.113.24 --export json > incident.json
```

What the file does not hold:

- **The query strings of the client's requests.** No name and no value of one, whatever the access log kept.
- **Secrets.** A part of a path is given whole only when it is plainly a name: at most eight characters, or words of letters joined by `-`, `_` and dots, each word of one case or capitalised and at most fourteen letters. Any other part is cut to its first and last four characters: `/api/key/4f9c…5a41`. That cuts dates and slugs with digits too (`/day/2026…2-13`): whoever sends a secret chooses what it looks like, so the export does not guess. An id of a fake secret is cut the same way, in an alert's `ids` and where `serve` wrote it into a path (`/api/key/[4f9c…1e8d]`), and so is a method that is no plain one. The path of a trap is your own bait and stays as the plan has it.
- **Ids in the paths the app answered.** Those paths, and the first request, are given by their shape, as in the report: `/api/teams/*/day/*`.
- **The address.** The client is its network: the /24 of an IPv4 address and the /32 of an IPv6 one, which is about what a registry tells of who holds it. `--show-address` gives the client as `report` names it, an address or the /64 of an IPv6 one, which you need when you write to the network's own abuse desk.
- **Who else is in its alerts.** Another client, whose fake secret this one sent or who sent one of this one's, is given as its network, with `--show-address` too. The host the client asked for and the name of your `serve` are gone.
- **How to release the client**, which the report ends with.

What it does hold, so read it before it leaves your hands:

- the words of a path (`/api/teams/engineering`), which name what your app is made of and, in some apps, people or customers;
- parts of eight characters or fewer, whatever they are;
- the client's `User-Agent`, whole: it is the client's to write, a URL with a query string too.

The file ends with this list.

`md` is a page: the client, its level, when it was confirmed and how many write requests the app accepted, then the timeline in the report's own words inside a block that nothing the client sent can end, so a path cannot write a link or a heading into the page. `json` is the same for a program:

| Field | Meaning |
|---|---|
| `schema` | `1`. A field may be added without a new number; one that changes its meaning gets a new one |
| `generated`, `baitwire` | When the file was written, and the version that wrote it |
| `client`, `address_masked` | The client's network, or its address with `--show-address`, and which of the two it is |
| `level`, `highest_level` | After its last alert, and the highest since it was last released |
| `first_alert`, `last_alert`, `confirmed` | Times, UTC; `confirmed` is its first confirmation, absent if there was none |
| `timeline` | The alerts in order, each with `ts`, `signal`, `from`, `level`, `trap`, `method`, `path`, `ids` and `count`, the alerts the line stands for: itself and those `serve` [left out](logs.md#alert-log) before it. At most 5000; `timeline_cut` counts the rest |
| `requests` | From the access log, absent when none was read: `total`, `for_traps`, `first` and `last` (absent when it sent none), `user_agents`, and `stretches`: before any signal, as a suspect and once confirmed, each with what the app `answered` (method, path by its shape, status, count), what it `refused` by status, `writes_accepted` and `writes_redirected`. Requests a sensor's tap saw as copies are in `answered` with `"copy":true` and the status 0, which is not known, and counted in `copies`, the writes among them in `writes_seen_as_copies`. Those `serve` gave back to a Next.js app are there with `"given_back":true` and the status 0, and counted in `given_back` and `writes_given_back` |
| `left_out` | What this file does not hold, in words |

It ends with 2 when the logs hold nothing of the client.

## watch

Follows the alert log and writes each alert as a line: the time, the client, its level or the rise it just made, and what it did. Ctrl-C ends it.

| Flag | Default | Meaning |
|---|---|---|
| `--alert-log` | `alerts.jsonl` | The alert log that `serve` writes. One that is not there yet is waited for. `-` is standard input: the output of `serve`, piped in, of which every alert is shown as it comes and the access log's lines are passed over |
| `--last` | `10` | How many of the alerts already in the file to show before following it. It does not apply to standard input: there, say how far back to start with `docker logs --tail` or `journalctl -n` |
| `--live` | off | A full screen instead of lines: [below](#the-live-screen) |
| `--still` | off | With `--live`, nothing on the screen moves |

```text
alerts.jsonl: 3 alerts so far. Ctrl-C stops.
time UTC  client           level                 what it did
23:29:16  203.0.113.24     normal -> suspect     read the trap /.git/config
          A hint: scanners and crawlers ask for such paths too.
23:29:16  203.0.113.24     suspect               read the trap /.env
23:29:29  203.0.113.24     suspect -> confirmed  sent back a fake secret made for it alone, on GET /api/internal/export
          Proof: that value was made for this client alone.
          since its first alert the app answered 16 of its requests
          what it did, and what the app answered it: baitwire report --client 203.0.113.24
```

It reads the file and nothing else, so it runs beside `serve` or over a copy that grows, and it looks twice a second. A log that is rotated or cut short is read again from its start. Where the logs go to standard output:

```sh
docker logs -f --tail 0 baitwire 2>/dev/null | baitwire watch --alert-log -
journalctl -fu baitwire -n 0 -o cat | baitwire watch --alert-log -
```
 For a pager or a chat channel, use [`--webhook`](#serve): `watch` is for the terminal you have open.

### The live screen

`baitwire watch --live` shows who took the bait on one screen: the clients, confirmed ones first, and the story of the one you choose. Up and Down (or `k` and `j`) choose, `q` or Ctrl-C ends it. Until you choose, the top client's story is shown, so a new confirmation is on the screen by itself.

```text
   client        level           last alert   what it did
 › 203.0.113.24  ● confirmed     23:29:29     sent back a fake secret made for it alone
   198.51.100.9  ○ suspect       23:12:40     read the trap /.env

 203.0.113.24  User-Agent "python-httpx/0.29"
 23:29:16    ○ read the trap /.git/config                                                   suspect
 23:29:20    ◐ went on to a second trap, /backups/app.env                              on the trail
 23:29:29    ● sent back a fake secret made for it alone                                  confirmed
               on GET /api/internal/export
               Proof: that value was made for this client alone.
```

Above them the last four traps that were read hang from a wire into the water. A client that reads one is a fish that nibbles and swims on. One that sends back a fake secret of its own is hooked, and the bell rings. The bell is for proof alone: scanners ask for `/.env` all day.

- It reads the alert log and nothing else, a file or standard input, as `watch` does. If what feeds the pipe asks for a password, as `sudo` does, the screen waits until that is done; a login that asks only later, as `ssh` over a slow line may, is better done before. So a level is the one the client's last alert led to, and the screen shows when that was: the log does not say that a level ran out, or whether the client is blocked now. [`clients`](#clients) asks `serve` that. A client that is released leaves the list.
- What was in the log before moves nothing. An alert that leaves its client at `normal` is not on this screen; `watch` without `--live` shows it.
- It holds up to 1,000 alerts and lets go of trap reads first, of proof last. `baitwire report --client` tells a story whole.
- It needs a terminal of at least 80 columns and 24 rows, on Linux or macOS, and says so where it cannot be drawn. In a container, give it a terminal: `docker run -it`, `docker exec -it`. `NO_COLOR` turns its colours off. For a screen reader, use `watch` without `--live`.

## rehearse

Shows a trap firing, as step 5 of [`init`](#init) does, for a plan that is already there: to see it again, to try `--policy block`, or to show someone what baitwire does.

| Flag | Default | Meaning |
|---|---|---|
| `--upstream` | none, required | URL of the running application |
| `--plan` | `baitwire-plan.json` | The trap plan |
| `--secret-file` | `baitwire-secret` | The deployment secret the plan's fake values are made with |
| `--public-url` | none | URL clients reach the app at, if its host is not the upstream's, as for [`serve`](#serve) |
| `--policy` | `observe` | What the client gets once it is confirmed, as for `serve`: `observe` or `block` |

It starts a proxy of its own on a loopback port, with the plan and the secret, and sends it what an attacker sends: an ordinary request, `robots.txt`, a trap, and then the fake secret from that trap. With `--public-url` it asks under that host and scheme, as a client's request reaches `serve` through your web server, so an app that checks them answers as it would. After each it prints the answer, the alert, and the client's level. That proxy keeps its alerts in memory and ends with the command: a `serve` that is running is not asked anything, no alert log is written, and no client stays marked.

The app has to be up: a trap answers only while the app beside it does.

## demo

Shows baitwire at work to someone who has only installed it. It needs no app, no plan and no other program.

| Flag | Default | Meaning |
|---|---|---|
| `--policy` | `observe` | What the client gets once it is confirmed, as for `serve`: `observe` or `block` |
| `--live` | off | An attack on [the live screen](#the-live-screen) of `watch`, a request every two seconds. It stays until `q` |
| `--still` | off | With `--live`, nothing on the screen moves |

It starts a small shop that is built in, proposes a plan for it as [`scan`](#scan) does with the `generic` profile, and puts a proxy in front of it. Then it plays the attacker as [`rehearse`](#rehearse) does, and prints what [`report`](#report) makes of the alert log and the access log that proxy wrote. With `--live` the attacker reads one trap more, so that [the trail](../alerts.md#a-suspect-that-follows-the-trail) is seen too, and there is no report. `--policy` makes no difference on that screen.

Both listen on loopback ports of their own. The plan, the secret and the two logs are in a folder under the system's temporary directory, which is removed when the command ends, also when it is interrupted. Nothing in the folder it is run from is read or written.

## health

Asks a running `serve` how it is, through its [admin listener](admin.md), and says it in a line. The image holds nothing but baitwire, so this is also what a container's health check runs.

| Flag | Default | Meaning |
|---|---|---|
| `--admin` | `127.0.0.1:9091` | `serve`'s admin listener, as its `--admin` names it |
| `--alive` | off | End with 0 whenever `serve` answers, also when it names a problem. For a check that restarts what fails it: a restart mends neither the app nor the webhook |
| `--timeout` | `3s` | How long `serve` has to answer |

```text
$ baitwire health
ok: up 3h12m5s, 1204 requests, the app takes connections, the webhook last took a message at 2026-12-18 10:02 UTC

$ baitwire health
degraded: up 3h14m9s, 1210 requests
  the app takes no connection at 127.0.0.1:3000: connect: connection refused
```

| Status | When |
|---|---|
| 0 | `serve` answered and named no problem |
| 1 | It named one, on the lines after the first: the app takes no connection, the last message to the webhook was not delivered, or [a proxy in front is not named](clients.md#a-proxy-that-is-not-named) |
| 2 | No answer in `--timeout`, as from a `serve` that hangs or is gone, or something else answered there |

## webhook

Asks a running `serve` about its webhook, through its [admin listener](admin.md). With no flag it says how the deliveries went.

| Flag | Default | Meaning |
|---|---|---|
| `--admin` | `127.0.0.1:9091` | `serve`'s admin listener, as its `--admin` names it |
| `--test` | off | Send a test message now, and say whether the webhook took it. One that arrives also ends the problem a failed delivery made in [`health`](#health) |
| `--resend` | off | Queue again the alerts that were not delivered and that `serve` still holds. With `--test`, only if the test message arrived |
| `--timeout` | `30s` | How long `serve` has to answer. A test message waits for the webhook, which has 5 s, and a mail server 25 s |

```text
$ baitwire webhook
delivered 3, failed 2, dropped 0
last delivery 2026-12-18 09:15:44 UTC
last failure  2026-12-18 10:01:58 UTC: it answered 404 Not Found
2 alerts not delivered and still held: baitwire webhook --resend sends them again

$ baitwire webhook --test --resend
the webhook took a test message: look for it where you read
queued 2 alerts again; baitwire webhook says how it went
```

It ends with 1 when the last message, or the test, was not delivered, and with 2 when `serve` does not answer or runs without `--webhook`.

`serve` holds the last 256 alerts the webhook did not take, in memory, and a restart forgets them. When there are more, the oldest that confirmed no client goes; one that confirmed a client goes only for another that did. An alert that is sent again and fails again is held again, and gets another line in the log. The [alert log](logs.md#alert-log) has every alert, and says which of them the webhook did not take.

## clients

Lists the clients `serve` holds above normal, and releases one. It asks the [admin listener](admin.md), so `serve` must run with `--admin`.

| Flag | Default | Meaning |
|---|---|---|
| `--release` | none | Set this client back to normal, so it reaches the app again: an address, or an IPv6 client's prefix as listed |
| `--all` | off | List every client above normal. Without it, the 200 with the latest signal are listed, and the rest counted |
| `--admin` | `127.0.0.1:9091` | `serve`'s admin listener, as its `--admin` names it |

```console
$ baitwire clients
client        level      now                          because                                                  until
203.0.113.24  confirmed  blocked, 17 requests refused  sent back a fake secret of its own (alert 9d1c0e55a7b2)  2026-12-08 13:30:45 UTC, in 22h 10m
198.51.100.9  suspect    served 3 requests             read the trap env (alert 4c1a77e09b3d)                   2026-12-08 09:02:11 UTC, in 17h 41m

2 clients above normal, 1 blocked. Each goes back to normal at its "until" unless a signal renews it, or now with: baitwire clients --release CLIENT
$ baitwire clients --release 203.0.113.24
released 203.0.113.24: it is at normal and reaches the app again. The alert log has a line for it.
```

Of a sensor with [a tap](../deploy.md#a-tap-copies-of-the-other-requests), "now" also says how many of the client's requests were `seen as copies`: `serve` answered none of those.

The `alert` is the `id` of a line in the alert log, which has the request; [`report --client`](#report) tells the whole visit. "renewed when it ..." stands where `serve` read the level back from a log that no longer held the line that raised it. Where `serve` does not block, the list ends with what blocking would have refused of the clients listed, since each one's level began:

```text
Not blocked: 43 requests of 1 client were passed on to the app while it was confirmed. With --policy block those get its not-found answer.
Not blocked: 2 requests of 1 client were passed on while it was on the trail: read a trap, and went on from it. With --block-from trail those get the not-found answer too.
Not blocked: 6 requests of 2 clients were passed on while they were suspect. With --block-from suspect those get the not-found answer too.
```

The last line counts the one before it too. A client [on the trail](signals.md#the-trail) is listed as `suspect, on the trail`, with the alert that put it there.

Of a client whose fake secret came back from others, "because" ends with `its value was used by another address:` and which, at most five. It raises no level; often it is one attacker that changed its address.

A client whose level has run out, or that was released, is no longer listed, and its requests are not in these lines: [`report`](#report) and the metric `baitwire_app_requests_above_normal_total` count those too.

A release lasts until the client's next signal: a client of your own that reads traps on a schedule is confirmed or suspect again at its next visit, so let it through for good with [`allow`](#allow). `clients` ends with 1 when `--release` names a client that the admin listener says was not above normal, and with 2 when `serve` does not answer, or when what answers is not its admin listener.

## allow

Lets a client of your own through for good: an uptime check, a scanner, the address you test from. It adds a line to the allow file, with a note, and has a running `serve` read the file again through its [admin listener](admin.md). From then on the client goes straight to the app: no trap answers it, and nothing it does raises an alert.

| Flag | Default | Meaning |
|---|---|---|
| `--add` | none | The client: an address or a CIDR range, as `report` and the alert log name it. An IPv6 client is listed by its prefix (`2001:db8:1:2::/64`), which lets every address in it through. A range is named as it is: `203.0.113.7/8` is refused, since it is `203.0.0.0/8`, and so is a range of every address |
| `--note` | none | What the client is, at most 200 bytes. Asked for with `--add`: the file outlasts whoever knew whose address it was |
| `--file` | `baitwire-allow.txt` | The allow file, as `serve`'s `--allow-file` names it. `-` writes the new line to standard output and does nothing else, for a file kept where this command cannot write |
| `--admin` | `127.0.0.1:9091` | `serve`'s admin listener, as its `--admin` names it. Empty to leave `serve` alone: it reads the file at its next start, or on `SIGHUP` |

```text
$ baitwire allow --add 203.0.113.7 --note "the uptime check"
added to baitwire-allow.txt: 203.0.113.7	the uptime check, added 2026-12-18
baitwire-allow.txt lets these through, with no traps and no alerts:
  203.0.113.7   the uptime check, added 2026-12-18
  10.20.0.0/16  the office
released, since the list now covers it: 203.0.113.7
```

Without `--add` it has `serve` read the file again and lists what is then in force, which is the way to apply a change made in an editor. It ends with 2 when `serve` does not answer, runs without `--allow-file`, did not take the file, or reads another file than the one the line went to, as when the command runs in another folder than `serve`; the line that was added stays added, and the message says which of these it was.

**The file** is text, a client a line: an address or a CIDR range, then whatever you note of it. A line that starts with `#` is a comment. It holds at most 4096 lines of clients; name a range in place of its addresses. Lines may end as any editor ends them.

```text
# clients that go straight to the app
203.0.113.7	the uptime check, added 2026-12-18
10.20.0.0/16	the office
```

- **One line that cannot be read, and none of the file is taken.** `allow --add` then adds nothing and names the line. A running `serve` keeps the list it has. A range of every address (`0.0.0.0/0`) is such a line.
- **A file that is gone is not an empty one.** While its list has entries, `serve` keeps them and says that the file is not there: an editor that saves by removing the file must not lift the list for a moment. To let nobody through, leave the file empty. A file that is cut short while it is saved cannot be told from one that was meant so, so save it whole, as an editor does, or by writing a new file and renaming it.
- **A client is named as the alert log names it.** An IPv4 client that reaches the app through NAT64, 6to4 or Teredo is its IPv4 address there ([client identity](clients.md#client-identity)), and that address in the file lets it through whichever way it comes. `--allow` goes by the address of the connection alone.
- **A client above normal that the file now covers is released**, with its `released` line in the alert log, so a restart with `--keep-levels` does not bring its level back. A client of which the file names one address only, as one address of an IPv6 /64, is not: the rest of it is still watched.
- **Taking a line out** makes the client meet the traps again from the next reading of the file.
- **Whoever can write the file can let any client through.** Keep it writable by you alone, as the plan. The admin listener only has `serve` read it again: it takes no entry, so an account on the machine that reaches the listener cannot add one.
- `--allow` still works, and the two add up. `--allow` is for what is known when `serve` starts; a change to it takes a restart.

## edge

Writes the piece of an edge's configuration that sends the plan's trap paths, and no other request, to `serve`: [sensor mode](../deploy.md#sensor-mode-only-the-trap-paths), for a site that will not have a proxy in front of every request. It prints to standard output and changes nothing.

| Flag | Default | Meaning |
|---|---|---|
| `--for` | none | What routes the requests: `nginx`, `caddy`, `worker` (a Cloudflare Worker), `nextjs` (the `proxy.ts` of a Next.js 16 app); on Kubernetes `ingress`, `httproute`, or `helm` for the chart's values; or `paths` for the bare list, a path a line, for an edge of another kind |
| `--plan` | `baitwire-plan.json` | The trap plan. Each trap's path is routed, without the query some are for, and `/robots.txt` where the plan adds to it |
| `--to` | `127.0.0.1:8080` | Where `serve` listens, as the edge reaches it: `HOST:PORT` for nginx and Caddy. For a Worker and Next.js it is asked for, as `https://HOST`. For an Ingress or an HTTPRoute it is baitwire's Service and its port, `baitwire:80` if left out |
| `--app` | none | Where the app listens, as `HOST:PORT`, for nginx and Caddy. With it a trap path's request goes to the app while `serve` cannot be reached: the app's own `robots.txt`, and its not-found answer where a trap was. Without it those paths answer 502 meanwhile |
| `--edge-secret` | none | For nginx and Caddy: the file [`serve --edge-secret`](#serve) names. The piece then sends that secret and so holds it: keep it mode 0600. Caddy takes it without `--app` only, since the app would be sent it too. A Worker and Next.js read theirs from `BAITWIRE_EDGE_SECRET` when they run, and are made without the flag |
| `--client-ip` | none | For Next.js, which needs it: where the app finds the client's address, which `serve` then believes. `vercel`, `last-xff`, `header:NAME` or `none`: [which one](../deploy.md#the-clients-address) |
| `--tap` | none | Where `serve`'s [`--tap`](#serve) listens: every request but those for the trap paths is then copied there too. For nginx an address and port, as `127.0.0.1:8091`. For an HTTPRoute baitwire's Service and the port it has for the tap, as `baitwire:8091`. Refused for the others: [why](../deploy.md#a-tap-copies-of-the-other-requests) |
| `--host` | none | For an Ingress or an HTTPRoute, which need it: the site's name, as the app's own Ingress or route has it, `shop.example` or `*.shop.example`. Rules with no name would be for every site the controller serves |
| `--class` | none | For an Ingress: its `ingressClassName`, as the app's own Ingress has it |
| `--tls` | none | For an Ingress: the Secret with the site's certificate, as the app's own Ingress names it. It needs `--host` |
| `--gateway` | none | For an HTTPRoute: the Gateway the site is on, as `NAME`, or `NAMESPACE/NAME` for one of another namespace |

```text
$ baitwire edge --for nginx --app 127.0.0.1:3000 > /etc/nginx/baitwire.conf
$ baitwire edge --for paths
/.env
/.git/HEAD
/api/internal/export
/robots.txt
```

- **nginx** gets a `location = PATH` for each path, to include in the `server` block. Each sets `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto` itself. A path that ends in a slash is routed without it as well, where nginx would else answer with a redirect of its own. With `--app`, a request goes to the app only where no connection to `serve` was made.
- **nginx with `--tap`** also gets a `mirror` for the server block, the location that sends the copy, with the client's address and the path as it was sent, and `mirror off` in each trap's location. The copying location's name has no slash at its start, so no client can ask for it and be told by nginx's own 404 that it is there.
- **An export endpoint with [a value in its path](../traps.md#rules)** is routed by its shape in nginx, Caddy, a Worker and Next.js: `/api/internal/tenants/`, one folder's name, `/export`. Nothing else below that folder goes to `serve`, nor a path with `..` or an encoded character in it, so the site's own rules there stay in force. In nginx that is a `location ~`, so include the file before the site's own locations with a pattern: the first that matches is taken. `--for paths` lists it as the plan has it, `/api/internal/tenants/{tenant}/export`. For an edge of another kind, write `{tenant}` as `[A-Za-z0-9_~-][A-Za-z0-9_.~-]*`, matched against the path as it was sent.
- **On Kubernetes that endpoint is routed by its folder,** as a prefix: an Ingress takes no pattern, and an HTTPRoute's is not in every controller. `serve` passes what is no trap there on to the app, past the site's own route. So rules the site has for that folder, as a login or an address list, must be repeated on this route, and the controller must resolve `/../` in a path before it picks one. What `edge` and the chart write says so. Two things narrow it: `scan` draws this form only where the app has nothing at that folder or below it, which `check` asks the running app too; and `serve --sensor` answers 400 to a path there with a `.` or `..` folder, or with an encoded dot, slash or backslash, in place of passing it on.
- **Caddy** gets one matcher and a `handle` for it, to import first in the site block. It matches the request as the client sent it, to the letter, before any `try_files` or `rewrite` of the site's. With `--app`, the app is a second upstream that Caddy takes while `serve` is down, for five seconds at a time.
- **A Worker** holds the paths as a set, sends a request for one of them to `serve`, and every other to your origin with `fetch(request)`. The secret it sends is its binding `BAITWIRE_EDGE_SECRET`.
- **Next.js** gets a `proxy.ts` whose `matcher` is the trap paths. It sends their requests to `serve` with the secret in `BAITWIRE_EDGE_SECRET`, and leaves them to the app while `serve` is away. [The guide](../deploy.md#a-nextjs-app-as-the-edge) says how to add it to a `proxy.ts` the app has.
- **A [service that answers a folder](../traps.md#where-a-fake-key-is-tried)**, as `/svc/llm/*`, is routed by its shape too in nginx, Caddy, a Worker and Next.js: the folder and plain names below it, and no path with `..` or an encoded character in it. An object whose name is sent encoded so goes to the app. An Ingress and an HTTPRoute take the folder as a prefix; below it `serve` answers all itself, and refuses with a 400 what the app may read as a path outside it.
- **An Ingress** (`--for ingress`) is named `baitwire-traps` and has one `Exact` path for each trap path (a `Prefix` for an export endpoint with a value in its path and for such a service, see above), with baitwire's Service behind it. It goes beside the app's own Ingress, in the namespace of baitwire's Service. It carries `traefik.ingress.kubernetes.io/router.priority: "100000"`: Traefik orders rules by their length, and a short exact path would else lose to the site's `/`. Other controllers do not read it. Every name in it is written in quotes, so that a class called `123` stays a name.
- **An HTTPRoute** (`--for httproute`, with `--gateway`) has an `Exact` match for each path (`PathPrefix` for an export endpoint with a value in its path and for such a service), eight to a rule. A route holds sixteen rules: above 128 paths `edge` writes nothing and says so. With `--tap` its head holds a `RequestMirror` filter to add to each rule of the app's own route, where the other requests go; the trap route is the same with it or without.
- **The chart's values** (`--for helm`) are `sensor.enabled: true` and the paths, for `helm upgrade -f`: the chart then runs `serve --sensor` and writes the Ingress or the route itself. It takes no `--to`.
- **A path that a controller may not take as it is written** is refused for these three: one with `%` or a character outside `A-Z a-z 0-9 / . _ ~ - ! $ & ' ( ) * + , ; = : @`, with an empty part or a part that is `.` or `..`, or longer than 1,024 bytes. [The guide](../deploy.md#on-kubernetes-the-ingress-controller-as-the-edge) has the set-up and what was tried.
- **The head of each piece** names the command that made it, with its `--to` and `--app`. `--to`, `--app` and a trap's path are refused where they hold a character that would not stand in the configuration as a plain part of it.
- **Make it again when the plan changes.** A trap whose path is not routed is never served, and [`check --served`](#check) through the edge says which.
- **A path that an nginx or Caddy configuration would read as more than a path** is not written: one with a space, a quote, `;`, `{`, `$`, `*`, `#` or `%` in it. `edge` then names the trap and writes nothing.
