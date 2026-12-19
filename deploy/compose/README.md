# One recipe: Docker Compose, with Caddy in front

[Deploying](../../docs/deploy.md) describes many ways to run baitwire. This is
one of them, worked through from install to taking it out again:

```text
client -> front (Caddy: TLS, the client's address) -> baitwire -> app
                                                   \-> app, while baitwire takes no connection
```

Only the front is published. baitwire believes the front's `X-Forwarded-For`
and nobody else's, runs read-only with no capabilities, and keeps its alert
log in a volume. If baitwire stops, the site stays up without it.

| File | What it is |
|---|---|
| `compose.yaml`, `Caddyfile` | The three containers and the front's configuration |
| `compose.nginx.yaml`, `nginx.conf.template` | The same with [nginx as the front](#with-nginx-as-the-front) |
| `shop/` | The sample app: one page, which nginx serves as a file |
| `setup.sh` | Makes the plan, the secret and `.env`, and starts it |
| `preflight.sh` | Checks the running recipe before clients come |
| `switch.sh` | Takes baitwire out of the path, and puts it back |
| `logs.sh` | `watch` and `report`, on the logs the container wrote; `health`, `metrics`, `webhook`, `clients` and `allow`, from serve itself |

It needs Docker with Compose v2.24 or later, on Linux, and `curl` for
`preflight.sh public`. Unless `.env` names an image, `setup.sh` builds one
from this checkout, as `baitwire:local`, the first time it runs; to use a
release instead, put `BAITWIRE_IMAGE=ghcr.io/dogukank/baitwire:VERSION` in
`.env` first, as `BAITWIRE_IMAGE=ghcr.io/dogukank/baitwire:v0.1.2`.

## Try it with the sample app

```sh
cd deploy/compose
./setup.sh          # the plan, the secret, .env, and the three containers
./preflight.sh      # is it right? see below
./switch.sh off     # baitwire out of the path; ./switch.sh on puts it back
```

It listens on ports 80 and 443 of the host. To try it beside something that
has those, write other ports to `.env` before `setup.sh`:

```sh
printf 'HTTP_PORT=127.0.0.1:8088\nHTTPS_PORT=127.0.0.1:8443\n' > .env
```

`docker compose down -v` removes the containers, the network, the alert log
and the certificates Caddy got. The plan and the secret stay in `baitwire/`.

## With your own app

Start in a fresh copy of this folder, or after `docker compose down -v` and
with `baitwire/plan.json` moved away: the sample's plan is not your app's,
and `setup.sh` never replaces a plan.

1. In `compose.yaml`, put your app in place of the `app` service, under the
   same name. If it listens on another port than 80, say so in `.env`:
   `APP_ADDRESS=app:3000`. It needs no published port.
2. Run `setup.sh` with your app's source and the address your users type:

   ```sh
   ./setup.sh --dir ~/src/shop --public-url https://shop.example
   ```

   It reads the source as `baitwire scan` does, writes `baitwire/plan.json`
   and `baitwire/secret`, and sets `SITE=shop.example`, for which Caddy gets
   a certificate by itself. **Keep `baitwire/secret` across deploys and back
   it up**: fake secrets already handed out are checked against it.
3. Run `./preflight.sh`, and then `./preflight.sh public https://shop.example`.

What `.env` may hold. A value is written plain: no quotes around it, and no
comment after it.

| Setting | Default | Meaning |
|---|---|---|
| `SITE` | `:80` | The front's site address: a host name for HTTPS, or `:80` for plain HTTP |
| `PUBLIC_URL` | `http://localhost` | The URL clients use, as `serve`'s `--public-url` |
| `PROTO` | `http` | Its scheme: `setup.sh` writes it |
| `APP_ADDRESS` | `app:80` | Where the app listens, as the other containers reach it |
| `POLICY` | `observe` | `observe` only alerts; `block` cuts a confirmed client off. Start with `observe` |
| `EXTRA_FLAGS` | none | More flags for `serve`, as for [alerts](#alerts) |
| `UPSTREAM` | `baitwire:8080` | Where the front sends requests: `switch.sh` writes it |
| `FALLBACK` | the app's address | Where it sends them [while baitwire takes none](#when-baitwire-stops) |
| `HTTP_PORT`, `HTTPS_PORT` | `80`, `443` | The host's ports for the front |
| `BAITWIRE_IMAGE` | `baitwire:local` | The image; `setup.sh` builds the default from this checkout |
| `FILES_GID` | set by `setup.sh` | The group the container reads `baitwire/` through |
| `COMPOSE_FILE` | `compose.yaml` | `compose.yaml:compose.nginx.yaml` for nginx as the front |

After a change to `.env`, `docker compose up -d` starts what the change
touches again. `setup.sh` builds the image once: after you update this
checkout, `docker compose build baitwire` and `docker compose up -d` put the
new baitwire in.

## Preflight

```text
$ ./preflight.sh
1. check
  ok    passed: 7 traps and 2 robots.txt entries checked; served at http://front:8081, nothing set the traps apart from the app
2. two clients
  ok    /.env is the same to one client both times
  ok    two clients (10.89.77.131, 10.89.77.130) get different fake secrets
  ok    no header says that a cache answered for /.env
3. a test alert
  ok    10.89.77.131 sent a fake secret back and is confirmed: the alert is in the alert log
  note  no webhook is set: nobody is told unless ./logs.sh watch is open (README.md, Alerts)
4. client addresses
  ok    each is known by its own address (10.89.77.131 confirmed, 10.89.77.130 suspect), not the front's
5. health
  ok    up 11s, 46 requests, the app takes connections

preflight passed
```

It ends with status 0 only when no line says `FAIL`. A line that says `look`
is for you to judge: with rootless Docker there is one under part 4, about
the addresses of visitors from outside. What each part asks:

1. **check.** [`baitwire check --strict`](../../docs/reference/commands.md#check)
   against the app and, through the front, against the traps as they are
   served. `conflict` and `could not judge` both fail here: the lines above
   them say what to change, or which paths to compare with your routes.
2. **Two clients.** Two containers, each with an address of its own, read
   the same trap through the front. Each must get the same file both times,
   and the two must get different ones. If they get the same, a cache
   answered, or baitwire takes the front's address for every client's.
3. **A test alert.** One of the two sends a fake secret from the trap back,
   as an attacker who uses what it found does. baitwire must hold it
   `confirmed`. With a webhook set, this is the moment a message arrives:
   look for it.
4. **Client addresses.** baitwire must know each client by its own address,
   and hold no level for the front's.
5. **Health.** What [`baitwire health`](../../docs/reference/commands.md#health)
   says of serve: the app takes connections, and the webhook, if one is
   set, took the message of part 3. A webhook that refused it, or that
   nobody listens at, fails here with its answer. It cannot say that the
   message is where you read: that is the look of part 3.

The test's clients are released at the end, so no address stays marked.

**Through the public address.** The first run asks from inside the Compose
network, so it does not pass your CDN, your firewall or Docker's port
forwarding. Once the site is reachable:

```sh
./preflight.sh public https://shop.example
```

It runs `check` against the traps as clients get them, reads a trap twice,
looks for a cache's headers on the answers, and says which address baitwire
saw this machine as, found by a name the request carried. That address must
be this machine's own public one. If it is the CDN's or a proxy's, see
[Behind Cloudflare, or another CDN](../../docs/deploy.md#behind-cloudflare-or-another-cdn).
If it is an address of the Compose network, Docker hides where connections
come from, as rootless Docker's port forwarding does, and every visitor is
one client: see [With Docker](../../docs/deploy.md#with-docker). If baitwire
did not see the request at all, something in front answered for it.

One machine cannot see that a second client gets a trap of its own through a
CDN, and a cache that stores an answer on its first request shows no header
yet. So the command prints the start of a checksum, and one line to run from
another network, a phone's hotspot will do: the two must differ.

## When baitwire stops

baitwire is in the path of every request, so without a way around it the
site would stop with it. Here the front has one: a request that finds no
baitwire to connect to goes to `FALLBACK`, which is the app itself. The
front decides that for each request and remembers nothing, so baitwire is
back in the path with the first request after it listens again. While it is
gone, a request waits a quarter of a second at most before it goes on.

```text
$ ./preflight.sh failover
Stopping baitwire: the front should send requests to app:80 meanwhile
  ok    the site answers without baitwire: HTTP/1.1 200 OK
        meanwhile there are no traps, no alerts and no blocks
Starting baitwire again
  ok    baitwire is back in the path: it answers for the trap again
```

**What is lost meanwhile:** the traps (their paths are the app's to answer,
so they are not found), every alert, and every block: a client that
`--policy block` had cut off reaches the app again. When baitwire is back,
it reads each client's level from the alert log (`--keep-levels`, which the
recipe sets), so whoever was blocked before is blocked again.

**How you learn of it.** Nothing tells you by itself: a stopped baitwire
sends no alert, and Caddy, as it is set up here, writes nothing to its log
when the second address answers. Two ways:

- `./switch.sh status` ends with status 1 when baitwire should be in the
  path and did not answer for a trap. Run it from cron, every few minutes,
  and mail its output.
- `--webhook-digest 24h` sends one message a day while baitwire runs. A day
  without it means it does not.

With nginx as the front there is a third: its error log has a line for each
connection that failed, `upstream timed out ... while connecting to
upstream`, or `baitwire could not be resolved`.

`restart: unless-stopped` starts a baitwire that crashed again by itself.

**What a client cannot do to it.** The front must not take a failed request
for a failed baitwire. If it did, a client could cause one and have every
client's requests go around baitwire, a blocked client's too. An earlier
version of this recipe let the front count failures, with nginx's
`max_fails` and Caddy's `fail_duration`, and both could be made to: nginx by
a trap that holds its answer longer than nginx waits, Caddy by an upload
broken off half way. So neither front counts now. Only a connection that
could not be made sends a request on, and only that request.

Tried against both, with `POLICY=block`, as a client baitwire had blocked:
requests with a large body that baitwire does not read, a held trap given up
on, a trap held for 75 s, and 54 uploads broken off in different ways.
baitwire answered the next request every time. If you change the front's
configuration, keep it so.

**What it does not cover.** A baitwire that takes connections and then
answers nothing, as a process that hangs does, is not failed over: requests
wait (tried with `docker compose pause`). The container's health check
shows it: `docker compose ps` says `unhealthy` once three checks in a row
got no answer, 96 s after serve was stopped in its tracks in the trial, and
`healthy` again 26 s after it went on. Docker restarts nothing for that
mark, so have what watches your containers read it. A request that baitwire was
answering at the moment it was killed is lost: with eight clients asking
without a pause, that was 1 of about 8800 requests in three runs with Caddy,
and none of about 6700 in three with nginx. Not tried: more load than
baitwire takes. A connection it does not accept in time would go to the app.

**To have the site stop instead,** set `FALLBACK=baitwire:8080` in `.env`:
then there is nowhere else to go, and clients get the front's 502. That is
the choice if an unwatched site is worse for you than no site. With
`POLICY=block`, weigh it: whoever can stop baitwire gets around the block
as well.
[Limits](../../docs/limits.md#what-it-needs-from-the-deployment) says what
an attacker gains from either.

## Alerts

`./logs.sh watch` shows alerts as they come, and `./logs.sh report` tells
what each alerted client did and what the app answered it. Both run
baitwire's own commands in the container.

To be told when no terminal is open, put the webhook's address in a file,
which the container reads with the plan, and name it in `.env`:

```sh
printf '%s\n' 'https://hooks.slack.com/services/...' > baitwire/webhook
chmod 640 baitwire/webhook
echo 'EXTRA_FLAGS=--webhook @/etc/baitwire/webhook --webhook-level confirmed --webhook-digest 24h' >> .env
docker compose up -d
./preflight.sh      # part 3 sends a real message, part 5 says whether the webhook took it
```

`./logs.sh health` says the same at any time, with the app's side: whether
it takes connections. It ends with 1 when it names a problem and 2 when
serve does not answer, so a cron job can run it.
`./logs.sh metrics` prints serve's counts as Prometheus reads them
([the list](../../docs/reference/admin.md#metrics)).

When the webhook did not take a message, the alert log says so under the
alert's id, and serve holds the alert. After you have mended the address
(`docker compose up -d` reads the file again):

```sh
./logs.sh webhook --test --resend    # one message now and, if it arrives, the missed alerts
```

A restart forgets the held ones, and `docker compose up -d` after a change
is one: `./logs.sh report` still has every alert.

[When an alert comes](../../docs/alerts.md) covers Slack, Discord, Telegram,
ntfy and email, and what to do with an alert.

An uptime check or a scanner of your own that reads a trap raises an alert
each time. `./logs.sh report` names the clients that look like one, under
"On a schedule". Mark one once, and it goes straight to the app from then
on, with no restart:

```sh
./logs.sh allow --add 203.0.113.7 --note "the uptime check"
./logs.sh allow                      # who is let through now
```

The list is the file `baitwire/allow`, a client a line with your note. Edit
it by hand to take one out, then run `./logs.sh allow` to have serve read
it. If you make the file yourself, give it the mode of the others there
(`chmod 640 baitwire/allow`): serve reads it as a member of the folder's
group. Let through only what you know to be yours.

A client that is not yours to let through for good, and was raised by
mistake, is set back to normal by hand:

```sh
./logs.sh clients                    # who is above normal, why, until when, and whether blocked
./logs.sh clients --release 203.0.113.24
```

Where `POLICY` in `.env` is not `block`, the list ends with what blocking
would have refused so far: look at it before you turn blocking on.

The alert log is in the volume `alerts` and survives restarts; it is also
where baitwire reads each client's level from when it starts. The access log
is the container's output, of which Docker keeps 100 MB, as `compose.yaml`
sets it, and which Docker drops when the container is made anew, as
`docker compose up -d` does after a change that touches baitwire. `report`
reads what is left of it, so for a client from before then it has the alerts
and not the requests. To keep it longer, have a
[logging driver](https://docs.docker.com/engine/logging/configure/) ship it.

## Taking it out

```sh
./switch.sh off
```

The front is started again with the app's address, which takes about a
second, and the script asks what a client gets now: the app's page, and for a
trap's path the app's own answer, and whether baitwire saw that request.
baitwire keeps running, so `./logs.sh report` still reads what happened.
`./switch.sh on` puts it back, and `./switch.sh status` says which it is.

The choice is written to `.env`, so a later `docker compose up -d` does not
bring baitwire back by surprise.

To remove it for good: `./switch.sh off`, then take the `baitwire` and `tool`
services out of `compose.yaml`. Keep `baitwire/` if you may come back.

## With nginx as the front

```sh
echo 'COMPOSE_FILE=compose.yaml:compose.nginx.yaml' >> .env
docker compose up -d
./preflight.sh
```

The scripts work the same. nginx gets no certificate by itself: add a
`server` block for port 443 with yours to `nginx.conf.template`, and publish
the port in `compose.nginx.yaml`. An upload larger than 1 MB gets nginx's own
413 unless you raise `client_max_body_size` there.

## What was checked, and what was not

On 2026-12-17, with rootless Docker 29 and Compose v5 on Linux (arm64), with
the sample app, and with both Caddy 2.11 and nginx 1.30 as the front:

- `setup.sh` from an empty folder; `preflight.sh` passing; `switch.sh off`,
  `on` and `status`; `logs.sh watch` and `report`.
- On 2026-12-18, part 5 and the health check: `preflight.sh` passed with no
  webhook and with one that answers 200, and failed, with the reason, with
  one that answers 405 and one nobody listens at. `logs.sh health` and
  `metrics`. With serve stopped in its tracks (`SIGSTOP`), `logs.sh health`
  ended with 2 after 3 s and Docker said `unhealthy` after 96 s.
- `preflight.sh` failing as it should: with `--trusted-proxies` naming
  another address than the front's, with a sample app that answered every
  path with 403, and with a sample app whose file headers baitwire does not
  copy (Caddy's file server).
- `preflight.sh failover`, and eight clients asking without a pause while
  baitwire was stopped, and while it was killed, and started again: the
  numbers are [above](#when-baitwire-stops), and the slowest answer took
  0.28 s. A POST of 500 kB sent meanwhile arrived whole at the app's
  address. With `FALLBACK=baitwire:8080` the site answered 502, as asked.
- A blocked client's attempts to have the front go around baitwire, listed
  [above](#when-baitwire-stops): none did, after two that had.
- A baitwire that came back at another address: Caddy found it at once,
  nginx within two seconds.
- What each front sends on: the client's address in `X-Forwarded-For`, the
  host with its port, and on the inside port the public URL's scheme.
- `preflight.sh public` against the published port on the same machine: it
  found that rootless Docker hides the client's address. Its `check` could
  not run there, since a container does not reach the host's loopback.

Not checked: a real host name with a certificate, a CDN in front, rootful
Docker, and an app with a login, a database, WebSockets or a redirect to
HTTPS. `preflight.sh public` asks its questions on your site; nobody has yet
run it on one.

Two things it cannot do for you:

- With **rootless Docker**, or where Docker's own proxy forwards the port,
  the front sees one address for every client. `preflight.sh` says so, and
  `preflight.sh public` shows it.
  [With Docker](../../docs/deploy.md#with-docker) has the ways out.
- The network is `10.89.77.0/24`, with the front at `10.89.77.2`. If your
  host uses that range, change it in `compose.yaml` (the subnet, its upper
  half, the gateway, the front's address and `--trusted-proxies`) and in
  `lib.sh` and `preflight.sh`, which name it too.
