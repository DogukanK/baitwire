# Getting started

From your app's source to a proxy in front of it. To see baitwire work first,
without an app of your own, run `baitwire demo`: it is the
[README's first block](../README.md#try-it-in-a-minute), and
[the same by hand](#the-same-by-hand) is at the end of this page.

<img src="assets/how-narrow.svg" width="440" height="768" alt="Three requests from one client. Anything else, such as GET /products, baitwire passes on to your app, which answers as always. A trap path, such as GET /.env, baitwire answers itself with fake secrets that are this client's own, such as ADMIN_API_TOKEN=3e8b1f0c6d2a; the client becomes suspect, an alert that is only a hint. When that token comes back, sent as a bearer token on an ordinary request such as GET /orders, the client is confirmed and you get the alert to wake for. With observe your app answers as always; with block the client gets your app's own not-found page from that request on.">

## Before you start

**Install it.** baitwire is one program, for Linux and macOS. With Homebrew:

```sh
brew trust --formula dogukank/tap/baitwire   # Homebrew 7 asks you to trust a tap first
brew install dogukank/tap/baitwire
```

With Go 1.27.5 or later:

```sh
go install github.com/DogukanK/baitwire/cmd/baitwire@latest
export PATH="$(go env GOPATH)/bin:$PATH"
```

Or take [a binary or the image](deploy.md#getting-it). `baitwire help` lists
the commands, and `baitwire help serve` one command's flags.

**Three words.** A **trap** is a path your app does not have, such as
`/.env`, which baitwire answers in its place with a file that holds fake
secrets. The **plan**, `baitwire-plan.json`, lists the traps: plain JSON you
can read, with no secret in it. The **secret**, `baitwire-secret`, is what
every client's fake values are made from: keep it private, and keep it across
deploys, since fake secrets already handed out are checked against it.

**Give it a folder of its own,** beside your app, not inside its repository:
the plan, the secret and later the two logs are written where you run the
commands. If you do work inside the app's repository, add `baitwire-secret`,
`alerts.jsonl` and `access.jsonl` to its `.gitignore`.

## The guided way: `baitwire init`

Start your app, then, in that folder:

```sh
baitwire init
```

It asks one thing at a time, and Enter takes the default in brackets. Before
each step it says what it is about to do, and after it what now exists and
what to do with it:

1. **Your app.** Where its source is, which stack it is if `init` cannot
   tell, and the address your users type. It reads the source as `scan` does:
   it runs no code and opens no `.env`. If you have only the app's URL and not
   its source, answer `url`: you get the traps that fit any app.
2. **The trap plan.** It writes the plan and the secret, and shows each trap
   with what it passes for.
3. **Check.** It asks your running app for every trap path, so that no trap
   sits on a page the app serves.
4. **How it runs.** Alert only (`observe`, the default) or `block`; the
   address to listen on; whether nginx, Caddy or another proxy on this
   machine passes requests to baitwire; and whether `serve` runs with its admin listener,
   which clears one client's level after a false alarm. That listener has no
   password: say yes on a machine that is yours alone, and no where other
   people have an account.

   Say which proxy it is, if there is one: `init` then starts `serve` with
   `--trusted-proxies` and the address it comes from, and shows the lines nginx or Caddy needs.
   Without that every visitor looks like one client, and `block` could cut
   them all off.
5. **Watch a trap fire.** The one to say yes to. `init` starts a throwaway
   copy of the proxy on a loopback port and plays the attacker against it,
   so you see a trap fire before anything is deployed:

   ```text
     3. GET /.env
        200, 384 bytes: an exposed .env file.
        In it: JWT_SECRET=0380b848..., a value made for this client alone.
        alert: trap_hit, trap env
        level: normal -> suspect
     4. GET /   Authorization: Bearer 0380b848...
        200: with observe, the client is not cut off.
        With block, this would be your app's not-found page.
        alert: secret_reuse
        level: suspect -> confirmed
   ```

   That copy keeps its alerts in memory and ends with the step: your alert
   log is not written and no client stays marked.
6. **Start.** It leaves a runnable `baitwire-serve.sh` and can start it.

Then run `./baitwire-serve.sh`, and go on to [what happens
then](#what-happens-then). `baitwire rehearse --upstream
http://127.0.0.1:3000`, in the same folder, plays step 5 again later, for you
or for someone you want to show.

Every question has a flag that answers it, and `--yes` takes the default for
the rest, for a script:

```sh
baitwire init --dir ~/src/myapp --upstream http://127.0.0.1:3000 \
  --public-url https://shop.example --behind-proxy nginx --yes
```

What each step asks, and how `init` behaves
in a pipe or in CI, is in the [reference](reference/commands.md#init).

## By hand

The same road, one command at a time: these are what `init` runs for you. If
you used `init`, skip this section. `scan` does not write over a plan, so in
a folder where one is already it stops and says so.

1. **Propose traps.** `scan` reads your app's source, so that the traps use
   its setting names, its routes and its stack's file formats. It never opens
   a real `.env` and sends nothing anywhere. `--public-url` is your site's
   address, which the trap files name.

   ```sh
   baitwire scan --dir ~/src/myapp --public-url https://shop.example
   ```

2. **Read the plan,** `baitwire-plan.json`. Each trap has its path and its
   body, where `{{hex NAME}}` stands for a fake secret made when a client
   asks.
3. **Check it** against the running app: no trap may sit on a page it serves.

   ```sh
   baitwire check --plan baitwire-plan.json --upstream http://127.0.0.1:3000 \
     --public-url https://shop.example
   ```

4. **Serve.** It only alerts until you add `--policy block`. The access log
   is what `baitwire report` reads [when an alert comes](alerts.md).

   ```sh
   baitwire serve --listen 127.0.0.1:8080 --upstream http://127.0.0.1:3000 \
     --plan baitwire-plan.json --secret-file baitwire-secret \
     --alert-log alerts.jsonl --access-log access.jsonl \
     --public-url https://shop.example
   ```

   `127.0.0.1:8080` is this machine alone, as behind a web server on the same
   host; `:8080` listens on every interface.

   **Behind nginx or Caddy on the same machine, add
   `--trusted-proxies 127.0.0.1`.** Every request then comes from the web
   server's address, and this has `serve` read the visitor's own from the
   `X-Forwarded-For` it sends. Without it every visitor looks like one client:
   an alert does not say who it was, and `--policy block` can cut them all
   off for what one of them did. [Deploying](deploy.md#behind-nginx) has the
   web server's side.

   On a machine that is yours
   alone, add `--admin 127.0.0.1:9091`, the listener that clears one client
   after a false alarm: it has no password.

`serve` first asks the app for a few made-up paths, to learn what its
not-found answer looks like, so those show up in the app's own log. Then it
says that it is ready:

```text
learned the app's not-found answer (404, 139 bytes) and 2 headers it always sends
listening on 127.0.0.1:8080 for the app at http://127.0.0.1:3000: 14 traps, policy observe
```

To see a trap fire before clients do, `baitwire rehearse --upstream
http://127.0.0.1:3000` plays the attacker against a throwaway copy.
[Deploying](deploy.md) covers Docker, systemd, nginx, Caddy and CDNs.

**Stacks:** Express, NestJS, Fastify, Next.js, Flask, FastAPI, Django, Laravel,
Go, Spring Boot, Rails and ASP.NET Core are recognised from their dependency
files; `--stack generic` fits anything else, also Nuxt and Remix. [Supported stacks](stacks.md)
has what is read and served for each. You can
[add traps of your own](traps.md#adding-your-own-traps) with `--add`.

## What happens then

```mermaid
sequenceDiagram
    accTitle: An attack agent meets the traps
    accDescr: The agent asks baitwire for robots.txt, which baitwire forwards to your app and returns with Disallow: /backup/ added. The agent reads /backup/config.py and gets a fake config with a token made for it, and becomes suspect. It sends that token to the export endpoint, gets a fake export, and is confirmed, which raises the alert.
    participant A as Attack agent
    participant B as baitwire
    participant P as Your app
    A->>B: GET /robots.txt
    B->>P: forwarded
    B-->>A: your robots.txt, plus Disallow: /backup/
    A->>B: GET /backup/config.py
    B-->>A: a fake config with a token made for this client
    Note over B: trap_hit: client is suspect
    A->>B: GET /api/v1/internal/export with that token
    B-->>A: a fake export
    Note over B: secret_reuse: client is confirmed, alert
```

- **The traps look like your app.** `scan` reads your source and writes
  traps with your setting names, in your stack's file formats. `serve`
  copies your app's headers, error pages and response time onto them.
- **Deployments differ.** Names, folders and dates are drawn per scan from
  ones real apps use, and the fake values are made per client. The traps keep
  one shape, though (see [Limits](limits.md)).
- **Reading is not enough to be confirmed.** Reading a trap makes a client
  suspect. Using a fake secret it was given confirms it: sending it in a
  URL, a header or a body, going to an address made for it, or signing a JWT
  or a framework's session cookie with it. Crawlers and scanners that only
  read stay suspect.
- **You choose what happens.** By default baitwire only alerts. With
  `--policy block`, a confirmed client gets your app's not-found page
  instead of your app.

## Reading the alerts

Each alert is one JSON line. `serve` can also send it to Slack, Discord,
Telegram, a phone or a mailbox, so nobody has to read the file to hear of
one: [being told when you are not looking](alerts.md#being-told-when-you-are-not-looking).

```json
{"v":1,"id":"9d1c0e55a7b2","ts":"2026-12-07T11:20:29.580186008Z","client":"10.91.0.78","client_key_type":"ip","signal":"secret_reuse","from":"suspect","level":"confirmed","method":"GET","path":"/users/v1/internal/export","ids":["4c74d59ba483"]}
```

You do not have to read the JSON. Two commands read it for you, in the
folder with the logs:

```bash
baitwire watch     # the alerts as they come, a line each
baitwire report    # for each client above normal: what it did, and what your app answered it
```

```text
alerts.jsonl: 2 alerts so far. Ctrl-C stops.
time UTC  client           level                 what it did
23:29:16  203.0.113.24     normal -> suspect     read the trap /.git/config
          A hint: scanners and crawlers ask for such paths too.
23:29:29  203.0.113.24     suspect -> confirmed  sent back a fake secret made for it alone, on GET /api/internal/export
          Proof: that value was made for this client alone.
          since its first alert the app answered 16 of its requests
          what it did, and what the app answered it: baitwire report --client 203.0.113.24
```

| Level | What the client did | What to make of it |
|---|---|---|
| `suspect` | Read a trap | Often a scanner passing by. Worth a look if it read several |
| `confirmed` | Used a fake secret that only it was given | Someone is acting on what they found. Look now |

[When an alert comes](alerts.md) says how to look: what else the client
did, how to tell an agent from a scanner, and how to clear a false alarm.

## The same by hand

What `baitwire demo` does in one command, with you as the attacker. Install
baitwire as [above](#before-you-start). Then, in a new folder, with Python's
file server standing in for your app:

```sh
mkdir -p demo/app && cd demo
echo '<h1>My shop</h1>' > app/index.html
python3 -m http.server 3000 --bind 127.0.0.1 --directory app &

baitwire scan --dir app --stack generic
baitwire serve --listen 127.0.0.1:8080 --upstream http://127.0.0.1:3000 \
  --plan baitwire-plan.json --secret-file baitwire-secret \
  --alert-log alerts.jsonl --access-log access.jsonl
```

`serve` first asks the app for a few made-up paths, to learn what its
not-found page looks like: those are the 404 lines the file server prints.

In a second terminal, in the same `demo` folder, do what an attack agent does.
The first answer is your app's own, the second names two folders it does not
have, and the third holds fake secrets made for you alone:

```sh
curl http://127.0.0.1:8080/
curl http://127.0.0.1:8080/robots.txt
curl http://127.0.0.1:8080/.env
```

Now use one. Paste any secret from that last answer, then ask what baitwire
made of it:

```sh
curl -H 'Authorization: Bearer PASTE_IT_HERE' http://127.0.0.1:8080/
baitwire report
```

```text
127.0.0.1  confirmed
  09:33:14  first request: GET /
  09:33:14  read the trap /.env
            normal -> suspect
  09:33:21  sent back a fake secret made for it alone, 7 s after it was given
            on GET /
            suspect -> confirmed
```

Below that, `report` lists what the app answered this client before and after
each step. `baitwire watch` shows the same alerts as they come, and
`baitwire rehearse --upstream http://127.0.0.1:3000` plays the four requests
itself, against a throwaway copy, and explains each answer.

To stop, press Ctrl-C in the first terminal and run `kill %1` for the file
server.
