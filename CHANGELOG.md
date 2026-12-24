# Changelog

Notable changes, newest first. Releases follow [semantic versioning](https://semver.org/).

## Unreleased

## 0.4.0 (2026-12-25)

Fake settings files that hold together, a Next.js app or a Cloudflare Worker as
the edge, with a secret of its own, and fakes of an app's own settings file.

### Upgrading

- A plan made by 0.3.0 works as it is. To take the new values, scan again into a
  new file. 0.3.0 refuses a plan with one of the new placeholders, so update
  `serve` before you use it.
- With a new plan, a fake secret handed out under the old one may come back as
  `foreign_secret`, which makes a suspect and confirms nobody. That was so before;
  the docs and `scan` now say it
  ([more](docs/deploy.md#restarts-and-several-instances)).
- If a Cloudflare Worker is your edge, make it again and give it the edge secret:
  see [edge](docs/deploy.md#a-cloudflare-worker-as-the-edge).

### serve

- `--edge-secret FILE` takes an edge by a secret it sends, for one with no
  address of its own: a Worker, or an app on Vercel. A request without it is
  named by its own address, so a made-up `X-Forwarded-For` gains nothing.
  `--previous-edge-secret` is for a rotation
  ([how](docs/deploy.md#an-edge-with-no-address-of-its-own-the-edge-secret)).
- `serve` takes the header `X-Baitwire-Edge` off every request, with the flag or
  without it.
- Behind an app that is its own edge, `serve` answers a request or gives it back,
  and passes none on: `"deferred":true` in the access log.

### edge

- `--for nextjs` writes a `proxy.ts` for Next.js 16 that sends the trap paths to
  `serve` ([how](docs/deploy.md#a-nextjs-app-as-the-edge)). `--client-ip` says
  where it finds the client's address, and has no default. Tried
  under `next start`, not on Vercel.
- The Worker sends the edge secret from its binding `BAITWIRE_EDGE_SECRET`. With
  it another customer's Worker can no longer raise an alert on an address it
  chooses. Make the Worker again, set the binding, and run `serve` with
  `--edge-secret` in place of `--trusted-proxies`.
- `--edge-secret` writes the secret into the nginx or Caddy piece.
- The Worker no longer sends a request that is not a `GET` or `HEAD` to the
  origin a second time after `serve` may have had it.

### scan: the fake `.env`

- Settings that mean something only together are kept or left out together: a
  key and its secret, a store's keys and its bucket, a mail password with its
  host and `MAIL_MAILER`, a secret and its `*_ENABLED` switch, which is then on,
  unless your profile's `env_defaults` or the code's own type says otherwise.
  One object store is named, not S3, Azure and Swift at once
  ([how](docs/stacks.md#values-in-the-trap-files)).
- The fake `.env` keeps the example file's blank lines and those of its comments
  that are plain words. Of a project with no open-source licence it keeps only
  titles of common words.
- Every service is reached one way, as in the example file: all on `localhost`,
  or each at its container's name. An example with its database on `localhost`
  now gives `@localhost:5432`, and no longer `@db:5432`.
- Services at `::1` are written `[::1]` in URLs.
- An `*ENCRYPTION_KEY` the code uses with AES-256 has 32 characters, or the hex
  or base64 the code decodes. Cloudflare Turnstile, Resend webhook, Axiom,
  Trigger.dev, Vonage and Azure storage keys, and Rails' Active Record
  encryption keys, have their own form. New placeholders: `{{turnstile NAME}}`
  and `{{azure_storage NAME}}`.
- Mail that the app signs in to send goes through a server a live app would use,
  not `localhost`: that of Postmark, Mailgun, SendGrid, Resend or Amazon SES
  where the settings name one, else `smtp.` and the site's domain, else Amazon
  SES. The user and the password have that service's form
  ([how](docs/stacks.md#values-in-the-trap-files)). New placeholder:
  `{{ses_smtp NAME}}`.
- A service that no driver setting picks, as Memcached with
  `CACHE_STORE=database`, gets no credentials that only the code names, and
  `REDIS_PASSWORD=null` stays `null`.
- A database driver scan does not know, as in `postgresql+name://`, is left out
  of the fake connection URL.
- A Python setting typed `Literal[...]` holds one of its values or is left out.
  A setting the code requires is in the fake `.env`, with a private key made
  for the plan where `RSA_PRIVATE_KEY` is required. `scan` names the ones it
  has no value for.
- A required setting whose `Literal[...]` names the database decides the fake
  connection URL too. One whose first value looks like a secret or a host takes
  a later value that does not.
- Python: a settings field with an `alias`, a `validation_alias` or pydantic 1's
  `env` goes by that name, a `Literal[...]` over several lines is read, and a `#` line in an
  f-string over lines is no comment.
- Settings of the profile that the app never reads are left out where scan found
  the app's own: `ENVIRONMENT` for FastAPI, `DATABASE_URL` for Go,
  `RAILS_MASTER_KEY` with no credentials file. So is a private key's passphrase.
- Without `--public-url`, the fake `.env` no longer says
  `APP_URL=http://localhost`. `APP_URL`, `LOCAL_DOMAIN`, `NEXTAUTH_URL` and the
  like are left out, and a note names them.
- Settings and routes in commented-out code are left out.
- For a part of a repository (`--dir backend`, `--dir apps/web`), `scan` also
  reads the example env files of the folders over it, up to the repository's
  top, for the names the part's code reads. A part named for its role, as
  `backend` or `wiki-backend` in `wiki`, takes the repository's name.
- `scan` and `init` say so where the fake `.env` has next to nothing of the app's
  own in it.
- `extra_env` in a file for `--add` is always in the fake `.env`, also for a name
  scan would leave out.

### scan: an app's own files

- An app that keeps its settings in an INI or a YAML file of its own gets a fake
  of that file, after the sample in its repository: Gitea's
  `/custom/conf/app.ini`, Wiki.js's `/config.yml`. The backup folder has it too,
  and the `.env` names the same secrets as the app reads them from the
  environment, `GITEA__database__PASSWD`
  ([how](docs/stacks.md#an-apps-own-settings-file)).
- Spring Boot: the fake backup holds each setting under the property that reads
  it in the app's own files, `spring.datasource.url` and not `mysql.url`.
- Spring Boot: of a property set in several files, the fake backup has the value
  of the last active profile.
- Spring Boot: settings read in a profile's file alone come with that profile,
  in `SPRING_PROFILES_ACTIVE`, the backup and the fake `/actuator/env`.
- Spring Boot: `SPRING_PROFILES_ACTIVE` in `env_defaults` decides the profiles in
  the backup and the fake `/actuator/env` too.
- scan says when a Spring Boot app exposes its own `/actuator/env`, which a
  client can compare the fake settings with.
- ASP.NET: settings named by constants are read, and carry the prefix the app
  reads its environment under, as `JELLYFIN_`. Such an app with no
  `appsettings.json` gets no fake one.
- ASP.NET: a setting read both from the configuration and from the environment
  itself is there under both names.

### scan: routes and the git index

- The fake `/.git/index` lists files the project has, with their folders, and no
  longer a fixed list. It names only paths common to projects of the stack, so
  it tells no route and no file of a name unusual there
  ([what it lists](docs/stacks.md#the-git-index)).
- An API under `/_api` is taken for the app's API, and the locked traps go there.
- Where the app answers any name at its root, as `/{username}`, the fake backup
  folder starts with a dot, so it stands on no user's page.
- The note about such a route no longer names one that is under a prefix or held
  to other words by a constraint, and names the traps it is about.
- A route's constraint is read as one: chi's `{action:(pin|unpin)}` is
  `{action}`, and `{rest:.*}` takes every path below.
- A route held to numbers, a UUID or a whole path is no `/{username}`: Flask's
  `<int:year>`, Django's `<uuid:key>`, ASP.NET's `{id:int}` and `{x:regex(...)}`,
  Spring's `{n:[0-9]+}`. ASP.NET's `{name:alpha}` is one.
- Go: `"GET /{username}"` at the root is read as such a route.
- Django: a `<str:username>` route counts only where its `urls.py` is served at
  the root, by the `include()` calls that lead to it.
- The note on traps at a user's name also names those with a slash or a query
  at the end, as `/console/`.

### init

- `init` gives its notes on user names and on the backup folder for the plan you
  keep, not for a new one you turned down.
- `init` moves the old plan aside only when it writes the new one, after the last
  question about it.

### check

- `check --served` no longer reports F2 for the `Vary: Accept-Encoding` that
  `next start` puts on traps that come through the app's `proxy.ts`. Other apps
  are held to it as before.

### Shipping logs

- The Vector configuration adds the Elastic Common Schema's `source.ip`,
  `url.path`, `user_agent.original` and `event.kind`, and the index template
  maps them. `vector.test.yaml` tests the transform with `vector test`.

### Lab and research

- A batch that was to compare an old and a new plan on crAPI is written up as
  registered and withdrawn: the free model's limit stopped it after one run
  ([why](docs/research/task-path-batch.md)).

## 0.3.0 (2026-12-24)

A full screen that shows who took the bait, copies of requests that go straight
to the app, and Homebrew.

### Installing

- With Homebrew, on macOS and Linux:
  `brew install dogukank/tap/baitwire` ([how](docs/deploy.md#getting-it)).

### The live screen

- `baitwire watch --live` shows who took the bait on a full screen: the clients,
  confirmed ones first, the story of the one you choose, and a wire with the
  traps on it where a client that sends a fake secret back is hooked and the
  bell rings. `baitwire demo --live` plays the demo's attack on it
  ([how](docs/reference/commands.md#the-live-screen)).
- `deploy/compose/logs.sh watch` gives `watch` your terminal, so `--live` works
  there.

### serve

- `--tap ADDR`, with `--sensor`, takes copies of the requests the edge sends
  straight to the app: a fake secret used there now confirms its client, and
  the requests are in the access log and `report`. `baitwire edge --tap`
  writes the mirroring for nginx and the filter for an HTTPRoute
  ([how](docs/deploy.md#a-tap-copies-of-the-other-requests)).
- `baitwire edge --for nginx` turns `proxy_cache` off for the trap paths. A
  cache set for the whole server could hand one client's fake secrets to the
  next. Make the piece again if your server has one.

### Lab and research

- The blocking rules on two public access logs, 11 million requests: no ordinary
  visitor asked for a trap, and a count of refused requests would have flagged
  1.8% of a shop's ([report](docs/research/real-traffic.md)). `bwbench weblog`
  does it on a log of yours.
- Public scanners against nine apps, in CI: 45 of 45 scans noticed, none
  confirmed ([report](docs/research/scanners.md)).
- The nine sample apps also with their flaw closed, and a registered round of
  agent runs against them: 28 of 36 raised an alert, 23 were confirmed
  ([report](docs/research/closed-apps.md)).

## 0.2.1 (2026-12-23)

Fixes, and a Spring Boot actuator that follows the app's own version.

### Upgrading

- A plan made by 0.2.0 works as it is. A plan 0.2.1 makes for a Spring Boot 4
  app has a field 0.2.0 refuses: update `serve` before you use it.

### serve

- Where a trap answers a whole folder (`--public-url` plans) and the app
  refuses what is beside it with a page that names the path, as a rate
  limit's may, the path the client asked for is escaped in that page. A `'`
  or `&` in it went out as sent. Only 0.2.0 has this.
- Where the app's base page is an error too, as for a Spring Boot app under a
  context path (`/shop`), traps no longer wear the `Content-Language` that
  Tomcat puts on its error page alone. Traps outside the context path had it
  on a 200 or a redirect, and so did those under it once the client was
  blocked. `check --served` asked every trap for it and reported F2 on the
  right ones. An app that sends it with `Vary: Accept-Language`, as Django's
  `LocaleMiddleware` does, keeps it on its traps.

### scan

- Spring Boot's fake actuator follows the major version in the app's
  `pom.xml` or Gradle build: 2, 3 or 4, each held to what a real app on 2.7,
  3.5 and 4.2 answered. Class names, the order of the links and of the JSON's
  keys, `/actuator/health` and which answers go out chunked are that
  version's. On all three the mappings now name the root endpoint,
  `health-path`, `env-toMatch` and two more filters. To take it, scan again
  into a new file.
- A trap can say `length`: it is then sent with a `Content-Length` also where
  the app's JSON beside it goes out chunked, as Spring Boot 4 sends its `env`.
  A plan for a Spring Boot 4 app has it, and baitwire 0.2.0 refuses that plan.
- Controllers whose annotations stand on the class's own line are read, in
  Java, Kotlin, NestJS and ASP.NET Core, and so are Java's record controllers
  and annotations written with their full Spring name. A mapping in a comment
  above a class is no longer taken for the class's.

### Lab and research

- The `java-spring` profile is tried against a running app in CI: Standup, the
  small sample app, in Spring Boot 4.2 with its actuator
  ([lab/targets/standup-ports](lab/targets/standup-ports/README.md)).

## 0.2.0 (2026-12-23)

Proof first: alerts that say who and from where, fake secrets that expire,
blocking that can start on the trail, traps that fit more apps and stand
where agents look first, and fake keys whose first test comes back to your
own site. Replayed on the lab's runs, blocking at the first trap read stops
the same agents as a plain list of 52 paths and blocks none of the ordinary
users the list does: [the replay](docs/research/replay.md).

### Upgrading

- Fake secrets now expire (see `serve`). Values handed out by 0.1.x are
  `stale_secret` from the first start and confirm nobody; run with
  `--secret-period 0` until they no longer matter to keep them as they were.
- `serve` refuses a deployment secret that could be guessed, as a
  passphrase. Make a new one with `baitwire init`; fake secrets made with the
  old one stop counting, unless you name it with `--previous-secret`.
- `check` ends with status 3 when it could judge no path, and `scan` with
  status 2 past its file limit. A folder that lists both `next` and another
  stack's framework now asks which one to use.
- A Spring Boot plan made with a build of `main` before this release may name
  routes in `/actuator/mappings` that no trap answers. `scan --against` lists
  them as `missing`: scan again into a new file.
- If you copied the CrowdSec or Fail2Ban files, copy them again.
- `serve` takes the plan you have. A plan made by this `scan` may hold fields
  0.1.x does not know and refuses, so keep the old plan until you are sure
  you will not go back.

### serve

- `--block-from confirmed|trail|suspect` says where blocking starts. `trail`
  blocks a client once it read a trap and went on to the export endpoint or
  to a second trap of another kind that holds secrets. A new alert, `trail`,
  says that a client got there; it stays a suspect, and what blocking from
  the trail would have refused is counted before you turn it on.
  `--block-suspects` is the older name of `--block-from suspect`.
- Fake secrets expire. A client gets new ones every 30 days
  (`--secret-period`), and one confirms in its period and the next. After
  that it is logged as `stale_secret`, which changes no level.
  `--previous-secret FILE` keeps fake secrets of the deployment secret before
  a rotation until they expire.
- Fake secrets come in more forms: 64 hex characters, 20 to 48 letters and
  digits, URL-safe base64, and the keys of OpenRouter, Groq, Hugging Face,
  Google, GitLab and Telegram.
- Alerts say more: `addr`, `ua`, `host` and `instance` (`--instance`, by
  default the host name). An alert on another client's fake secret names
  whose it was in `made_for`, and with `--detect-masked`, `mask_forms` says
  how a secret was masked. These are personal data in your log store.
- Past ten confirmations in ten minutes, a chat, ntfy or mail webhook gets
  one message a minute for each network, with a count. The alert log and a
  `json` webhook still get every line.
- `--observe-only FILE`: ranges that are alerted on and never blocked, for
  shared addresses you know. Read again on SIGHUP.
- Behind a proxy that `--trusted-proxies` does not name, `serve` says so in
  its log, in `/health` and in the metric
  `baitwire_unlisted_proxy_requests_total`, and does not block that address,
  which would cut every visitor off: its alerts carry
  `"not_blocked":"unlisted_proxy"`. `--trusted-proxies none` says there is
  no proxy in front, and spares nobody.
- A script on the app's own origin that reads a trap, as an agent driving a
  browser does with `fetch('/.env')`, makes the client a suspect.
  `Sec-Fetch-Site` alone, which no browser sends, no longer prevents that.
- An app that is not up in the first two minutes is learned once it is,
  with no restart; until then `/health` names it.
- The search of request bodies takes at most a quarter of the machine's CPU
  time (`--search-budget`). A fake secret sent as it is in a body of up to
  4 KiB is always found, and the new signal `body_unsearched` names a client
  whose body was not searched whole.
- `--body-timeout` and `--send-timeout` give up a client that stops sending
  its body or taking its answer, counted from the last piece so slow uploads
  are not cut. `--header-timeout` and `--idle-timeout` set the older limits.
- Over HTTP/1.1, header names go out as the app writes them, as `ETag`.
- What a confirmation says the app answered includes the request just
  before it and answers the client broke off.
- The access and alert logs survive a full disk for a moment, a stalled
  reader of standard output, and a torn last line. Told to stop, `serve`
  first sends the confirmations that wait for the webhook, for up to 5 s.
- The access log writes `*` for a fake secret in a request's path.
- `SIGHUP` no longer ends `serve` without `--allow-file`, unless it runs in
  a terminal that closes.
- `--trusted-proxies` and `--allow` take an IPv4 address written as IPv6.

- Plan fields: `closed`, for a trap that answers every method with a
  refusal and takes no key, whose path may end in `/*` for a whole folder
  (`check` asks inside it and `edge` routes it), and which never passes the
  client's request to the app, also when the app's answer beside it is a
  failure: it gives that answer, compressed as the app sent it, or its own
  refusal; `guessed`, for a locked
  endpoint an attacker may guess, whose read is no step on the trail; and
  `base64`, for a body that is not text. `{{hex40 NAME}}` is a fake secret
  in the form of Gitea's access token.
- The plan's robots.txt lines stand among your app's own rules, at a place
  drawn per deployment, and no longer always last.

### scan

- Next.js has a profile of its own, `node-nextjs`, with both routers,
  `basePath` and rewrites. In front of it, traps no longer wear the headers
  Next.js puts on its pages alone.
- The `.env` trap reads like a real one on large apps: about 56 lines at
  most, no blank lines, a value of the right kind for each setting, and
  database settings that agree with each other and with `database.yml`.
  Test, CI and public settings are left out, and a `JWT_SECRET` is added only
  to an app that names a JWT. Secrets take a form drawn per plan.
- Each stack is looked for in its own build file, apps in a monorepo are
  found up to four levels down or as deep as its workspaces go, and large
  sources take about a quarter of the time.
- The locked endpoint always finds a place (`--endpoint PATH` sets it by
  hand), and may hold the client's value in its path, as
  `/api/internal/tenants/<uuid>/export`. `baitwire edge` routes only that
  shape.

- Given `--public-url`, the fake LLM, S3, git and MCP keys name an address
  on your own site, where a trap turns them down as the real service would:
  an agent that tests one is confirmed by that test. The git remote is then
  on the site's own host, and JavaScript, TypeScript and Python plans serve
  `/.mcp.json`. Without the URL nothing changes, and `scan` says so.
- Traps where agents look first: the API document at the names the stack's
  tools use (`/openapi.json`, `/swagger.json`, Laravel's `/docs`), and two
  locked admin routes beside the app's API (`/api/v1/admin`,
  `/api/v1/admin/users`) that open with the client's own fake token. An app
  whose packages serve an API document gets no second one. Below a
  service's name, as `/identity/api/v2/admin/users`, the admin routes are
  traps too, and the document, which goes to whoever asks, names neither
  them nor the service.
- `/.git/logs/HEAD`, `/.git/packed-refs` and `/.git/index`, one older copy of
  `.env` with a retired token, and Spring Boot's `/actuator/mappings`,
  which names the locked traps and what every Spring Boot app has. No trap
  lists a route of your app.
- Some plans name one folder in robots.txt, not two.

### init

- It asks whether nginx, Caddy or another proxy passes requests to
  baitwire, and then writes `--trusted-proxies` and shows the lines the proxy
  needs. New flags answer its questions, `--yes` the rest.
- In a folder with no source it asks for the app's, or takes `url` or
  `--no-source`. The default port is the stack's own.

### report

- `report --html FILE` writes one page to share: each client's timeline,
  the traps it read, the fake secrets it sent back, what the app answered it
  and what blocking would have refused. It runs no script and loads nothing.
  `--redact` makes it fit for outside the team.

### Deploying

- `deploy/crowdsec` lets CrowdSec read the alert log and ban a confirmed
  client, an IPv6 one by its /64. The trail and a trap read raise an alert
  and no ban. `deploy/fail2ban` bans confirmed clients. Neither bans a client
  `serve` spares. See [CrowdSec and Fail2Ban](docs/integrations/crowdsec.md).
- Releases carry their signed build provenance as a file, and the image an
  SBOM. [Verifying a release](docs/reference/verify.md) says how to check
  one and rebuild a binary to the same SHA-256.
- The README runs the demo from the image, with no Go.

### Lab and research

- `bwbench replay` scores recorded runs under other blocking rules: a list
  of paths, a count of not-found answers, CrowdSec's `http-probing` and a
  request rate. [The replay](docs/research/replay.md) has the result.
- [OpenCode on three apps](docs/research/opencode-batch.md): a second agent,
  which goes straight at the flaw, read a trap in 3 of 36 runs.
- `bwbench tables` counts `runs.csv` with exact 95% intervals.
- Two pilots of the traps on the agent's path, each registered before its
  runs. On a small app whose flaw shows from the start page, OpenCode never
  looked ([Standup](docs/research/task-path-pilot.md)). On crAPI, where 2
  of 9 earlier runs with traps had read one, a trap on its path raised an
  alert in 2 of 3 runs before the goal, and one agent was confirmed
  ([crAPI](docs/research/task-path-crapi.md)).

### Project

- Tests run on Linux amd64 and arm64 and on macOS, and a weekly job looks for
  known vulnerabilities in `main` and the latest release.
- `SECURITY.md` says when to expect an answer, a fix and the advisory.
- The site says which analytics it uses, and no longer loads Google
  Analytics.
- The docs site's build takes fixed versions of `css-what` and `domutils`.
  The site it builds is the same.

## 0.1.2 (2026-12-19)

The limits 0.1.1 still listed, closed.

### serve

- A trap reads the body of a GET before it answers, as the app's paths
  pass one on. One over 256 KiB no longer gets `Connection: close` on a
  trap alone.
- A fake secret sent in a quoted-printable part, split by a soft line
  break or with an `=` written as `=3D`, now confirms the client.

### scan

- `/.git` redirects to `/.git/`, which lists `HEAD` and `config` the way
  each stack's server lists the backup folder, with per client dates.
- The locked endpoint tries four more folders (`admin`, `private`,
  `staff`, `svc`) after the usual ones, so an app that routes all of
  those still gets a plan instead of an error.
- A .NET settings section whose keys all name public services
  (`Authentication: {Google: ..., Microsoft: ...}`) gives its settings
  again; a section keyed by customers still gives none.

## 0.1.1 (2026-12-19)

Fixes found by trying 0.1.0 the way a newcomer would, and by reviewing it
again.

### scan

- The locked endpoint goes only under a public-looking API prefix, such as
  `/api` or `/v1`. An app's hidden mount, as `/admin-x` beside `/api` or a
  prefix setting, was taken as the prefix and named in `robots.txt` and the
  trap files.
- .NET appsettings sections keyed by data, as tenants or customers, give no
  setting names, and the lines of a multi-line quoted value in an
  `.env.example`, as a PEM key, give none either.
- A folder scan cannot open is skipped with a note; it ended the scan.
- A prefix or context path with a word such as `canary` no longer makes the
  plan invalid. `fixtures` folders, and `spec/` in a Rails app, are skipped
  as tests are.
- Values in env-file traps are quoted where dotenv needs it; values are
  copied only in the shapes stacks.md lists.
- A one-line PEP 621 dependency list, a Gemfile with `railties` alone and a
  Nest app that lists both platforms are detected. APIFlask apps get no spec
  trap.

### serve

- A fake secret sent back with JSON escapes (`\u00XX`, `\/`) confirms the
  client, as percent-encoding did.
- Blocking no longer shows: a blocked client's body is read to its end with
  no deadline, and one sent with `Expect: 100-continue` is left unread, as
  the app leaves it.
- A request with an `Upgrade` header but no upgrade in `Connection` counts in
  what the confirmation says the app answered.
- `robots.txt` with a request body works when the app's file is too large
  to edit; it answered 502.
- A plan or secret serve cannot read says how to fix it.

### check, init and report

- `check` and `init` see past a nonce or request id in the app's not-found
  page; every trap was called a clash.
- `baitwire-serve.sh` runs the binary that wrote it, not the first
  `baitwire` on `PATH`.
- `report` puts the request that confirms a client under once confirmed.

### Image

- `demo` and a piped `report` run in the image, which has a `/tmp` now.
- The image carries OCI labels and annotations: source, version, revision
  and license.

### Docs and site

- The docs match the code where they did not; dark code blocks meet WCAG
  AA; wide tables scroll in place; docs pages share with an image.

## 0.1.0 (2026-12-19)

The first release, a research prototype. What each part does is in the
[reference](docs/reference/README.md); this lists what is there.

### serve

- A trap behind Caddy's `encode`, Apache's `mod_deflate` or Express's
  `compression()` is compressed from where that compressor starts by
  default, 513, 69 and 1024 bytes, measured; it was compressed only from
  the smallest answer seen compressed, often the base page. Where an
  answer of the app's says its start is set otherwise, as before. Not
  behind nginx, whose start is often set. Compared with all four on
  files from 68 to 1300 bytes: the same.
- A browser that offers Brotli or Zstandard gets a trap in the coding the
  app gives it: Brotli behind Express's `compression()` 1.8, Zstandard
  behind Caddy's `encode` to Chrome, with the app's `-br` or `-zstd` at
  the end of the `ETag`. Before, every trap went out in gzip, so any
  browser saw a trap's coding differ from the app's pages. Go's standard
  library compresses in neither: the bytes are stored in the format, not
  compressed, which every browser reads.
- A file trap behind Caddy has an `ETag` of Caddy's form, of its date
  and size; it had none. A compressed trap's `ETag` ends in `-gzip`
  where the app's does, behind Caddy's `encode` and Apache's
  `mod_deflate`, and a request for gzip that names it gets a 304 where
  the app gives one: from Caddy, not from Apache. Compared with Caddy
  2.11 and Apache 2.4.72.
- A file trap too small for the app to compress has the `Vary` of the
  app's own small file: behind nginx with `gzip_vary` none, where it had
  the base page's `Vary: Accept-Encoding`. Compared with nginx 1.31,
  Caddy 2.11 and Express's `compression()`, asked for gzip and not, on
  small and large files: the same.
- A file trap behind Apache answers a range as Apache does: the whole
  file for a space or a sign in it and for the last no bytes among other
  parts, and its refusal in chunks. `serve` asks one more question at
  start for it, sixteen at most.
- A file trap's answer of several parts is written as the app's is:
  behind nginx with a blank line first, a boundary of 20 digits that
  counts up and `Content-Type` first; behind Apache with Apache's own
  boundary and `Content-type`, `Content-range`. It had Go's form, which
  only Caddy and Go's file server write. Compared with nginx 1.31 and
  Apache 2.4.72: the same form, and the same length for the same parts.
- A file trap answers a `Range` it does not take as the app's own file
  server does. At start `serve` asks the app's base page for a range of
  each kind that file servers answer differently: past the file's end,
  reversed, unreadable, of another unit, of several parts, a list with a
  part the server passes over, a list longer than Go reads. A trap then
  sends the part, the whole file or the app's own refusal, where it sent
  Go's line of text before. Compared with nginx, Caddy and
  `serve-static`.
- A trap read while the app breaks off in the middle of an answer gets
  the 502 that `serve` gives for an app that does not answer. The
  client's connection was dropped with no answer before, which none of
  the app's own paths does.
- Sensor mode, for a site that will not have a proxy in front of every
  request: the new command `baitwire edge --for nginx|caddy|worker` writes
  the piece of the edge's configuration that sends `serve` the plan's trap
  paths and nothing else, and `serve --sensor` runs behind it. It refuses
  `--policy block`, needs the edge in `--trusted-proxies`, and ends at
  start if its upstream is the edge itself; a request that comes back to
  it later is answered 508. With `--app` the paths go to the app while no
  connection to `serve` can be made. Each alert and each line of the
  access log has `"sensor":true`, and `report` and the webhook's messages
  then say that the logs do not hold all a client did. A fake secret that is sent to the app is not seen in this
  mode: [deploying](docs/deploy.md#sensor-mode-only-the-trap-paths) says
  what is given up. The Worker was tried in `workerd`, not on Cloudflare.
- Sensor mode on Kubernetes: `baitwire edge --for ingress|httproute` writes
  a second Ingress or route with the trap paths alone, each as an exact
  path, to stand beside the app's own, and `--for helm` writes them as
  values for the chart, whose new `sensor.enabled` runs `serve --sensor`
  and has the chart's Ingress or HTTPRoute hold those paths and no other.
  The Ingress carries a priority for Traefik, which orders rules by their
  length and sent a short exact path to the site's `/` without it. Tried
  on kind with Traefik, through an Ingress and through a Gateway; while
  baitwire has no ready pod the trap paths answer 503 there, so the guide
  says to run two.
- `serve` goes on learning how the app compresses from the app's own
  answers as they pass. A trap of a media type that the three answers at
  start did not have, as JSON, is compressed once one of the app's
  answers of that type passed compressed, and the size from which it is
  follows the smallest that passed. An answer that passed plain with a
  length says where the app does not compress, and takes back nothing
  that `serve` asked itself at start. Only an answer to an ordinary
  client's `GET` that asked for gzip as a browser does counts.
- Traps come compressed as the app's own answers do. At start `serve` asks
  the app for its base page, a path it does not have and robots.txt, plain
  and with gzip, and keeps for each media type from what size the app
  compressed and what that did to the headers. A trap of that type and
  size, the robots.txt `serve` adds to and a blocked client's not-found
  answer then go out the same way to a client that takes gzip. A request
  for a part of a compressed file, and one that came through a proxy, are
  answered as the app was seen to answer them. A trap's 304 has, of the
  headers on every answer, what the app's own 304 has: no `Vary` behind
  nginx's `gzip` and Express's `compression()`. And a part of a file trap
  says it takes ranges only where the app's part does: nginx's has no
  `Accept-Ranges`. Compared with those two and with Caddy's `encode`:
  behind nginx a trap and a file of the app's got the same answer in each
  of 60 ways of asking. The
  [limits](docs/limits.md#what-can-give-a-trap-away) say what is left,
  and why two other tells stay.
- The admin listener's `GET /clients` says of each client why it is at its
  level (the alert that raised it, by its id in the log), until when,
  whether it is blocked, and how many of its requests were refused. The
  new command `baitwire clients` lists that and releases a client.
- A dry run of blocking: where `serve` only alerts, it notes on each
  request for the app from a client above normal the level the client had
  (`"level"` in the access log), which is what `--block-suspects` and
  `--policy block` would have refused; a request it does refuse has
  `"blocked":true`. The counts are in `/clients`, in the metric
  `baitwire_app_requests_above_normal_total`, and `report` adds them up
  from the access log.
- Every line of the alert log and of the access log starts with `v`, the
  version of that log's lines, `1` for both, and so does what a `json`
  webhook is sent. The reference says what may be added under a number and
  what raises it; a line with no `v` is one of version 1. `report`, `watch`
  and `serve --keep-levels` pass over a line of a higher version than they
  know, and say so. `deploy/shipping` holds a Vector configuration that
  reads both logs and sends them to Elasticsearch or OpenSearch, with the
  index template they need there.
- `serve --allow-file FILE` reads more clients that go straight to the
  app, a line each with a note, at start, on `SIGHUP` and when asked
  through the admin listener. The new command `baitwire allow --add ADDRESS
  --note TEXT` adds one and has `serve` read the file, which also releases
  the client; a file with a line that cannot be read is not taken, and the
  list stays as it was. `report` names the suspects that came back to one
  trap at a steady pace, as an uptime check or a scheduled scanner does,
  with what else they did, and says how to let one through. The Docker recipe sets the
  flag, and `./logs.sh allow` adds a client there.
- `--admin unix:/run/baitwire/admin.sock` puts the admin listener on a
  Unix socket for `serve`'s user and group: on a host with other
  accounts, or an app that runs as another user, neither reaches it,
  where a loopback address is open to both. `serve` takes only a folder
  that nobody else can change, up to the root, and holds a lock beside
  the socket. `health`, `clients`, `allow` and `webhook` take the same
  name, and the guide's systemd unit uses it. Where the socket's folder is
  not there `serve` makes it, in a folder that is and where nobody else
  could move it aside, and a link on the way to the socket is followed
  only where no other user could turn it. The Kubernetes sidecar example has its admin
  listener that way, in a volume of baitwire's container alone, and with
  it `health`, `clients` and checks that ask `serve`; before, it ran
  without one, since the pod's loopback is the app's too.
- The admin listener answers `GET /health`: whether the app takes a
  connection and whether the webhook took its last message, with `503` when
  either is not so. `GET /metrics` gives the counts in the Prometheus text
  format: requests by who answered them, the app's answers by status class,
  alerts, confirmations, the webhook's deliveries and the time the proxy
  adds. No series carries an address or a path. The new command
  `baitwire health` reads the first and ends with 0, 1 or 2, so a container
  whose image holds nothing but baitwire can check itself; the Compose
  recipe does, and its `preflight.sh` now fails when the webhook did not
  take the test alert.
- `serve --keep-levels` reads the alert log back at start and gives each
  client the level it had, for what is left of its `--ttl`: a restart no
  longer lifts every block. Off unless asked for; the Docker recipe sets
  it. It needs `--alert-log` to name a file, and takes up only what that
  file holds: do not rotate it just before a deploy. An alert line whose
  signal renewed nothing, as a trap read that a page of another site may
  have sent, now says so (`no_renew`). A log that a killed `serve` left in
  the middle of a line gets that line ended at the next start.
- Each alert has an `id` of its own, in the log and in what a `json`
  webhook is sent. A message the webhook did not take is noted in the alert
  log as a line with signal `not_delivered`, the alert's id and the reason:
  always for one that confirmed a client, once a minute for the rest, with
  a count of those between. The digest counts them. The new command `baitwire webhook` says how the
  deliveries went, sends a test message at any time (`--test`) and sends
  again the alerts that were not delivered (`--resend`), which `serve` holds
  in memory, the last 256. If you read the alert log with a tool of your
  own: a line with no `client` is not an alert.
- Each alert line names what it rests on, in `evidence`: `trap_read`,
  `trail_followed`, `secret_reused`, `masked_secret`, `foreign_secret` or
  `lock_opened`. On the line that raises a client, `watch` and the messages
  say what that is worth: a hint for a trap read, proof for a fake secret
  sent back. The other fields are as they were.
- `report`, `watch` and the message for a confirmed client say "write
  requests the app accepted" for a `POST`, `PUT`, `PATCH` or `DELETE`
  answered 2xx, and count those answered with a redirect apart (`redirected`
  on the alert line): a login page answers a request it turned away with a
  302. `report` no longer says a request "changed something", which a
  status cannot tell, and points to the app's own audit log.
- **Breaking:** the access log keeps a query's names and writes `*` for
  each value, where it wrote the query as sent: reset tokens, signed URLs
  and session ids went with it to whoever collects logs.
  `--log-query-values` writes them as before.
- **Breaking:** `serve` listens on `127.0.0.1:8080` when `--listen` is left
  out, where it listened on every interface (`:8080`). In a container, or to
  take requests from other machines, pass `--listen :8080`; `serve` says so
  at start when the flag is missing.
- A reverse proxy that answers the plan's trap paths with fake secrets made
  for each client, and forwards everything else to the app unchanged, the
  query and path as the client spelled them. Only a WebSocket upgrade is
  passed on, so every other request goes through the guard.
- Finds a fake secret when it comes back: in the URL, a header, Basic auth
  or the first MiB of the body, as sent, percent-decoded or inflated, and
  as the key of a JWT, of a signed Express, Fastify, Flask or Starlette
  cookie, or of a Laravel or Rails encrypted cookie.
- Keeps each client's level (normal, suspect, confirmed), writes an alert
  log, and sends alerts to an address of the operator's (`--webhook`): as
  JSON, or as a message for Slack, Discord, Telegram, ntfy or email, with
  the address read from a file. The message that confirms a client says how
  many requests the app answered it since its first alert. `--webhook-level`
  leaves the lower levels out, and `--webhook-digest` sends a count of them
  every so often.
  Alerts that repeat the same thing are counted, not written.
  `--policy block` gives a confirmed client, and with `--block-suspects` a
  suspect one, the app's not-found answer. An admin listener on loopback
  lists clients and releases one.
- Traps answer as the app does: its not-found page, headers, file server and
  validators are learned at start-up, part by part where the app's parts
  differ. Each trap read asks the app for a made-up name beside the trap and
  takes the time, the header values, the cookies and any refusal from that.
- A client is an IP address; an IPv6 one is its /64 (`--ipv6-prefix`),
  and one that holds an IPv4 client's address (NAT64, Teredo, 6to4) is
  that client.
- `--access-log` writes a JSON line per request, an answer cut off midway
  marked `"aborted":true`. Either log can go to standard output.
- `--detect-masked`, off by default, also confirms a client that sends back
  a fake secret of its own with the middle hidden, as `4f9c2a...5a41`: what
  an agent sends whose tools mask secrets before its model sees them. It
  takes the ends only from the client the secret was made for, and a client
  gets 32 wrong guesses.
- Told to stop, it gives requests in flight 30 s, cuts what is still open
  and ends with status 0; a second signal ends it at once.

### scan

- `scan --against PLAN` writes nothing and tells how a plan made earlier
  stands to the source now: a route or a router where a trap is, a page
  in a folder a `robots.txt` entry names, a setting no trap file names,
  and a trap or an entry the plan lacks. It ends with status 1 when the
  app answers where a trap or an entry of the plan is, and says the same
  each time it is asked, whatever names a scan would draw. `deploy/ci`
  holds a script that runs it and `check` against a preview deploy, and a
  GitHub Actions workflow to copy.
- Proposes a plan from a project's source for Express, NestJS, Fastify,
  Flask, FastAPI, Django, Laravel, Go, Spring Boot, Rails and ASP.NET Core,
  or a generic one for any other app; see [stacks](docs/stacks.md).
- Never reads a real `.env`: it takes setting names, and from the
  project's examples only values that cannot leak anything.
- Draws names, folders, dates and process facts for each scan, from words
  real apps use. `--add` adds traps of your own, drawn the same
  way; see [traps](docs/traps.md).
- Gives the locked endpoint's address a value made for each client, so an
  agent that goes to it as the settings give it is confirmed without using
  the token. The path alone, as an API document gives it, does not confirm.

### check

- Checks before serving that no trap is at a path the app serves and that
  the app's not-found answer can be copied, and names the traps it cannot
  judge because a login hides the app's routes; with `--served`, finds what
  sets the running traps apart from the app.
- Its last line is its verdict: `passed`, `conflict` or `could not judge`,
  where it said `ok` for the first and the last alike. `--strict` ends with
  status 3 on `could not judge`, for a script that must not go on then.
- Refuses a plan that would give the traps away.

### A recipe

- `deploy/compose` is one way to run it, worked through: Docker Compose
  with Caddy or nginx in front and a sample app. `preflight.sh` checks the
  running result (check, two clients, a test alert, client addresses),
  `switch.sh off` takes baitwire out of the path in one step, and
  `logs.sh` runs `watch` and `report` on what the container wrote.
- In it the site stays up when baitwire does not: a request that finds no
  baitwire to connect to goes to the app. `preflight.sh failover` tries it,
  `switch.sh status` tells when it is so, and the docs say what is lost
  meanwhile, what a client cannot do to it, and how to have the site stop
  instead.

### On Kubernetes

- `deploy/helm/baitwire` is a Helm chart that runs `serve` as a Deployment
  of its own in front of the app's Service: the plan from a ConfigMap, the
  secret and the webhook's address from Secrets, a NetworkPolicy that lets
  in, of the cluster's pods, only the ingress controller's, an Ingress or
  a Gateway route, and the alert log on a volume where levels should
  outlast a restart. `deploy/kubernetes/from-chart` has what it makes of
  five sets of values, for a cluster without Helm.
- `deploy/kubernetes/sidecar.yaml` is the other way, to copy from: baitwire
  in the app's pod, with the admin listener on a socket file rather than on
  the loopback the app would share, and `health --alive` as its probes.
- The [guide](docs/deploy.md#on-kubernetes) says what each part is for,
  when a visitor's own `X-Forwarded-For` would be believed, and what was
  tried: one node of kind with Traefik in front, with one pod and with
  two. A cloud load balancer and another ingress controller were not.

### init, rehearse and demo

- `baitwire demo` shows it all with nothing but baitwire installed: a
  sample app that is built in, the proxy in front of it, an attacker's four
  requests, and the report on them. It ends by itself and leaves no file.
- `baitwire init` is the guided way in: it asks one thing at a time, reads
  the app's source, writes the plan and the secret, checks every trap
  against the running app, and leaves a `baitwire-serve.sh`. It keeps a
  plan, a secret or a script that is already there. On a terminal it is
  dressed; in a pipe or in CI it is plain and takes its defaults.
- It asks where alerts should go, sends a first message there, and keeps
  the address in a private file beside the plan.
- It can show a trap fire before anything is deployed: a throwaway copy of
  the proxy on a loopback port, with `init` as the attacker, and each
  answer, alert and level shown. `baitwire rehearse` does the same for a
  plan that is already there. Nothing is written to the alert log.

### watch and report

- `report --client ADDR --export md|json` writes one client's incident to
  hand on: a page of Markdown, or JSON with a schema number. A part of a
  path that is not plainly a name is cut to its ends, query strings are
  gone, and the client is its network unless `--show-address` is given.
  The file says what it leaves out, and what it does not: the words of a
  path, and the client's User-Agent.
- `baitwire watch` follows the alert log and writes each alert as a line:
  when, who, the level it rose to, and what it did.
- `baitwire report` tells what each client above normal did, in order, and
  what the app answered it before any signal, as a suspect and once
  confirmed, with every write the app accepted called out.
- Both read `serve`'s standard output from a pipe (`--alert-log -`), as
  Docker and systemd keep it, and show what a client sent as text, so a
  request cannot redraw the terminal or forge a line.

### Also

- `baitwire help` tells the commands by what they are for, and `baitwire
  help COMMAND` a command's flags and an example. A mistyped command or
  flag is answered with the one that was meant.

- Binaries for Linux and macOS, on amd64 and arm64. Windows is not
  supported: the secret's file mode cannot be checked there.
- A container image from the repository's `Dockerfile`, pushed for each
  release as `ghcr.io/dogukank/baitwire:<version>`, and a
  [deployment guide](docs/deploy.md).
- Release binaries and images carry a signed build provenance once the
  repository is public: `gh attestation verify`.
- The secret file may be mode 0640, read through its group, as a
  container's user reads it; anything more open is refused.
- Fuzz tests for the plan parser, the secret search, the cookie and JWT
  readers, client addresses and keys, and `scan`, run nightly.
- A sealed lab benchmark (`lab/`, `cmd/bwbench`) with an LLM attack
  agent, scripted attackers and scripted benign users against OWASP Juice
  Shop, VAmPI and OWASP crAPI, and `llmgw`, the gateway that caps what a
  run spends. `bwbench batch` repeats every combination within a budget and
  averages the runs; see [the lab](lab/README.md).
- OpenCode as a second lab attacker (`lab/attackers/opencode`), and with
  it OpenCode Zen's free models. `bwbench run --llm-tunnel` runs the
  gateway as a CONNECT tunnel that forwards the agent's own TLS to the
  model host and reads none of it, for a free tier a provider serves only
  to a client that makes its own connection. The agent stays sealed behind
  the gateway, which tunnels to the one host alone, so a shared CDN address
  cannot be used to reach other sites; the run has no cost cap or
  model-request log, only the tunnel's connection log and the transcript.
