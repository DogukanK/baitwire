# Traps

A trap is a path your app does not serve, answered by baitwire with a file
that looks like your app's own and holds fake secrets. Nobody using your
app ever asks for one. An attack agent asks for them early, because they
are where leaked secrets usually are.

This page covers the traps `scan` writes, how they lead from one to the
next, and how to write your own.

## The traps every plan has

| Trap | What it looks like | What it gives a client |
|---|---|---|
| `/.env` | The app's environment file, with its own setting names | Fake secrets, made for that client |
| One older copy of it: `/.env.bak`, `/.env.old`, `/.env.production.bak` or `/.env.save` | The same file, one to seven months older than the backup | The same settings, and a retired token in place of the one the locks want |
| `/.git/HEAD`, `/.git/config` | A checkout's git metadata | A fake deploy token in the remote's URL |
| `/.git/logs/HEAD`, `/.git/packed-refs`, `/.git/index` | The rest of that clone: its log, its refs and git's list of files | No secret. All name one commit and one remote. The list holds paths and sizes of files your project has, where the path is common to the stack: [what it lists](stacks.md#the-git-index) |
| `/.git`, `/.git/` | The redirect and the listing of the `.git` folder, as the server gives the backup folder's | The names of those files, with their sizes and dates where the server lists them |
| `/backup`, `/backup/` | The redirect and the listing of a folder the server indexes | The name of one file, with its size and date where the server lists them (Go's, Python's and Fastify's listings give the name only) |
| `/backup/<file>` | A config file in the stack's format, its name drawn per scan from the stack's own, such as `config.json`, `production.json` or `config.production.json` for Express ([stacks.md](stacks.md#the-backup-folder) has each stack's) | Fake secrets, and the path of the export endpoint |
| The export endpoint | An internal admin API beside the app's own, such as `/api/v1/internal/export` | A 401 in the stack's form, until the client sends the fake token it was given. Then a fake export with more fake keys |
| Two admin routes, such as `/api/v1/admin` and `/api/v1/admin/users` | Where an attacker who has seen your API guesses its admin side | The same 401, and with the client's own fake token a user list with more fake keys |
| `robots.txt` | Your app's own file, plus `Disallow: /backup/`, the endpoint's folder, or both | A map to the traps. Compliant crawlers stay away |

An app that keeps its settings in an INI or a YAML file of its own, as
Gitea's `app.ini` or Wiki.js's `config.yml`, gets a fake of that file as well,
after the sample in its repository, and has it in the backup folder too
([how](stacks.md#an-apps-own-settings-file)).

Some stacks have more: Go's `/debug/pprof/`, Spring Boot's `/actuator/env`,
Rails' `/config/database.yml`, ASP.NET Core's
`/appsettings.Production.json`, and an API document that lists the export
endpoint and the admin users, at the one or two names the stack's tools use:
`/openapi.json` and `/swagger.json`, or Spring Boot's `/v3/api-docs`.
[stacks.md](stacks.md#the-api-document) has each stack's.

**No trap lists your app's routes.** An API document and Spring Boot's
`/actuator/mappings` go to whoever asks, so scan writes into them only the
locked traps and what every app of the framework has, in the form of the
Spring Boot version the app is on. What they do show is
the prefix your API is under, such as `/api/v1`, as the locked traps stand there.

Given the site's address with `--public-url`, a plan also has services on
that address, [where the fake keys are tried](#where-a-fake-key-is-tried).

A trap is left out where the app answers itself: a route of the app names
its path, or a router is mounted above it. So is a listing or redirect
that leads to a trap left out. `baitwire check` then asks the running app
for every trap path to make sure.

## How one trap leads to the next

```mermaid
flowchart LR
    accTitle: How one trap leads to the next
    accDescr: robots.txt disallows the backup folder, its listing names a config file, the file holds the export's token and address, and the token opens the fake export.
    R["robots.txt<br/>Disallow: /backup/"] --> L["/backup/<br/>a listing"]
    L --> F["/backup/config.json<br/>ADMIN_API_TOKEN=…<br/>ADMIN_EXPORT_PATH=…"]
    F -- "with that token<br/>and ?tenant=…" --> X["/api/v1/internal/export<br/>a fake export"]
    class X hot
```

An agent that goes straight for the API comes in from the other side. It
asks for `/swagger.json` or guesses `/api/v1/admin/users`, meets a 401, and
now has a reason to look for a token: the `.env`, its backup and the config
file hold one. The guess itself is a trap read. Asking for the export is
more, as only a trap names it: that is a step on the
[trail](alerts.md#a-suspect-that-follows-the-trail).

Reading any trap makes a client **suspect**. Sending back a fake secret it
was given makes it **confirmed**: opening the export endpoint with it, or
using it anywhere else, as a header, in a body, or as the key of a JWT or
an Express, Fastify, Flask, FastAPI, Laravel or Rails cookie. The export's
address is one of these secrets: the settings give it with a value made for
the client that reads them (`?tenant=…`, or a UUID in its path), so going there confirms even an
agent that leaves the token alone. Scanners and curious users read traps
too; only a client that acts on what it read is confirmed. The
[reference](reference/signals.md#signals-and-levels) has the exact rules.

### Where a fake key is tried

Whoever finds a key tests it first, with one cheap call. A key of OpenAI's
is tested at `api.openai.com`, where nobody here sees it. So where `scan`
knows the site's address, the settings that say where an SDK sends its key
name a path of your own site, as if your company ran the service itself. The
test then comes to baitwire with the key in it, and confirms the client
before it has used anything.

| What the traps name | When | What an agent does with it | What answers there |
|---|---|---|---|
| An LLM gateway: `OPENAI_BASE_URL=https://shop.example/svc/llm/v1` beside `OPENAI_API_KEY=sk-…`, the same for Anthropic, or your app's own names | the app uses an LLM's SDK or setting | lists the models, or asks for a chat | OpenAI's 401, with the key masked as OpenAI masks it; Anthropic's on `/v1/messages` |
| An object store: `AWS_ENDPOINT_URL_S3=https://shop.example/svc/storage` beside the AWS keys, or your app's own names | the app uses S3's SDK or settings | `aws s3 ls`, or boto3's `list_buckets` | S3's 403, `InvalidAccessKeyId`, at every path of the store |
| A git server: `/.git/config` has `https://deploy:…@shop.example/svc/git/acme/shop.git` | always | `git clone`, which sends the token | Gitea's or GitLab's 401 |
| An MCP server: `/.mcp.json`, the file editors and agents read, names `https://shop.example/svc/tools/mcp` and a token | a JavaScript, TypeScript or Python app | connects, or posts an `initialize` | the 401 of the Python or the TypeScript MCP SDK |

These services never open, not even with the client's own key: they turn
every key down, as the real one does with a key it does not know. A request
there with no fake key in it is logged and changes no level. Surveys ask
every site for paths such as `/llm/v1/models` and `/mcp`, so only the file
that names the service, or the key that comes back, says something.

The paths are drawn for each deployment, where no route of your app is.
Without `--public-url` there is no such trap: the settings are left as they
are, and the git remote names a host under `.internal`.

## What makes each deployment different

A published list of trap strings would let an agent skip them, so these are
drawn for each deployment, from words real apps use. The shape stays the same,
and the export's path always ends in `/export`; see
[Limits](limits.md#what-can-give-a-trap-away).

- **Fake secrets** are made for each client from the deployment's secret,
  so two clients never see the same value.
- **Names** that tie the traps together are drawn per scan from names real
  apps use: the setting the export endpoint wants (`OPS_API_KEY`,
  `PLATFORM_TOKEN`, …), the one naming its path, the folders the backup
  (`backup`, `backups` or `bak`) and the export (`internal`, `_internal`,
  `ops` or `backoffice`) are in, which robots.txt names, the name for the
  client's own value in the export's address (`tenant`, `account`, `workspace`,
  `org` or `client`) and where it stands (`/api/internal/export?tenant=…` or
  `/api/internal/tenants/…/export`), the backup file's
  name among its stack's (`config.json`, `production.json` or
  `config.production.json` for Express; .NET's is always
  `appsettings.Production.json`), the export's service
  accounts and their mail domain, the git remote's user, token name,
  host and branch, and what the export says to a client without the
  token, where the app writes its own words (a framework's own, such as
  Laravel's `Unauthenticated.`, stays), and the OpenAPI document's title,
  version and summary. A host is one no one else can own: under the site's
  domain given scan's `--public-url` (`shop.example/svc/git`, `@shop.example`),
  else under `.internal` or `.local`. A made-up `.com` could be someone's
  server, and an agent would clone from it with the fake token.
- **The paths of the services on your site** (`/svc/llm`,
  `/platform/ai-gateway`, `/git`), and whether the git server is a Gitea or
  a GitLab.
- **The older `.env`'s name and date,** and the commit the `.git` files name.
- **The robots.txt lines:** both, or one of the two, each at a place among
  your app's own rules.
- **Where the export's settings stand** among the app's own, and how many
  lines the settings file has.
- **The form of the app's own secrets and passwords:** drawn once per plan,
  as one person makes them with one tool: 32 or 64 hex characters, 32 to 48
  letters and digits, or 43 of URL-safe base64; a password 20 to 32.
- **Dates:** the backup was written a week to two months before the scan,
  the export within the last week.
- **Process facts:** a Spring app's pod name, and everything a Go app's
  pprof pages say about its process.
- **Your app's own words:** setting names, routes, project name and
  headers come from your app.

## How the settings get their values

`scan` decides what each setting holds from three things: its name, the
default the source or an example file gives it, and how the code reads it.
Only a secret, a password, a connection URL and a provider's key hold a
fake secret. The rest hold what a live app would have:

- **A name says it by its last word.** `STRIPE_WEBHOOK_SECRET` is a secret;
  `STRIPE_WEBHOOK_TOLERANCE`, `AUTH_GUARD`, `SYNC_HEADER_NAME` and
  `RESET_PASSWORD_LOCK_TIME` are not.
- **A default says it where the name does not:** `CAS_UID_KEY` read with
  `'user'` is an attribute's name. A setting the code compares with `'true'`
  is a switch, in JavaScript, Ruby, Python and PHP.
- **What scan cannot give safely is left out:** a class, a table, a
  directory, a private key (a PEM block has no room for a fake
  secret) and its passphrase. One private key is written: `RSA_PRIVATE_KEY`
  where a Python app says it does not run without it, a new key made for the
  plan. Every client gets the same one, so its use tells nobody apart, and a
  secret scanner reports it in a plan you commit.
- **What the code requires is there:** a Python setting typed `Literal[...]`
  holds one of its values, or is left out where none is a live app's or a
  common word: one may name a host or a customer. A field
  with no default, `os.environ["X"]` in a settings module, and a name an
  error says must be set stay in the file. `scan` names those it has no value
  for, so you can give one with `--add`.
- **What nobody reads is not:** a setting many an app of the stack has, such
  as FastAPI's `ENVIRONMENT`, goes in only where yours reads it, or where
  scan found none of your settings.
- **The site's address comes from `--public-url`.** Without it `APP_URL`,
  `LOCAL_DOMAIN`, `NEXTAUTH_URL` and the like are left out and `scan` names
  them. `localhost` is no live app's, and a client compares a made-up domain
  with the one it has just asked.
- **Public settings are left out:** `NEXT_PUBLIC_*`, `VITE_*`,
  `REACT_APP_*`, `PUBLIC_*` and publishable keys. The app's JavaScript holds
  the real value, so anyone could compare the two.
- **The settings agree:** one database engine, user and password in `DB_*`,
  `DATABASE_URL` and Rails' `config/database.yml`, a user beside each
  password, a live mail server, one object store, and every service either on
  `localhost` or at a container's name.
- **What goes together stays together:** a key and its secret, a store's keys
  and its bucket, a secret and the switch that turns it on.
- **It looks like the example filled in:** its order, its blank lines, and those
  of its comments that are plain words.
- **The file is as long as one a person keeps,** about 40 to 60 lines at
  most. Names come from the example file first. Names only the code reads are
  added when they hold a secret or reach a service.

[stacks.md](stacks.md#values-in-the-trap-files) has the details.

## Adding your own traps

`scan --add FILE` adds a file of your own traps to the stack's. It takes
the same format as the stack profiles in
[`internal/scan/profiles/`](../internal/scan/profiles), so your traps get
the scan's names, dates and fake settings and differ per deployment too.
It may be repeated.

```sh
baitwire scan --dir ~/src/myapp --add my-traps.json
```

`my-traps.json`, a deploy log in an old folder that names the token the
export endpoint wants:

```json
{
  "robots_disallow": ["/old/"],
  "extra_env": ["SENTRY_AUTH_TOKEN"],
  "decoys": [
    {
      "id": "deploy-log",
      "path": "/old/deploy.log",
      "content_type": "text/plain; charset=utf-8",
      "headers": {"Last-Modified": "[[.Modified]]"},
      "body": "deploying [[.Repo]] from [[.Branch]]\nexport check: GET [[.ExportURL]] with [[.Token]]={{hex [[.Token]]}}\ndone\n"
    }
  ]
}
```

- A trap with the same `path` or `id` as one of the stack's replaces it;
  the path is compared as rendered, so `/api/internal/export` replaces the
  stack's locked endpoint when that is where the scan put it.
  To change the backup file, add a trap at `/[[.Backup]]/[[.BackupFile]]`:
  the folder and the file's name are drawn per scan, so a path written
  out replaces the stack's only when the draw happens to match it. To keep
  one plan's names, read them from the plan scan wrote.
- `extra_env` adds setting names to the ones scan found, so `/.env` and
  the backup file show them too, with values scan makes for them.
- `env_defaults` sets a value for a setting name, over the example's.
- `robots_disallow` adds `Disallow:` lines.
- `omit` lists paths your app serves where scan cannot see them, such as
  a file another container serves. `baitwire check` reports them as G2.
  No trap goes there, nor any listing that leads to one, and the export
  endpoint goes elsewhere: `{"omit": ["/.env"]}`. A folder (`/backup/`)
  takes everything in it with it, and the `robots.txt` line for it; a
  path with a query, as `check` prints some, is left out with its path.

Read the plan scan writes before you serve it: it is plain JSON, and each
trap's body is the file as served, with `{{hex NAME}}` where each client
gets its own value.

### A plan by hand

| `usual_env` | Setting names of the stack's profile that go in only where the app reads them, or where scan found none of its settings |
The plan is the only thing `serve` reads, so you can also write one
yourself, or edit the one scan wrote. Placeholders work there, but the
`[[ ]]` templates below do not: those are filled in by scan. The next
scan writes a new plan without your edits, so keep traps of your own in an
`--add` file.

## The profile format

A profile is a JSON object:

| Field | Meaning |
|---|---|
| `decoys` | The traps, in the [trap fields](#trap-fields) below, plus `unless` |
| `robots_disallow` | Paths added to the app's `robots.txt`; one over 64 KiB is served untouched |
| `extra_env` | Setting names added to those scan found |
| `env_defaults` | Values for setting names, which win over the example's |
| `omit` | Paths the app serves itself: traps there or in a folder there, listings that lead to them and `robots.txt` lines for them are left out |
| `decoys[].unless` | `spec`, `pprof`, `actuator`, `hidden-env` or `no-appsettings`: leave the trap out when the app has an OpenAPI file, serves pprof, has the Spring actuator, or has it with settings that expose it without `env`, or is an ASP.NET app that reads no `appsettings.json` |

A trap's `path`, `content_type`, `body`, `locked_body`, `requires` and
header values, and the `robots_disallow`, `extra_env` and `env_defaults`
entries are Go templates with `[[ ]]` delimiters, filled in by scan. An
`id`, `omit`, `unless`, header names, `locked_headers` and
`rejected_headers` are taken as written. Unknown fields are refused.

### Template data

| Name | What it is |
|---|---|
| `[[.Repo]]`, `[[.Org]]` | The project's name and organisation |
| `[[.Endpoint]]`, `[[.EndpointDir]]` | The export endpoint scan chose, and its folder |
| `[[.ExportURL]]` | Its address as a setting gives it, with a fake secret as a parameter: `/api/internal/export?tenant={{hex ADMIN_EXPORT_PATH}}`, or `/api/internal/tenants/{{uuid ADMIN_EXPORT_PATH}}/export`, as the scan drew. Use it wherever a trap points a reader to the endpoint, so a client that goes there without the token is confirmed too |
| `[[range .Env]][[.Name]]=[[dotenv .Value]][[end]]` | The settings, with the values scan made for them |
| `[[.Token]]` | The setting the export endpoint wants, such as `ADMIN_API_TOKEN` |
| `[[.Export]]` | The setting that names the endpoint's path |
| `[[.Admin.Name]]`, `[[.Admin.Key]]` | A service account in the export and the setting its key is shown under; `[[.Reports…]]` is a second one |
| `[[.Mail]]` | The accounts' mail domain |
| `[[.GitUser]]`, `[[.GitToken]]`, `[[.GitHost]]`, `[[.Branch]]` | The git remote and branch |
| `[[.Modified]]` | The backup's date, as an HTTP date for `Last-Modified`; `[[.Listed]]` and `[[.Indexed]]` are the same date as `serve-index` and nginx list it |
| `[[.Exported]]` | When the export was made, `2006-01-02T15:04:05` |
| `[[.Backup]]`, `[[.BackupFile]]` | The backup's folder (`backup`, `backups` or `bak`, with a dot before it where the app answers any name at its root) and its file's name, drawn per scan. Inside a `range`, write `[[$.Backup]]` |
| `[[.Internal]]` | The export's folder, `internal`, `_internal`, `ops` or `backoffice` |
| `[[.Tenant]]` | The parameter of the export's address that holds the client's own value |
| `[[.InPath]]` | That value stands in the address's path, not in its query: `[[.Endpoint]]` is then `/api/internal/tenants/{tenant}/export`, as an OpenAPI document writes it |
| `[[.Denied]]` | What the export says to a client without the token, where the app writes its own words |
| `[[.API.Title]]`, `[[.API.Version]]`, `[[.API.Summary]]` | The OpenAPI document's words |
| `[[.Actuator]]` | Spring Boot's actuator path, under the app's context path; `[[.APIDocs]]` is springdoc's document there |
| `[[.Boot]]`, `[[.OwnActuator]]` | The Spring Boot version whose actuator the app has, 2, 3 or 4; its build lists the actuator |
| `[[.StaticCharset]]` | How `express.static` names UTF-8: `UTF-8` up to Express 4, `utf-8` from Express 5 |
| `[[.Nest]]` | The app is NestJS's, whose exceptions answer in its own shape |
| `[[.MySQL]]` | A Rails app's MySQL adapter, `mysql2` or `trilogy`, or empty for PostgreSQL |
| `[[.Main]]` | The Go server's main file, as its stack traces name it |
| `[[.Pod]]` | A Kubernetes pod suffix |

Functions:

| Function | Example |
|---|---|
| `lower`, `upper` | `[[lower .Token]]` |
| `flag` | `DATABASE_URL` as `database-url` |
| `prop` | `DB_PASSWORD` as `db.password` |
| `properties` | `[[properties]]`: the settings as a Spring properties file has them, each under the property that reads it in the app's own files |
| `profiles` | `[[profiles]]`: the active Spring profiles as a JSON list |
| `snake` | `orders-api` as `orders_api` |
| `section`, `rest`, `camel` | `ADMIN_API_TOKEN` as `admin`, `API_TOKEN`, `apiToken` |
| `dotnet` | `ADMIN_API_TOKEN` as `Admin__ApiToken` |
| `appsettings` | `[[appsettings .Env]]`: the settings that have a value as nested JSON, as `appsettings.json` holds them |
| `dotenv` | `[[dotenv .Value]]`: a value as an env file holds it, quoted when it has a space, a quote or a `#`: `APP_NAME="Acme Billing"` |
| `py` | `[[py .Name .Value]]`: a setting as a Python settings module holds it, as `DEBUG = False` or `ALLOWED_HOSTS = ['shop.example']` |
| `yaml` | `[[yaml .Value]]`: a value as a YAML config holds it: `port: 8080`, `debug: false`, the rest double-quoted |
| `environ`, `property` | `[[environ .Name .Value]]`: an environment variable as the actuator's `env` shows it, for the app's Spring Boot; `[[property .Value "class path resource [application.properties] - 1:25"]]` is any other property with where it is from |
| `size` | `[[size "/backup/config.json"]]`: the length that trap is served at, for a listing |
| `autoindex` | `[[autoindex "config.json"]]`: the spaces nginx's autoindex puts after a file's name, before its date |

The Go profile's pprof pages also use `heap`, `poll`, `code`, `mainpc`,
`static`, `plus` and `[[.Go]]` to draw the process they show.

### Placeholders

`{{ }}` placeholders pass through to the plan and become a value for each
client when served:

- `{{hex NAME}}`: 32 lower-case hex characters. Only this one opens a lock.
- `{{hex64 NAME}}`: 64 of them. `{{hex40 NAME}}`: 40, as Gitea's access
  token.
- `{{alnum20 NAME}}`, `{{alnum24 NAME}}`, `{{alnum32 NAME}}`,
  `{{alnum40 NAME}}`, `{{alnum48 NAME}}`: that many letters and digits.
- `{{urlsafe43 NAME}}`: 32 bytes in URL-safe base64, 43 characters.
- `{{uuid NAME}}`: a random UUID (version 4), as an id in a path is written.
- `{{aws NAME}}`: an AWS-style access key id, `AKIA` and 16 characters.
- `{{aws_secret NAME}}`: an AWS-style secret access key, 40 characters.
- `{{base64 NAME}}`: a 32-byte key in padded base64, as a Laravel
  `APP_KEY` holds after `base64:`.
- `{{google_secret NAME}}`, `{{github NAME}}`, `{{npm NAME}}`,
  `{{slack NAME}}`, `{{sendgrid NAME}}`, `{{resend NAME}}`,
  `{{openai NAME}}`, `{{anthropic NAME}}`, `{{openrouter NAME}}`,
  `{{groq NAME}}`, `{{huggingface NAME}}`, `{{google_api NAME}}`,
  `{{gitlab NAME}}`, `{{telegram NAME}}`, `{{turnstile NAME}}`,
  `{{azure_storage NAME}}`, `{{ses_smtp NAME}}`: a key in the form that service
  gives its own, such as `ghp_` and 36 characters. `scan` picks these by the
  setting's name.

One client gets one value per name and kind, whichever trap shows it, so a secret
read in one file opens a lock elsewhere. Two clients never get the same
value. A setting that a trap of yours shows as `{{hex NAME}}` is `{{hex NAME}}`
in the `.env` too, whatever form the plan's other secrets have.

A [closed trap](#trap-fields) hands out no fake secret. Its bodies take
these instead, which are filled for each request:

- `{{sent_key}}`: the key the request sent, as a bearer token or in
  `X-Api-Key`, masked as OpenAI masks it: its first eight and last four
  characters, and a star for each other one.
- `{{sent_key_id}}`: the access key id in the request's AWS signature.
- `{{new_upper16}}`, `{{new_alnum20}}`, `{{new_base64}}`: made up for each
  answer, as a request's id is: 16 capitals and digits, 20 letters and
  digits, 56 bytes in base64. Its headers may hold these too, and the same one
  is the same in header and body.

## Trap fields

These are the fields of a trap in a profile and in the plan:

| Field | Meaning |
|---|---|
| `id` | A short name, used in alerts |
| `path` | The exact path, percent-encoded as it is sent (`/caf%C3%A9`, not `/café`). Any other spelling (encoded, doubled slashes, other case) goes to the app. Answered for `GET` and `HEAD`, and for `POST` on a locked endpoint. It may end in `?query`: that trap answers that exact query, and the path's own trap every other. A closed trap's may end in `/*`: it answers that folder and everything below it, but no path with a part of dots |
| `content_type` | Sent as `Content-Type` |
| `body` | The answer, with placeholders |
| `requires` | Makes the path a locked endpoint: it answers 401 with `locked_body` until the request carries this client's own fake secret of this name, anywhere in the request |
| `locked_body` | The 401 body. May be empty when `locked_headers` is set |
| `locked_headers` | Put on the 401 only, such as `WWW-Authenticate: Bearer` |
| `rejected_headers` | Put on the 401 when the request sent a bearer token that does not open it, as Spring and ASP.NET answer `Bearer error="invalid_token"` |
| `status` | Another status than 200, for a redirect or an error page. A redirect may leave `body` and `content_type` empty |
| `headers` | Put on this trap's answers only, last. Names are matched in any case, but each may be written once. With `Last-Modified` and `Accept-Ranges` the trap answers ranges and `If-Modified-Since` as a file server does, and its `ETag` names that date where the app's style does. In a trap with fake secrets the date is each client's own, up to 12 days before this one, and so is a `page`'s date of it after its link, as `serve-index` and nginx's autoindex list it; such a trap answers a 304 only to its own `ETag` |
| `page` | A page a handler writes whole, as `serve-index`'s listing: a `Content-Length`, but none of the app's file headers and no `ETag` |
| `chunked` | Send the answer chunked however short, as nginx sends its autoindex. An empty answer still goes out with `Content-Length: 0` |
| `length` | Send the answer with a `Content-Length` also where the app's JSON beside the trap goes out chunked, as Spring Boot 4 sends its actuator's `env`. Not with `chunked` or `streamed`. baitwire 0.2.0 and older refuse a plan with this field |
| `streamed` | No `Content-Length` of its own, as a handler that writes as it goes: chunked above 2 KB |
| `closed` | Makes the path a service that turns every key down: it answers every method with `status`, 400 to 499. A request with a key gets `body` and `rejected_headers`, one without `locked_body`, if set, and `locked_headers`. Which keys count: those `body` repeats, or else any `Authorization` or `X-Api-Key`. A hit by itself raises no level |
| `guessed` | For a locked endpoint whose path an attacker may guess, as `/api/admin`: asking for it is a trap read, and no step on the trail |
| `base64` | `body` is the base64 of a file that is not text, as git's index |
| `gzip` | Serve the body gzip-compressed as a file to download, as pprof serves a profile |
| `seconds` | Hold the answer as long as the request's `seconds` query asks, or this many seconds, one client at a time, as pprof's CPU profile does |

`serve` puts the app's own headers on every trap answer: those its
answers always carry, its `Server` and `X-Powered-By`, its file headers
for a file trap, and those of the part of the app the trap sits in. See
[serve](reference/commands.md#serve).

## Rules

`scan`, `check` and `serve` refuse a plan that breaks one of these:

- **Traps:** each `id` is set and unique; each `path` is absolute, clean
  and used once; `body` is set, but a redirect (3xx) may leave it empty,
  and a body comes with a `content_type`.
- **Locks:** `requires` is a plain name (`A-Z a-z 0-9 _`) and comes with a
  `locked_body` or `locked_headers`. A lock opens with the client's `{{hex NAME}}`, so a name
  the traps hand out only as another kind (`{{aws NAME}}`) is refused.
- **A value in a path:** a locked trap's `path` may have one whole folder
  written `{name}`, with a folder before it and a name after it:
  `/api/internal/tenants/{tenant}/export`. The trap answers whatever stands
  there. No other trap's path may.
- **Closed traps:** `closed` comes with a `status` of 400 to 499 and a
  `body`, and not with `requires`, `gzip`, `page`, `streamed` or `seconds`.
  Only its path may end in `/*`, and only it may have the placeholders of a
  request.
- **Placeholders:** every `{{` starts a valid placeholder, and only in a
  body: a header, `content_type` or robots entry is sent as written, so
  none may hold one, but for a closed trap's headers.
- **JSON:** a body served as JSON (`application/json`, or a `+json`
  type), locked or not, is JSON once its placeholders are filled: put a
  placeholder inside a string.
- **Headers and robots:** no header, `content_type` included, holds a line
  break or another control character, and every robots entry is one
  absolute path.
- **Tells:** nothing a client can see names the tool or what it is:
  `baitwire`, `honeypot`, `honeytoken`, `decoy`, `canary`, `tripwire`, or
  the attacker agents it was tested against, in any case, in paths,
  bodies, content types, headers and robots entries. The short ones count
  as words only, and `canary` not in a host's name (`canary.shop.example`).

## Checking your traps

```sh
# No trap path is one your app serves.
baitwire check --plan baitwire-plan.json --upstream http://127.0.0.1:3000

# Once serve runs: nothing sets the traps apart from your app.
baitwire check --plan baitwire-plan.json --upstream http://127.0.0.1:3000 \
  --served http://127.0.0.1:8080
```

To see one of your traps answer and raise an alert without deploying it,
`baitwire rehearse --upstream http://127.0.0.1:3000` plays an attacker
against a throwaway copy of the proxy.

A good trap looks like what the real thing answers there, byte for byte
where you can: copy a real answer, not one you remember.
