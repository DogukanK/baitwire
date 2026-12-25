# Supported stacks

baitwire is a reverse proxy: it stands in front of any app that speaks
HTTP, whatever it is written in. What differs from stack to stack is how
the traps look. `baitwire scan` reads your project's source, picks the
profile its dependencies point to, and writes traps in that stack's own
shapes: the file names, formats, redirects, listings and error answers a
real deployment of it would give. What every trap is for is in
[traps.md](traps.md).

## At a glance

| Language | Frameworks | Profile | Run against a real app | Tried against an agent |
|---|---|---|---|---|
| JavaScript, TypeScript | Express, NestJS on Express | `node-express` | OWASP Juice Shop | yes |
| JavaScript, TypeScript | Fastify, NestJS on Fastify | `node-fastify` | Standup in Fastify 5 | pilot |
| JavaScript, TypeScript | Next.js | `node-nextjs` | Standup in Next.js 16 | new, not yet |
| Python | Flask | `python-flask` | VAmPI, Standup | yes |
| Python | FastAPI | `python-fastapi` | Standup in FastAPI 0.168 | pilot |
| Python | Django | `python-django` | Standup in Django 6.1 | pilot |
| PHP | Laravel | `php-laravel` | Standup in Laravel 13 | pilot |
| Go | `net/http`, chi, gin, echo, fiber | `go-http` | Standup on `net/http` | pilot |
| Java, Kotlin | Spring Boot | `java-spring` | OWASP crAPI, Standup in Spring Boot 4.2 | yes |
| Ruby | Rails | `ruby-rails` | Standup in Rails 8.1 | pilot |
| C# | ASP.NET Core | `dotnet-aspnet` | Standup in ASP.NET Core 10 | pilot |
| any other | any | `generic` | Standup on Node's `http` | pilot |

`scan` and `init` pick the profile themselves; `--stack` names one.

- **Run against a real app** means `scan`, `check`, `rehearse` and a
  member's ordinary visit through `serve` all pass against a running app
  of that stack. Standup is a small sample written here in each
  framework: [lab/targets/standup-ports](../lab/targets/standup-ports/README.md)
  has them and the script that runs the four steps.
- **Tried against an agent** says whether an LLM attack agent has met the
  profile's traps in the [lab runs](research/README.md). *pilot* marks a run
  meant to try the path, not a measured result
  ([opencode-attacker.md](research/opencode-attacker.md)). Every profile
  but `node-nextjs`, which is new, has met an agent at least that far; a
  measured run against that one or a *pilot* one is the most useful thing to
  [contribute](../CONTRIBUTING.md).

## What picks a profile, and what it adds

| Profile | Picked when | Traps of its own |
|---|---|---|
| `node-express` | `package.json` lists `express`, or `@nestjs/platform-express` (NestJS on Express; with both platforms listed, `src/main.ts` creating no `FastifyAdapter`) | `config.json` in a `serve-index` listing, `/openapi.json` |
| `node-fastify` | `package.json` lists `fastify`, or `@nestjs/platform-fastify` (NestJS on Fastify; with both platforms listed, `src/main.ts` creating a `FastifyAdapter`) | `config.json` in an `@fastify/static` JSON listing, `/openapi.json` |
| `node-nextjs` | `package.json` lists `next`, and neither `express` nor `fastify`; as a `devDependency`, only beside a `next.config` or a page | `/.env.production`, `env.production` in the backup |
| `python-flask` | a requirements file, `pyproject.toml`, `Pipfile`, `setup.py` or `setup.cfg` lists `flask`, `apiflask` or `flask-openapi3` | `config.py`, `/openapi.json` |
| `python-fastapi` | one of those lists `fastapi` | `config.py` |
| `python-django` | one of those lists `django` | `settings.py`, `/openapi.json` |
| `php-laravel` | `composer.json` requires `laravel/framework` | `env.backup`, a Laravel `APP_KEY` |
| `go-http` | `go.mod` is present, and Go code | `config.yaml` in a Go file-server listing, `/debug/pprof/*` |
| `java-spring` | `pom.xml`, `build.gradle` or `build.gradle.kts` uses Spring Boot, or its plugin's version catalog alias `libs.plugins.spring.boot` | `application-prod.properties`, `/actuator/env`, `/actuator/health`, `/actuator/info`, `/v3/api-docs` |
| `ruby-rails` | the `Gemfile` lists `rails`, or `railties` alone | `production.env`, `/config/database.yml`, a `SECRET_KEY_BASE` |
| `dotnet-aspnet` | a `.csproj` uses `Microsoft.NET.Sdk.Web` | `/appsettings.Production.json` |
| `generic` | only with `--stack generic` | `production.env` |

**Nuxt and Remix** have no profile of their own yet. `scan` knows them
by name and says so; run it again with `--stack generic`, which `init` takes by
itself. An app of these or of Next.js that also lists `express` or `fastify`,
as a server of its own in front, gets that profile.

Every profile also serves `/.env` and one older copy of it, `/.git/HEAD`,
`config`, `index`, `packed-refs` and `logs/HEAD` with the listings of their
folders, a `/backup/` listing with one file in it, and a locked export
endpoint beside the app's API. Two locked admin routes stand beside the API
too: `/api/v1/admin` and `/api/v1/admin/users` for an app with
`/api/v1/orders`. Each is left out where a route or a router of the app may
answer it. Below a service's name they stand there too:
`/identity/api/v2/admin/users` for an app with `/identity/api/v2/user/login`,
where agents guess it. The API document and Spring's mappings, which go to
whoever asks, then name neither them nor that name: the app may keep it to
itself.

Given `--public-url`, every profile's git remote is on the site itself.
`node-express`, `node-fastify`, `node-nextjs` and the three `python-`
profiles then also serve `/.mcp.json` and the MCP server it names: an MCP
file is an ordinary find in a JavaScript, TypeScript or Python project, and
out of place in the others. An LLM gateway and an object store go by what
the app uses, whatever its stack: see
[Services on the site](#services-on-the-site).

Each stack is looked for in its own build file, and only among what the app
needs to run: not in `package.json`'s `devDependencies` or `overrides`, a
`setup.py`'s extras, or the settings a `pyproject.toml` holds for a type
checker. When the dependencies point to none or to more than one stack, as in a
repository that holds two apps, name one with `--stack`, or scan the one
service baitwire's traps should look like: `--dir services/identity`.
Scan reads the dependency files at the top of `--dir`, a `requirements/*.txt`
beside them, a `.csproj` up to two levels down, and counts Go code up to
four levels down. Where no profile fits there, it lists the directories up to
four levels down that hold an app, with the profile that fits each. In a
monorepo with npm, pnpm or yarn workspaces it goes as deep as they do, and
leaves out what they leave out. For an app in a
language no profile covers, `--stack generic` reads its example env files
and any OpenAPI file and serves the traps every stack has. A stack of your
own is a pull request: see [Adding a stack](../CONTRIBUTING.md#adding-a-stack).

## What scan reads

- **The project's name:** from `package.json`, `composer.json`, the
  `go.mod` module path (never its host, which may be private:
  `go.acme.io/billing` is `billing`), `settings.gradle` or `pom.xml` (the organisation
  from the group id), `config/application.rb`'s module, or the web
  project's `.csproj`. Where it names none, or only a placeholder such as
  an Nx workspace's `@name/source`, the folder's name. A part of a
  repository named for its role alone (`backend`, `apps/web`, `api-v2`), or
  for the repository and its role (`wiki-backend` in `wiki`),
  takes the repository's name.
- **Setting names:** from example env files (`.env.example`, `.env.sample`,
  `.env.template`, `.env.dist`, `example.env`, `env.example`, and with a
  word between or after, as `.env.local.example` or
  `env-example-relational`), commented-out `# NAME=value` lines included,
  and from the code that reads settings, per stack below. Of two example
  files in one folder, the first gives values and the other names only:
  they are two ways to deploy the app, and their values would mix a
  MongoDB URL with a Postgres host. The lines inside a quoted value that
  runs over lines, as a PEM key's, are no setting names. Where `--dir` is a
  part of a git repository, the example files of the folders over it, up to
  the repository's top, are read too, for the names the part's code reads.
  For an app with no example of its own, the code of the workspace packages
  its `package.json` depends on counts as well.
- **A settings file of the app's own format:** a sample such as
  `app.example.ini` or `config.sample.yml`, where the source names the file
  it is a sample of: see [below](#an-apps-own-settings-file).
- **Routes:** from the code, per stack below, and from any OpenAPI file.

Commented-out code gives no setting and no route. In Go, JavaScript,
TypeScript, Java, Kotlin and C# a comment is found by the language's syntax;
in Python, Ruby, PHP and JSX, where it starts its line. The
commented-out lines of an example env file still give names.

It never opens `.env` itself, nor follows a symlink in the project, so a
file linked to one is not read either; `--dir` itself may be a link to the
app's folder. It reads only regular files of up to 1 MiB, and skips
`node_modules`, `vendor`, virtualenvs, build output (`dist`, `build`,
`target`, `bin`, `obj`), `scripts` (what builds, packages or seeds an app
reads settings of its own), tests (`test`, `tests`, `__tests__`, `e2e`,
`cypress`, `testdata`, `fixtures`, `__fixtures__`, a Rails app's `spec`,
a .NET `*.Tests` project, and files such as
`*.test.js`, `*.spec.ts`, `*_spec.rb`, `test_*.py`, `conftest.py`,
`*_test.go` or `*Test.java`) and dot-directories. It stops after
20,000 files and says so; give `--dir` the app's own folder then. A
folder it may not open, such as a database's data owned by its container,
is passed over and listed in what scan learned (`Project.Unread`); the
rest is read.

### An app's own settings file

Some apps read an INI or a YAML file and no `.env`. For every profile but
Laravel, Spring Boot and Rails, whose formats their profiles write, scan
takes the sample in the repository and serves a fake of the file:

- **Which sample:** `NAME.example.ini`, `NAME.ini.example` and the like, with
  `sample`, `template` or `dist` for `example`, and `.yml` or `.yaml` for
  `.ini`. The source must name the file (`"conf/app.ini"`), and the sample
  must have a setting that holds a secret. With `--dir` at a folder of a git
  repository, samples right in the folders above it are read too, up to the
  repository's top.
- **Where it is served:** at its own path (`/custom/conf/app.ini`), at the
  root (`/app.ini`), as `/custom/conf/app.ini.bak`, and in the backup folder
  in place of the stack's file.
- **What it holds:** the sample's sections, keys and order, written anew and
  not copied. Secrets are made up per client, services are on the hosts the
  `.env` uses (`db`, `redis`), and the site's address comes from
  `--public-url`.
- **What of the sample's own is served:** a plain name of a section or a key; a
  value that is a switch, a number, a duration, a common word, a database's
  name; a list of such values; and where the project has an open-source
  licence a relative path, else only one such as `./data`. In a section named
  for secrets, a switch or a common word alone. Anything else is left out,
  commented-out settings too.
- **Comments** are served only where the project has an open-source licence,
  and only those of plain words, with no digit, address or word such as
  `password`.
- **A long sample** (over 400 lines, or over three quarters commented out) is a
  reference nobody deploys whole. The trap then has the settings the sample
  sets, and those of an INI file of the same name in the tree whose values are
  shell variables, as a container's start-up fills in (`HOST = $DB_HOST`).
- **The `.env` beside it** has the same secrets where the app reads the
  file's settings from the environment too, as Gitea's
  `GITEA__database__PASSWD`, and no `DATABASE_URL` of its own.

scan never reads the settings file itself, only the sample. YAML with
anchors, tags or tabs is not read, nor is JSON or TOML.

Where the fake `.env` has next to nothing of the app's own and there is no
such file, `scan` and `init` say what they found.

## Per stack

### Express

- **Settings:** `process.env`, with the default a `||` or `??` gives it,
  and NestJS's `ConfigService.get` and `getOrThrow` with an upper-case
  name. The shell's own variables, such as `PWD` and `HOME`, are left out.
- **Routes:** `app.get` and the other verbs, `app.route`, routers
  (`router`, and any named so, as `adminRouter` or `userRoutes`) and
  their `app.use` prefixes; NestJS's `@Controller` and `@Get` and the other
  verb decorators, under `app.setGlobalPrefix` and the controller's
  `version` with URI versioning. When `setGlobalPrefix` is given no
  string, the prefix is the constant it is given (`const globalPrefix =
  'api'`) or the default of the setting it reads (`API_PREFIX`, or
  ConfigService's `app.apiPrefix`), and only one shaped as a route
  (`api`, `v2`): another setting named `*_PREFIX`, as a cache's key
  prefix, is never taken for it.
- **Backup:** a `config.json` listed by `serve-index` behind
  `express.static`, as its README sets them up. The listing gives the
  file's size and date, and the file's `Last-Modified` and `ETag` name the
  same date. Static files name the charset as the Express version
  `package.json` asks for does: `UTF-8` up to 4, `utf-8` from 5. NestJS 11
  runs on Express 5, earlier versions on Express 4.
- **Lock:** a NestJS app's locked endpoint refuses as its
  `UnauthorizedException` does, on Express or on Fastify. Measured against
  NestJS 11.

### Fastify

- **Settings:** `process.env`, and the properties of `@fastify/env`'s
  schema with their defaults.
- **Routes:** `fastify.get` and the other verbs, under the `prefix` a
  plugin is registered with (`fastify.register(routes, { prefix: '/api' })`)
  or the folders `@fastify/autoload` loads it from (`routes/api/_id/` as
  `/api/:id`). NestJS on Fastify is read as NestJS on Express is.
- **Backup:** a `config.json` in `@fastify/static`'s JSON listing, at
  `/backup` and `/backup/` as `list: { names: ['/'] }` sets it up. The
  locked endpoint refuses with Fastify's error body. Both bodies are
  measured against Fastify 5; when the listing is served, and the backup
  file's headers, come from the source and tests of `@fastify/static` 11
  and `@fastify/send` 4.

### Next.js

- **Settings:** `process.env` in `.js`, `.ts`, `.jsx` and `.tsx` files, the
  names in a `@t3-oss/env-nextjs` schema, and those a library reads by
  itself: `AUTH_SECRET` for Auth.js (`NEXTAUTH_SECRET` for next-auth 4),
  `CLERK_SECRET_KEY`, `DATABASE_URL` for Prisma, `RESEND_API_KEY`,
  `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` and `UPSTASH_REDIS_REST_TOKEN`.
  `NEXT_PUBLIC_*` settings are left out: Next.js writes their values into
  the scripts every visitor gets, and a made-up one would contradict them.
  So are `VERCEL_*`, which Vercel sets.
- **Routes:** the files' own names. In `app/` or `src/app/`, each `page` and
  `route` file, with `(group)` and `@slot` folders left out of the path,
  `[id]` as a parameter and `[...slug]` or `[[...slug]]` as the rest of it.
  A `_private` folder has none, and an intercepting one such as `(.)photo`
  shows a route of another folder. In `pages/` or `src/pages/`, each file. A
  route file takes its path whichever methods it exports: Next.js answers the
  others with a 405. Then the folders of `public/`.
- **`next.config`:** `basePath`, which every route and the locked endpoint go
  under, `pageExtensions`, and the rewrites and redirects whose `source` is a
  plain string. What a function works out is not read. The `matcher` of
  `proxy.ts` (`middleware.ts` before Next.js 16) is a hint that the app has
  something at `/admin/:path*`; one for all of `/api` or the site is not.
- **Traps:** Next.js serves only `public/` and its own build, so `/.env`,
  `/.env.production`, `/.git` and the backup listing are those of an nginx
  whose root is the app's folder, as with Rails. The files wear the headers
  `next start` puts on a file of `public/`, as every other file a client gets
  from the app does. `/.next/` has no trap: it holds compiled code that names
  its settings and not their values.
- **Lock:** under `/api`, and as a route handler answers: `{"error":"…"}` as
  `application/json`, sent chunked, with the `Vary` of the App Router and no
  `ETag`. It is never in `_internal`, a folder that has no routes there.
- **Headers:** Next.js writes `X-Powered-By`, `X-Nextjs-Cache` and the like,
  and a `Cache-Control`, on the pages it renders and on nothing else. `serve`
  leaves them off its traps, whichever profile the plan is from.

Measured against Next.js 15.5 and 16.5 under `next start`.

### Flask, FastAPI, Django

- **Settings:** `os.environ`, `env(...)` as django-environ writes it,
  python-decouple's `config(...)`, and the fields of a pydantic
  `BaseSettings` class, or one that takes it through the app's own
  (upper-cased, with its `env_prefix`; a `None` default is no example).
- **Routes:** Flask's `route` and blueprints, FastAPI's routers and
  `include_router` prefixes (also when the prefix is a setting such as
  `settings.API_V1_STR` or `settings.api_prefix`; the app's own
  `include_router` places the API, a router's places a section of it),
  Django's `path()`, `re_path()` and `url()` in
  `urls.py` files and Django REST Framework routers. A Django regex with
  more than named groups is skipped.
- **Backup:** `config.py` for Flask and FastAPI, `settings.py` for Django,
  in a listing as Python's `http.server` writes it. FastAPI serves its own
  `/openapi.json`, so that profile has no trap there.
- **Host:** Django answers a `Host` outside `ALLOWED_HOSTS` with a 400. If
  the upstream's host is not in it, give `serve` the URL clients use with
  `--public-url`, so its start-up probes get the app's 404, not that 400.

### Laravel

- **Settings:** `env(...)`.
- **Routes:** `routes/*.php`: `Route::get` and the other verbs, `match`,
  `view`, `redirect`, `resource` and `apiResource`. Those in
  `routes/api.php` go under the API prefix, `api` or `bootstrap/app.php`'s
  `apiPrefix`, and a `prefix()` group. A `prefix()` group in another file
  counts as the app's own folder: no trap goes under it.
- **Secrets:** `APP_KEY` is a fake 32-byte key in Laravel's `base64:` form.
  A cookie or payload encrypted with it confirms the client that sends it.
- **Backup:** `env.backup` (nginx's listing leaves out a name that starts
  with a dot). The locked endpoint answers `{"message":"Unauthenticated."}`
  as Laravel does.

### Go

- **Settings:** `os.Getenv`, `os.LookupEnv`, and the `env:` and
  `envconfig:` struct tags, with the default an `envDefault:` or
  `default:` tag, `cmp.Or(os.Getenv("PORT"), "8080")`, or an
  `if port == "" { port = "8080" }` (`if !ok { ... }` after
  `os.LookupEnv`) after the read gives.
  A prefix such as `"GITEA__"` in a file that reads `os.Environ()` is taken
  for [the app's own settings file](#an-apps-own-settings-file).
  `_test.go` files are skipped, and so is any
  setting whose name starts with `TEST_`, in every stack.
- **Routes:** `net/http` patterns (Go 1.22 method patterns included), chi,
  gin, echo and fiber, with the prefixes of `Group`, `Route` and `Mount`.
  A `Handle` or `HandleFunc` pattern that ends in a slash, such as
  `/backup/`, takes everything under it, as `net/http`'s mux does; a
  router's `PUT("/:slug/")` is that one path.
- **Backup:** a `config.yaml` in a Go file-server listing, dated as the
  file server dates it and answering ranges. `/backup` redirects to
  `/backup/` as Go's mux does, and `/backup/index.html` and
  `/backup/config.yaml/` redirect as the file server does.
- **pprof:** unless the app already imports `net/http/pprof` or gin's,
  echo's or fiber's pprof middleware, or mounts chi's `Profiler`, the
  `/debug/pprof/` pages answer as a small Go 1.27 server's do:
  - the index, and `cmdline` with flags that carry the fake settings;
  - each profile as text with `?debug=1`, and otherwise as a
    gzip-compressed download that `go tool pprof` reads;
  - `goroutine?debug=2` with its full stack dump, streamed as pprof
    writes it;
  - the CPU profile after the seconds asked, 30 by default, one client at
    a time, as pprof does, with an idle process's profile;
  - the trace with a 500, as where the app traces itself.

  The traces name the main file by the module path the leaked
  `.git/config`'s remote gives (`git.acme.internal/acme/orders-api/v2/cmd/server/main.go`),
  never go.mod's own host, nor a `github.com` namespace someone else may
  own. Each scan draws the process the pages show: where its memory and
  binary are, the clock rate it measured, and its memory counts, all of
  which agree with each other as one process's would.

### Spring Boot

- **Settings:** `${NAME}` placeholders in `application*.properties` and
  `application*.yml` and in `@Value`, and `System.getenv`.
- **Profiles:** where the settings are read in a profile's file alone, as
  `MYSQL_URL` in `application-mysql.properties`, the `.env` sets
  `SPRING_PROFILES_ACTIVE` to that profile, and the actuator's `env` lists it.
  A `prod`, `production` or `live` profile of the project's comes first. Those
  of another place (`dev`, `test`, `staging` and the like) are not taken.
- **Routes:** `@GetMapping` and the other mapping annotations in Java and
  Kotlin, each of their paths, under the class's `@RequestMapping` and
  `server.servlet.context-path`. `src/test` and `target` are skipped.
- **Actuator:** `/actuator/env` answers as Spring Boot's actuator does with
  values shown, the fake settings among the environment variables, and the
  pod named as Kubernetes names one. Unless a build file or version
  catalog lists the actuator, `/actuator`, `/actuator/health` and
  `/actuator/info` answer too. `/actuator/env` is left out when the
  settings, or `MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE` in a Dockerfile,
  compose file or manifest, expose `env` or `*`, as the app serves it
  then. It is also left out when the build lists the actuator and the
  settings expose it without `env`: the app's own `/actuator` would list
  no env beside it. Where the app shows its own `env`, scan says so: it names
  the settings and profiles the app really has, and scan cannot know them. They all go under the
  context path, as Spring serves its actuator there, and are left out
  when the context path holds a word that would give them away.
- **Spring Boot 2, 3 or 4:** the actuator's answers are those of the major
  version in the build: the class names, the links and filters, the order of
  the JSON's keys, the settings that show values, and which answers go out
  chunked. Each was compared with a real app, on 2.7.18, 3.5.16 and 4.2.1.
- **Where that version is read:** from `spring-boot-starter-parent`, the
  `spring-boot-dependencies` BOM or Spring Boot's plugin in a `pom.xml`,
  `build.gradle(.kts)`, `settings.gradle(.kts)` or version catalog, then from
  the usual names, `spring-boot.version`, `springBootVersion` and
  `spring_boot_version`, `gradle.properties` included, and last from a single
  dependency. A name is looked up in its own file and those above it, never in
  a module beside it. Of several apps in one tree the one with the most routes
  decides. Where no file says it, as below a company's own parent, the answers
  are those of version 3.
- **The app's own actuator index:** when the build lists the actuator,
  `/actuator` and `/actuator/health` stay the app's, as monitors ask for them.
  A default Spring Boot lists `health` alone at `/actuator`, and the traps
  at `env` and `mappings` answer all the same: a [known
  tell](limits.md#what-can-give-a-trap-away).
- **Mappings:** `/actuator/mappings` lists the locked traps and what
  every Spring Boot app with the actuator has, never a route of the app's
  own. It is left out as `/actuator/env` is, where the settings expose `mappings`, or expose the actuator without it.
- **API document:** `/v3/api-docs` answers as springdoc does by default
  and lists the locked endpoint and the admin users, under the context path.
  `/openapi.json` gives the same. It is left out
  when a build file or version catalog lists springdoc or springfox, or the
  tree holds an OpenAPI file.
- **Backup:** `application-prod.properties`, or the active profile's file or
  `application.properties` where the project has profiles. A setting stands
  under the property that reads it in the app's own files:
  `spring.datasource.url` for `spring.datasource.url=${MYSQL_URL}`. One that
  the code reads as `${NAME}` keeps its name, and one it takes from the
  environment alone is left out. The locked endpoint answers
  as a bearer-token API does: an empty 401 with `WWW-Authenticate: Bearer`,
  and `Bearer error="invalid_token"` for a wrong token, as Spring Security
  6 does.

### Rails

- **Settings:** `ENV[...]` and `ENV.fetch` in Ruby and in `config/*.yml`,
  with the default `ENV.fetch` or `||` gives.
- **Routes:** `config/routes.rb`: `namespace`, `scope`, `resources` with
  their `member` and `collection` blocks, the verbs, `mount` and `root`.
- **Secrets:** `SECRET_KEY_BASE` is 128 hex characters, four fake secrets
  end to end, each recognised when it comes back. A cookie encrypted with
  the key Rails derives from it confirms the client that sends it.
  `RAILS_MASTER_KEY` is there where `config/credentials.yml.enc` is.
- **Traps:** `/config/database.yml` says where the production database is, with
  its password, or as `ENV["DB_PASS"]` where the app's own file reads it so, for
  PostgreSQL or, when the `Gemfile` lists `mysql2` or `trilogy`, for MySQL
  with that adapter. A `DATABASE_URL` in the leaked `.env` names the same
  user, database and password. Rails serves only `public/`, so `.env`, `.git` and `config/database.yml` are
  those of an nginx whose root is the app's folder. The locked endpoint
  answers as Rails' token authentication does: a plain-text 401 with
  `WWW-Authenticate: Token realm="Application"`.
- **HTTPS:** with `force_ssl`, Rails redirects a request that did not come
  over HTTPS. Where TLS ends in front of `serve`, give it the URL clients
  use with `--public-url`, so its start-up probes get the app's 404.

### ASP.NET Core

- **Settings:** `appsettings*.json` (not `Logging`, `AllowedHosts` or
  `Kestrel`), `Configuration[...]`, `GetValue`, `GetConnectionString` and
  `GetEnvironmentVariable`, named as .NET reads them from the environment
  (`Jwt__Key`), and read by the same rules as any other in their words:
  `Jwt__TokenValidityInMinutes` is a duration, not a secret. A section
  keyed by data, whose entries are all objects of the same keys
  (`"Tenants": {"AcmeBank": {"Enabled": true}}`), gives no setting: its
  keys may name customers. One whose every key names a public service
  (`"Authentication": {"Google": {...}, "Microsoft": {...}}`) is the app's
  own and gives its settings. Connection strings take the form of the app's
  example:
  Npgsql's, MySQL's, a cache's host and port, or by default SQL Server's.
  A key held in a constant is read too (`const string UrlKey =
  "PublishedServerUrl"`, `config[UrlKey]`), with the default a dictionary
  gives it. Where the app reads its environment under a prefix alone
  (`AddEnvironmentVariables("JELLYFIN_")`), the names carry it.
- **Routes:** `[Route]`, `[HttpGet]` and the other verb attributes under
  the controller's own `[Route]` or its base controller's (`[controller]`
  filled in), under the prefix a route convention puts before every
  controller's (`Conventions.Add(new RoutePrefix(Configuration["ApiPrefix"]
  ?? "api"))`, a class that calls `CombineAttributeRouteModel`),
  conventional routes from `MapControllerRoute`, and minimal APIs
  (`MapGet` and the others, under a `MapGroup`). Test projects are
  skipped.
- **Name:** from the web project's file: `Acme.Orders.Api` becomes
  `acme/orders-api`.
- **Traps:** `/appsettings.Production.json` with the settings nested by
  section, at the root and in the backup listing. A setting with no value
  is left out of it and of the `.env`: .NET reads `""` as set, so
  `Database:Provider` empty would win over the
  `?? configuration["Conduit_DatabaseProvider"]` after it. The locked
  endpoint answers as JwtBearer does. An app that reads its environment under
  a prefix alone and has no `appsettings.json` gets none: its backup is a
  `production.env`.

## The API document

Agents ask for it under every name they know. It answers at the names the
stack's own tools use, and no more: one found at ten names is a trap.

| Profile | Paths |
|---|---|
| `node-express`, `node-fastify`, `python-flask`, `python-django` | `/openapi.json`, `/swagger.json` |
| `java-spring` | `/v3/api-docs`, `/openapi.json` |
| `node-nextjs`, `go-http`, `ruby-rails` | `/swagger.json` |
| `php-laravel` | `/docs`, as L5-Swagger serves it |
| `dotnet-aspnet` | `/swagger/v1/swagger.json` |
| `generic` | `/openapi.json` |
| `python-fastapi` | none: FastAPI serves its own |

There is none where the app has a document of its own, which a second one
would contradict: an OpenAPI file in the tree, or a package that serves one,
such as `swagger-ui-express`, `@nestjs/swagger`, `flask-smorest`,
`drf-spectacular`, `swaggo`, `rswag`, L5-Swagger, springdoc or Swashbuckle.
The document names the locked traps and no route of the app's own.

## Values in the trap files

- **Fake secrets:** a name that ends in a secret's word (`SECRET`, `TOKEN`,
  `PASSWORD`, `PASS`, `API_KEY`, `KEY`, `SALT`) gets one, made for each client
  when served. A number may follow (`SECRET_KEY_2`). A name that has such a
  word but ends in another (`AUTH_GUARD`, `SMTP_AUTH_METHOD`,
  `OIDC_TOKEN_ENDPOINT`, `SECRET_HEADER`) gets none. Nor does a `KEY` whose
  default is a number or a plain or dotted word (`CAS_UID_KEY`, `'user'`),
  though a stand-in such as `changeme` is no such default. The form is drawn
  per plan: hex, letters and digits, or URL-safe base64. One
  that a trap's lock asks for is always 32 hex characters.
- **No secrets:** a duration, size or count (`ACCESS_TOKEN_EXPIRE_MINUTES`,
  `TOKEN_TTL`) keeps an example such as `3600` or `15m`, or is left out. So
  does a switch (`ENABLE_AUTH=true`); one with no example gets a
  deployment's value (`AUTH_ENABLED=false`, `COOKIE_SECURE=true`). A
  cookie's name (`COOKIE_NAME`, `JWT_AUTH_COOKIE`), its `SAMESITE` and a
  prefix (`JWT_AUTH_HEADER_PREFIX`, `API_PREFIX`) keep only an example
  that is public anyway: a cookie's name every visitor sees (`sessionid`,
  letters only, as a digit may make it a token), an auth scheme
  (`Bearer`, `Token`) or, under a prefix's name only, a route (`api`,
  `/api/v1`, no digits past a version). A number of four digits or more
  is not copied under any of these names. Any other example, as a bucket or a key put in a prefix
  setting, is not copied; they get `shop_session`, `Lax` and `Bearer`
  instead. An address (`NEXTAUTH_URL`, `DATABASE_DSN`) is made as a
  connection URL below, or left out.
- **Provider keys:** AWS key ids and secret keys get AWS's shapes, also under
  Laravel's names (`AWS_KEY`, `SES_SECRET`), Stripe keys their `sk_live_` or
  `whsec_` prefix, OpenAI, Anthropic, OpenRouter, Groq, LiteLLM, Hugging Face,
  Google (Gemini, Firebase, Maps), GitHub, GitLab, npm, Slack, Telegram,
  SendGrid, Resend, Twilio, Mailgun, Axiom, Trigger.dev, Vonage, Cloudflare
  Turnstile and Azure storage keys those services' own form, a Sentry
  DSN Sentry's URL with the fake secret as its key, and a Google OAuth client
  its `….apps.googleusercontent.com` ID and `GOCSPX-` secret. A Google or
  Firebase project ID is a name, as `shop-123456`. Vonage's API key has eight
  characters, too few for a fake secret: its API secret holds one.
- **A key in the form the app takes:** where the source encrypts with AES-256,
  an `*ENCRYPTION_KEY` has 32 characters, or 64 of hex or 44 of base64 where
  the code decodes it so. A comment in the example that says how to make a key
  (`openssl rand -hex 32`, `openssl rand -base64 24`) is followed too.
- **Left out, as a fake would show:** settings a build writes into the page's
  JavaScript (`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `PUBLIC_*`, `MIX_*`) and
  publishable or site keys, private keys and credentials files
  (`SSH_PRIVATE_KEY`, `GOOGLE_APPLICATION_CREDENTIALS`).
- **Production:** the file is a live app's. A setting naming the
  environment (`APP_ENV`, `SENTRY_ENVIRONMENT`) says `production` unless
  its example names a live one (`prod`, `staging`), a debug switch
  (`DEBUG_TOOLBAR_ENABLED=True`, `FLASK_DEBUG=1`) is turned off, and `ALLOWED_HOSTS` is
  `*`, as behind a proxy, rather than empty. Given scan's `--public-url`,
  the app's own address settings (`APP_URL`, `NEXTAUTH_URL`,
  `*_BASE_URL`, `ALLOWED_HOSTS`, `APP_DOMAIN`, `BACKEND_DOMAIN`, Flask's
  `SERVER_NAME`) name it
  instead, as a URL or a host name as the app's example has it. Without it
  they are left out, but for `ALLOWED_HOSTS`, and `scan` names them.
- **Quoting:** a value with a space, a quote or a `#` is quoted in an env
  file as dotenv files quote it (`APP_NAME="Acme Billing"`), so the app's
  own loader would read it whole.
- **Connection URLs:** they keep only their scheme, with its driver
  (`postgresql+asyncpg`, `mongodb+srv`), and get made-up
  credentials and a host such as `db:5432`. In Django,
  `dj_database_url.config()` and `env.db()` read `DATABASE_URL` without
  naming it, and `dj_email_url.config()` reads `EMAIL_URL`. A SQLite URL to a
  file in the app's folder is kept.
- **One way to reach the services:** where the example file has its database
  at `localhost` or `127.0.0.1`, every service is there, also in the made-up
  URLs. Else each is at its container's name: `db`, `redis`. With no
  database in it, what most of its other hosts are decides.
- **Mail:** a mail catcher (`mailhog`, port 1025 or 2525) becomes a mail server
  on port 587, and `MAIL_MAILER=log` says `smtp` beside a mail password. Where
  the app signs in to send, the server is that of the mail service whose key or
  server the settings name (Postmark, Mailgun, SendGrid, Resend, Amazon SES),
  with the user and the form of password that service has. With none of them it is
  `smtp.` and the site's domain, or without `--public-url` Amazon SES in the
  file's region. An example that sends through a service's own API
  (`MAIL_MAILER=postmark`) keeps that, and its server settings stay unused.
  Of two mail accounts, as `MAIL_HOST` and `BULK_SMTP_HOST`, each keeps the
  service its own settings name.
- **Services in use:** where a setting such as `CACHE_STORE`, `SESSION_DRIVER` or
  `QUEUE_CONNECTION` picks the service, one that none picks gets no credentials
  the example does not list, and `REDIS_PASSWORD=null` stays `null`.
- **Example values:** from an example file, or the default a setting is
  read with (`env('SESSION_SECURE_COOKIE', false)`,
  `os.environ.get('X', 'y')`, `ENV.fetch("PORT") { 3000 }`, `process.env.PORT ?? 3000`,
  `Number(process.env.PORT) || 3000`, a number in
  `process.env.PORT ? parseInt(process.env.PORT, 10) : 3000`, over lines
  and through a chain of them (`process.env.APP_PORT ? ... :
  process.env.PORT ? ... : 3000` gives both 3000),
  `Configuration["X"] ?? "y"`, `GetValue("X", true)`; a switch from
  `process.env.X === 'true'`, as the app takes it unset: `false`, and
  `true` for `!== 'false'`, and so from `ENV['X'] == 'true'` in Ruby,
  `os.environ.get('X', '').lower() in ('true', '1')` or `env.bool('X')` in
  Python and `env('X') === 'true'` in PHP). Copied only when they are a number of up
  to six digits (up to ten in a size or a span, `FILE_MAX_SIZE=10485760`,
  `SESSION_COOKIE_AGE=1209600`), a ratio such as `0.2`, a
  duration such as `1h`, a switch, `localhost`, a listen address such as
  `:3000`, a common word, a version such as `1.2.3` under a name that ends
  in `VERSION`, a
  framework's driver (`file`, `sync`, `redis`, `smtp`) or a SQLite file
  in the app's folder (`./data/app.db`). A real host,
  bucket or account name is never copied, nor a number that may open
  something or name someone: any under a name such as `ADMIN_PIN` or
  `DOOR_CODE`, and one of four digits or more unless its name says it is a
  port, a size, a span or the like (`GITHUB_APP_ID`, `ACCOUNT_NUMBER`).
- **Plain settings with no example:** get the value a deployment would
  give them, from their name: `DB_HOST=db`, `MAIL_SERVER=smtp` (Flask-Mail's
  name for its host), `ADDR` and `SERVER_ADDRESS` `:8080`, `DB_PORT=5432`,
  `REDIS_PORT=6379`, `SMTP_PORT=587`, `DB_USER`, `DB_NAME` and
  `MYSQL_DATABASE` the project's name, `TLS_ENABLED=false`,
  `SMTP_STARTTLS=true`, `APP_NAME` and `PROJECT_NAME` the project's name,
  and `PUSHER_APP_ID` and `FACEBOOK_APP_ID` the provider's shape of
  number, an AWS region `us-east-1` (`AWS_S3_REGION_NAME`), a JWT
  algorithm `HS256` beside the fake secret, and S3's signature `s3v4`; an
  example's own region or algorithm is kept. A bucket's name is made up
  from the project's, with a number that makes it nobody's
  (`shop-uploads-481207`). A mail address gets a made-up one at the site's domain (from
  `--public-url`, or the accounts' made-up domain): `FIRST_SUPERUSER` and
  `ADMIN_EMAIL` `admin@`, `SUPPORT_EMAIL` `support@`, a sender such as
  `MAIL_FROM_ADDRESS` or `EMAILS_FROM_EMAIL` `noreply@`, and a sender's
  name the project's. A user beside a fake password is filled in too:
  `EMAIL_HOST_USER` gets such an address, `DB_USER` the project's name.
  So `FIRST_SUPERUSER` beside its fake `FIRST_SUPERUSER_PASSWORD` is a
  sign-in an attacker can try. A name it cannot place is left out. A route keeps its example
  when the name says route and the path starts as routes do (`/api`,
  `/v1`, `/docs`): `API_V1_STR=/api/v1`, `DOCS_URL=/docs`,
  `OPENAPI_URL=/openapi.json`; so do a version (`VERSION=0.0.0`) and the
  API docs' title in plain words (`TITLE`, `APP_TITLE`, `API_TITLE`,
  `PROJECT_TITLE`), which the app's own API docs show anyone (not one
  with a host's dots or a token's mix of letters and digits; not a
  report's or a mail's title, as `INVOICE_TITLE`, which may name a
  customer). Any
  other path
  may be a directory that names the host's layout or a user, and is left
  out. A duration a Python default writes as `60 * 24 * 8` is worked
  out. A certificate is public, so `TLS_CERTIFICATE`
  is not given a fake secret; its key and its password are. A file the app is deployed with, such as
  `appsettings.Production.json` or `application-prod.yml`, gives names
  only, and a URL's scheme: `${MYSQL_URL:jdbc:mysql://db.internal/app}`
  makes a MySQL URL to the made-up host, never that one.
- **Settings agree:** every setting of one database holds one password:
  `DB_PASSWORD`, `DATABASE_URL`, a replica's, and Rails' `database.yml`. Where
  the app's own `database.yml` reads the password from `ENV`, so does the
  trap's, by the same name. An app that can run on MySQL or PostgreSQL gets
  the settings of one. A database provider setting picks
  the made-up connection string's form and, where its own example names
  none, the `DATABASE_URL`'s scheme: `postgres` gives Npgsql's
  `Host=db;Port=5432;…`, `mysql` MySQL's, and `sqlite`, which no deployed
  app runs on, says `sqlserver` beside SQL Server's (as
  `Conduit_DatabaseProvider` in an ASP.NET Core app). A database host of
  `localhost` names the made-up URL's host, `db` or `localhost`, or `mongo` where the
  app's own `DATABASE_URL` is MongoDB's; a `MONGO_URL` beside the
  database leaves `DB_HOST` alone.
- **No key without a lock:** where the source names an algorithm that signs
  tokens with a key pair (RS256, ES256, EdDSA and the like), no `JWT_SECRET`
  is added. Nor is one where neither the dependencies nor the source name a
  JWT: a Node app with a session library gets a `SESSION_SECRET` instead. One
  the app reads itself stays.
- **Left out:** the shell's, the container's and CI's own variables (`PWD`,
  `HOME`, `PATHEXT`, `KUBERNETES_*`, `XDG_*`, `SSH_AUTH_SOCK`, `CI`,
  `GITHUB_ACTIONS`, Bundler's `BUNDLE_GEMFILE`), a mail catcher's, and names
  with `TEST`, `E2E`, `SEED_` or `CI_`, which no deployed app holds.
- **Groups:** settings that mean something only together are all in the file or
  none is: a key's id and its secret, a store's keys and its bucket, a mail
  password with its host and `MAIL_MAILER`, a secret and its `*_ENABLED`
  switch, which is then on. Of several object stores (S3, Google Cloud Storage,
  Azure, Swift) one is named. An OAuth client's secret goes where scan has no
  value for the client's ID, which the app names.
- **Layout:** the file keeps the order and the blank lines of the example file.
  Of its comments it keeps, where the project has an open-source licence, those
  of plain words: no `=`, address, URL, long word or word such as `password`.
  Where only a comment's first line is, and is a title, it keeps that. Of any
  other project it keeps one-line titles of common words or of words in the
  setting's own name, as `# Database`.
- **What a person would deploy:** a setting scan has no value for is left out,
  so no line stands empty. A setting only the code reads is taken when it holds
  a secret or reaches a service. The file has up to about 42 to 56 lines, drawn per
  scan: first what reaches the app's services, then the example file's
  settings, then those only the code names.
- **Production values:** each profile sets its stack's production values
  (`APP_DEBUG=false`, `DEBUG=False`, `NODE_ENV=production`), which win over
  the example's.
- **Content types:** a trap file with no extension, or one no server knows
  a type for (`.env`, `.git/HEAD`, `.properties`), is
  `application/octet-stream`, as Express, Spring, Werkzeug, Django,
  `http.server` and nginx's stock configuration serve it. Go's file server
  sniffs it as `text/plain; charset=utf-8`.

## Services on the site

With `--public-url`, `scan` gives the app's fake keys a place on the site
where they can be tried
([why](traps.md#where-a-fake-key-is-tried)).

- **An LLM gateway** where the build file lists an SDK (`openai`,
  `anthropic`, `litellm`, `langchain`, the AI SDK and those of other
  languages), or a setting is named for one (`OPENAI_*`, `ANTHROPIC_*`,
  `LITELLM_*`, `LLM_*`). The address goes into the setting the app has for it
  (`OPENAI_API_BASE`, `LLM_BASE_URL`, `LITELLM_PROXY_URL`), else into the one
  the SDK reads (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`), beside the key. The
  key is LiteLLM's form, `sk-` and 32 hex characters. Azure's OpenAI settings
  stay as they are: their address and keys have another form.
- **An object store** where the build file lists S3's SDK (`aws-sdk`,
  `@aws-sdk/client-s3`, `boto3`, `aws-sdk-s3`, a MinIO client and the like),
  or a setting is named `S3_*`, `AWS_S3_*`, `MINIO_*` or `AWS_BUCKET`. The
  address goes into the app's own setting (`S3_ENDPOINT`, `MINIO_ENDPOINT`,
  Laravel's `AWS_ENDPOINT`), else into `AWS_ENDPOINT_URL_S3`, which the AWS
  CLI and SDKs read. A port, a TLS switch or a path-style switch beside it is
  made to fit.
- **The git remote**, whose token has the form of the server that answers:
  40 hex characters for Gitea, `glpat-` for GitLab.

A build file is read at the top of `--dir` alone: an SDK listed in a
module's own is not seen there, but its settings are.

## The backup folder

The listing is at `/backup/`, or at `/backups/` or `/bak/`: the folder
is drawn per scan, and so is the file's name among its stack's (the
first in the table above, or another, such as `production.json` or
`config.production.json` for Express, `config.prod.yaml` for Go,
`env.production` for Laravel, `settings_prod.py` for Django). `/backup`,
without the slash, answers as
the server that would list it does: Python's `http.server` with an empty
301, Go's mux a 307 with its link, Express `serve-static`'s 301 page,
Fastify with the same JSON listing as `/backup/`, and the other stacks
nginx's 301 page, naming nginx's version when
the app's `Server` header does. Their listing is nginx's autoindex, sent
chunked and dated as its file is, and that file's `ETag` is nginx's of
that date.

Where the app answers any name at its root, as with a page for each user at
`/{username}`, the folder starts with a dot: `/.backup/`, a name users
seldom can pick. If a trap is left at a word, such as `/actuator` or one of
your own, scan names it.

## The git index

`/.git/index` lists files your project has, by path and size, where the whole
path is one that projects of the stack commonly have: manifests and build files,
a framework's fixed files (`manage.py`, `config/routes.rb`, `app/layout.tsx`),
and general source files such as `src/index.js` or `app/utils.py`. A folder or
file named after the project itself counts too (`cmd/shop/main.go`). Every other
file is left out, whatever folder it is in, so the index tells no route, no
secret's file and no file that nothing links to.

For a part of a repository that takes the repository's name (`backend`,
`apps/web`), it lists the whole repository's files in this way. Of an app's own
settings file it lists the sample at most (`app.example.ini`), never the file.

It also leaves out what a `.gitignore` in or above the folder given to scan, or
`.git/info/exclude`, names. Where one of them cannot be read, it lists a few
files of the stack's and looks at none of yours. The hashes are made up.

To leave the trap out, put `{"omit": ["/.git/index"]}` in a file for `--add`.
The listing at `/.git/` goes with it.

## The locked endpoint

It goes under the app's most common API prefix, or under the prefix its
routers are mounted at (Express `app.use`, FastAPI `include_router`, Flask
`register_blueprint`, Django `include()` in the `ROOT_URLCONF`, Laravel's
API prefix, a chi, gin, echo or fiber group), below a Spring context path.
Only a prefix that reads as a public API's is taken: `/api`, `/v1`,
`/api/v1`, `/graphql`, `/rest` and the like. A router at `/admin-9f3`,
`/_ops` or `/users` may be one the app keeps unlisted, and robots.txt and
the traps would publish it, so with no such prefix the endpoint goes under
`/api`. A context path or a prefix with a word that would give the traps
away (`/canary`, `/decoys`) is not taken either, and the actuator and
`/v3/api-docs` traps under such a context path are left out. The endpoint
goes there as `internal/export`, in a folder drawn per scan (`internal`, `_internal`,
`ops` or `backoffice`). If the app has a route there, it tries
`accounts/export` in that folder, then `internal/export`,
`internal/accounts/export` and `_internal/export`. A catch-all at the
root (`/*`) answers only what nothing else does, so it takes none of them.
One under a folder, such as `app.all('/api/*')` (maybe a proxy) or
Django's `admin/`, takes everything in that folder: the folder is not
taken for the API prefix, and if it is the prefix all the same, the five
names are tried at the root. Nor does it go inside a router the app mounts
on a router of its own (`router.use('/internal', x)` under
`app.use('/api', router)`): scan cannot tell which mount the inner one is
under, so it keeps clear of both.

`robots.txt` names the endpoint's folder and `/backup/`, unless the app
has a page, a router or a catch-all at that folder itself.

## Where traps still differ

Measured against the servers they stand in for:

- **Go's pprof:** an unknown profile name gets the app's not-found answer,
  where pprof answers `Unknown profile`. The downloads are legacy text
  profiles, which `go tool pprof` reads but cannot name the functions of,
  and the CPU profile carries no time or duration. `?debug=2` on a profile
  other than `goroutine` gets the binary profile, and a POST gets the
  app's answer, not a 405.
- **Spring Security 7:** it adds `resource_metadata` with the scheme and
  host the app sees to its 401, which a plan cannot know. Where the app
  refuses every path beside the endpoint itself, `serve` leaves the
  refusals to it.
- **`serve-index`:** it answers a file asked for as a folder
  (`/backup/config.json/`) with a 500; the trap answers as the app's
  not-found.
- **Next.js:** with `trailingSlash: true` it redirects
  `/api/internal/export` to the same with a slash, where the trap answers at
  once. Next.js 16 compresses a route handler's 401 for a client that asks for
  gzip, and the lock sends its own plain. Where the app has no `robots.txt`,
  the one `serve` makes has neither the headers of a file of `public/` nor
  those of an `app/robots.ts`.
- **The services on the site** answer a key, and nothing else. The git
  server has no front page, the object store refuses an unsigned
  `GET /` as it does an object, where AWS redirects to its own site, and the
  LLM gateway answers 401 at paths OpenAI does not have. They carry the app's
  headers, as behind one proxy.
- **nginx's 301:** it names the folder alone in `Location`, as nginx does
  with `absolute_redirect off`; by default it names the host too. Measured
  against nginx 1.29.

`baitwire check --served` looks for what sets your deployment's traps
apart from your app; see the [reference](reference/commands.md#check).
