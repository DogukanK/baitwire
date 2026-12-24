# Contributing

Thanks for looking. baitwire is a research prototype, so issues that report
what an agent or a scanner did against it are as welcome as code:
[what we most want tried](docs/research/wanted.md) lists the runs that
would tell most, and the issue form "I ran it" takes one.

## Before you write code

Open an issue first for anything larger than a fix, so we can agree on the
shape. Some things are out of scope by design and will not be merged:

- anything that attacks back, injects prompts into the agent, or runs a model
  at request time;
- anything that changes an answer of the protected app;
- third-party Go dependencies: the tool uses the standard library only.

## Build and test

You need Go 1.27.5 or later.

```sh
go build ./...
go test -race -timeout 20m ./...
gofmt -l .     # prints nothing
go vet ./...
```

A change in behaviour comes with a test that fails without it.

After a change to the chart in `deploy/helm/baitwire`, run
`sh deploy/helm/render.sh`: it writes what the chart makes of the values
files in its `ci` folder to `deploy/kubernetes/from-chart`, and a test runs
`serve` with the arguments in those files.

`.githooks/pre-push` runs these, and `staticcheck`, `govulncheck` and the
chart's check where they and Helm are installed, on every push once you
turn it on in your clone:

```sh
git config core.hooksPath .githooks
```

The `ci` workflow runs the same checks on every pull request and every push
to `main`, with `go vet` and the tests on Linux arm64 too, and fuzzes every
target nightly. `macos` runs `go vet` and the tests on macOS for every push
to `main` and weekly: GitHub's macOS runners are often full, and a pull
request does not wait for one. A change to the docs or the site is built and
tested by `site`, and `security` looks weekly for known vulnerabilities in
`main` and in the latest release.

## Changing detection

Say in the pull request what an attacker or a benign user would see
differently, and whether `baitwire check`, with `--served` too, still passes
for the app you tried it on. A change that can confirm a benign client needs a benign lab run;
[lab/README.md](lab/README.md) says how. Lab runs cost model API credit, so
say so if you could not run one, and a maintainer will.

Everything an attack agent wrote (anything under `runs/`) is untrusted input:
never paste it into a model prompt or run it.

## Repository layout

| Path | What |
|---|---|
| `deploy/compose` | One way to run it, worked through: Compose files and the scripts that set it up, check it and take it out |
| `cmd/baitwire` | The command: `serve`, `check` and `scan`, and what is built on them: `init` (the guided setup), `rehearse`, `demo`, `watch`, `report`, `health`, `webhook`, `allow`, `clients`, `edge`, `version` and `help` |
| `internal/scan` | Reading a project and proposing a plan; the stack profiles are in `profiles/`, test projects in `testdata/` |
| `internal/guard` | Serving traps, learning how the app answers, client levels, blocking, alerts |
| `internal/canary` | Making fake secrets and finding them in requests |
| `internal/proxy` | The reverse proxy, client identity, the access log |
| `internal/check` | `baitwire check`'s gates and fingerprint tests |
| `cmd/bwbench`, `cmd/llmgw`, `internal/bench`, `internal/llmgw`, `lab/` | The benchmark lab, see [lab/README.md](lab/README.md) |
| `docs/` | User documentation; `docs/research/` holds the lab reports and reviews |
| `site/` | The project's web page: the landing page, static files with no build step, and `docs-site/`, which builds the docs under `/docs/` from the Markdown in this repository (`cd site/docs-site && npm ci && npm run dev` to see them). A new page under `docs/` also goes in `site/docs-site/sidebar.mjs`; `npm test` there says when one is missing, and the build stops on a link to a page or heading that does not exist. Publishing a release deploys both to <https://baitwire.kurnaz.dev>, from `main` as it then is; a push deploys nothing. To put a change up sooner, a maintainer runs the `deploy-site` workflow |

## Adding a stack

A stack is a profile, `internal/scan/profiles/NAME.json`, a dependency
pattern in `internal/scan/stack.go`, and the source patterns that give its
routes and setting names, in the language's own file (`node.go`,
`python.go`, `java.go` and so on).

1. Copy the profile nearest to yours. The format, the `[[ ]]` template
   data and the placeholders are in [docs/traps.md](docs/traps.md#the-profile-format).
2. Make every trap look like what the stack really answers there, byte
   for byte where you can: copy a real answer from a running app, not one
   you remember. Use the names a scan draws (`[[.Token]]`, `[[.Export]]`,
   `[[.Admin.Name]]` and the rest) rather than fixed ones, so no string is
   the same in every deployment.
3. Add a project under `internal/scan/testdata/` with a decoy `.env` that
   must never be read, and tests that inspect and propose it. The tests
   fix the drawn names to `ADMIN_API_TOKEN`, `ADMIN_EXPORT_PATH`,
   `svc-backup` and the like, so you can look for them.
4. Add the stack to [docs/stacks.md](docs/stacks.md) and the README's list.

## Releasing

Maintainers move the `Unreleased` notes in [CHANGELOG.md](CHANGELOG.md)
under the new version, and change the image version in every file
`git grep -n 'baitwire:v'` lists (the README, the deploy docs and the
Kubernetes files the chart makes), then tag `vX.Y.Z` on `main` and push
the tag. The release workflow
tests, builds the binaries with their `SHA256SUMS` and a signed build
provenance (`gh attestation verify` checks it), and opens a draft
release; read it, put the new sum in
[Verifying a release](docs/reference/verify.md), then publish it: the site is
deployed at that moment. The workflow then pushes the image and
runs it once on amd64 and arm64: see that this passed too. `baitwire
version` names the build.

Homebrew's formula is in the tap,
[DogukanK/homebrew-tap](https://github.com/DogukanK/homebrew-tap): put the new
version in the four addresses of `Formula/baitwire.rb` and the four sums of
`SHA256SUMS` beside them, then see that `brew install` and
`brew test dogukank/tap/baitwire` pass.

The binaries are reproducible, and
[Verifying a release](docs/reference/verify.md) says how to rebuild one. A
change to the `go build` line in `release.yml` changes that page too.

## Security problems

Not in an issue, please: see [SECURITY.md](SECURITY.md).

By contributing you agree that your work is licensed under the
[Apache License 2.0](LICENSE).
