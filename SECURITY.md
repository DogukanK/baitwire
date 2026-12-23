# Security

baitwire sits in front of a web application, so a flaw in it is a flaw in
that application. Please report one privately:
[open a private report](https://github.com/DogukanK/baitwire/security/advisories/new),
or use **Report a vulnerability** under the repository's **Security** tab.
Only you and the maintainer can read it. Do not open a public issue.

The latest release and the latest commit on `main` are supported.

Useful to include: the version or commit, the plan file if it matters, and
a request sequence that shows the problem.

## What happens then

One person maintains this, so the times are in days, counted from your
report:

| By | What |
|---|---|
| 7 days | An answer: that it was read, and whether it is taken as a flaw |
| 30 days | A fix in a release, or a plan with a date for one |
| 90 days | The advisory is public, with the fix or without it |

We agree on the day with you, and it is usually the day of the release
with the fix. It can be sooner if the flaw is already being used, and later
if you and we both want that. If you hear nothing in 7 days, write in the
same report again.

The advisory names you as the one who found it, or leaves you out if you
prefer. There is no bounty.

## In scope

What you can run in front of an app:

- the binary, every command of it, and the container image;
- the Helm chart in `deploy/helm/baitwire`;
- the Cloudflare Worker and the other edge pieces `baitwire edge` writes.

There, anything that lets a client change what the protected app
answers, read or forge another client's fake secrets, tell a trap from a
real answer by a stable signal, avoid detection after reusing a fake
secret, get past `--policy block` or release itself, get another client
confirmed or blocked, or crash or stall the proxy.

In the lab, anything that lets an agent reach beyond the egress rules in
`lab/`.

## Out of scope

- What [docs/limits.md](docs/limits.md) lists, such as client identity by
  IP address, an attacker who never reads a trap, and the signs named there
  that can give a trap away. A sign it does not name is in scope.
- The apps the lab attacks: `lab/targets/` and the images in
  `lab/images.lock`. They are vulnerable on purpose, or samples that only
  ever run in the lab.
- The projects under `internal/scan/testdata/`. They are text for `scan`'s
  tests, never built or run, and the secrets in them are made up.

To check that a binary or an image is ours, see
[Verifying a release](docs/reference/verify.md).
