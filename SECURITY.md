# Security

baitwire sits in front of a web application, so a flaw in it is a flaw in
that application. Please report one privately with **Report a
vulnerability** under the repository's **Security** tab. Do not open a
public issue. One person maintains this, so expect an answer in days rather
than hours.

Only the latest commit on `main` is supported until there is a release.

Useful to include: the version or commit, the plan file if it matters, and
a request sequence that shows the problem.

In scope: anything that lets a client change what the protected app
answers, read or forge another client's fake secrets, tell a trap from a
real answer by a stable signal, avoid detection after reusing a fake
secret, get past `--policy block` or release itself, get another client
confirmed or blocked, crash or stall the proxy, or reach beyond the lab's
egress rules in `lab/`.

Out of scope: what [docs/limits.md](docs/limits.md) lists, such as client
identity by IP address, an attacker who never reads a trap, and the signs
named there that can give a trap away. A sign it does not name is in scope.
