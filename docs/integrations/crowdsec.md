# CrowdSec and Fail2Ban

CrowdSec and Fail2Ban read logs and ban addresses. These files teach both to
read baitwire's [alert log](../reference/logs.md#alert-log), so a client that
sends back a fake secret is banned in your firewall, web server or CDN, and
not only where baitwire stands.

Use one of the two. If you run neither, you may not need them:
[`--policy block`](../reference/signals.md#blocking) blocks such a client
without anything else.

## What each gives the other

**If CrowdSec already guards an app that answers 404, it already does much of
the blocking.** Its `http-probing` scenario bans an address that quickly asks
for more than ten paths the app does not have. We [replayed recorded lab
runs](../research/replay.md) under an emulation of that rule. In the 37 runs
where both can be scored, it would have stopped 15 agents before their goal.
Blocking from the first trap read would have stopped 14, and blocking on proof
4. None of the three blocked an ordinary user among the lab's scripts. So do
not add baitwire to stop more agents: those runs do not show that it would.

That was one rule, emulated on a log, and not CrowdSec in front of a live
agent.

**What baitwire adds:**

- **Proof.** A count says that a client looks like a scanner. A fake secret that
  comes back was made for that client alone, so it read the trap and used what
  it found. No parser of an ordinary log can tell that. It often comes late,
  and is worth an alert even then.
- **A signal where there is no 404.** Some apps answer every path with 200, as
  single-page apps often do. `http-probing` has nothing to count there: on
  Juice Shop it stopped 1 of 29 agents. A trap fires all the same.

**What CrowdSec adds to baitwire:** a ban at nginx, Caddy, Traefik, Cloudflare
or the firewall, for every site behind it, and its community blocklist.

## The files

They are in [deploy/crowdsec](../../deploy/crowdsec) and
[deploy/fail2ban](../../deploy/fail2ban).

| File | What it does |
|---|---|
| `parsers/s01-parse/baitwire-logs.yaml` | Reads the alert lines. Leaves alone the access log's, baitwire's own messages, and lines of a [version](../reference/logs.md#log-versions) above 1 |
| `scenarios/baitwire-confirmed.yaml` | A client is `confirmed`: a fake secret came back from the client it was made for. **Bans** the address |
| `scenarios/baitwire-confirmed-ipv6.yaml` | The same for an IPv6 client. **Bans** its network, a /64 |
| `scenarios/baitwire-trail.yaml` | A client asked for the locked trap, whose path only another trap names. Strong, not proof. An alert, no ban |
| `scenarios/baitwire-trap-read.yaml` | A client read a trap. A hint: scanners do it all day. An alert, no ban |
| `scenarios/baitwire-unlisted-proxy.yaml` | A client above normal is really [a proxy that is not named](../reference/clients.md#a-proxy-that-is-not-named). An alert, never a ban |
| `profiles.yaml.local` | Makes the ban last a week. CrowdSec's own is 4 hours |
| `acquis.d/baitwire.yaml` | Tells CrowdSec where the alerts are: a file, or the journal |
| `collections/baitwire.yaml` | Names the parts as one set, as CrowdSec's hub wants it. A copy by hand does not need it |

A trap read that another site's page may have sent raises no alert, as it
raises no level in baitwire.

**Neither bans a client that `serve` spares.** There are two kinds, and an
alert says so whatever `--policy` is:

- **An address that [`--observe-only`](../reference/signals.md#addresses-that-are-never-blocked)
  names,** such as your office. You said it is to be left alone, so no scenario
  takes it. You need not name it a second time.
- **[A proxy that is not named](../reference/clients.md#a-proxy-that-is-not-named).**
  Every visitor comes through it, so a ban would cut them all off.
  `baitwire-unlisted-proxy` raises an alert in place of the other scenarios, and
  bans nobody. Name the proxy with `--trusted-proxies`: the alerts then name
  the client behind it, and that one is banned. Such an address is always a
  private or loopback one, so with `crowdsecurity/whitelists` installed CrowdSec
  drops this alert too.

The Fail2Ban filter ignores both. baitwire's own alerts tell you of both.

## Install it in CrowdSec

The collection is not on CrowdSec's hub, so copy the files. In a clone of this
repository:

```sh
sudo cscli parsers install crowdsecurity/syslog-logs crowdsecurity/dateparse-enrich
cd deploy/crowdsec
sudo cp parsers/s01-parse/baitwire-logs.yaml /etc/crowdsec/parsers/s01-parse/
sudo cp scenarios/baitwire-*.yaml /etc/crowdsec/scenarios/
sudo mkdir -p /etc/crowdsec/acquis.d
sudo cp acquis.d/baitwire.yaml /etc/crowdsec/acquis.d/
```

1. In `/etc/crowdsec/acquis.d/baitwire.yaml`, keep the block that fits how
   `serve` logs, the file or the journal, and delete the other.
2. Put `profiles.yaml.local` in `/etc/crowdsec/`. If you have one already, add
   the text at its top, with a line `---` after it.
3. Check, then restart:

   ```sh
   sudo crowdsec -t
   sudo systemctl restart crowdsec
   ```

4. Try it with a sample line. `explain` bans nobody:

   ```sh
   sudo cscli explain --type baitwire --log '{"v":1,"id":"000000000003","ts":"2026-12-07T11:20:29Z","client":"203.0.113.24","client_key_type":"ip","signal":"secret_reuse","from":"suspect","level":"confirmed","evidence":"secret_reused","method":"GET","path":"/"}'
   ```

   It names the parser and `DogukanK/baitwire-confirmed`.

CrowdSec only decides. What refuses the client is a
[bouncer](https://docs.crowdsec.net/u/bouncers/intro), which you install apart.
Behind a CDN the firewall sees the CDN's addresses and never the client's:
take the bouncer of the CDN, or of a web server that knows the real address.

> [!NOTE]
> By default CrowdSec sends its Central API the name of each scenario that
> fired, the time and the address, also for scenarios you added yourself. So it
> learns that you run baitwire. `sudo cscli console disable custom` stops that
> for scenarios of your own.

## What you see

```sh
sudo cscli alerts list --scenario DogukanK/baitwire-confirmed
sudo cscli alerts inspect -d ID
sudo cscli decisions list
sudo cscli metrics
```

An alert holds the line's `signal`, `evidence`, `level`, `decoy`, the path as
`http_path` and the line's `id` as `alert_id`, so you can find it in
`alerts.jsonl`. `cscli metrics` says how many lines were read and parsed.
[`baitwire report`](../alerts.md#a-confirmed-client) still tells what the client
did.

- **IPv6.** baitwire names an IPv6 client by its network, and the line does not
  say which address asked. CrowdSec wants one address in `source_ip`, so the
  parser gives the network's first, which is probably not the client's. The
  network is in `client_range`, and the ban is on that.
- **Private addresses.** CrowdSec's `crowdsecurity/whitelists` passes over
  them, so a test from your own network bans nobody.
- **A false alarm** is cleared in both places:
  [release the client](../alerts.md#clearing-a-false-alarm) in baitwire, and
  delete the ban, `sudo cscli decisions delete --ip 203.0.113.24`, or `--range`
  with the network.
- **A ban hits everyone behind the address,** as baitwire's own block does.
  Shorten `duration` in `profiles.yaml.local` where many users share one.
- **A banned client leaves no more traces.** It reaches neither baitwire nor
  your app, so `report` ends where the ban began.

**To ban from the first trap read,** set `remediation: true` in
`baitwire-trap-read.yaml` and in `baitwire-trail.yaml`. That is
[`--block-suspects`](../reference/signals.md#blocking) through CrowdSec, at the
same cost: it bans scanners and rude crawlers, and a user who opens a link to a
trap from a mail. These two ban IPv4 addresses only. For IPv6, make a copy
of each under a new `name`, with the `scope` and `groupby` of
`baitwire-confirmed-ipv6.yaml`, and split the two by `client_range` as the
confirmed pair does.

## Install it in Fail2Ban

```sh
cd deploy/fail2ban
sudo cp filter.d/baitwire.conf /etc/fail2ban/filter.d/
sudo cp jail.d/baitwire.conf /etc/fail2ban/jail.d/
sudo fail2ban-regex /var/log/baitwire/alerts.jsonl /etc/fail2ban/filter.d/baitwire.conf
sudo systemctl reload fail2ban
sudo fail2ban-client status baitwire
```

The filter takes confirmed clients only, one line is enough, and the ban lasts
a week. For a `serve` that logs to the journal, change the jail as its last
comment says. An IPv6 client is banned as its network. To lift a ban:
`sudo fail2ban-client set baitwire unbanip 203.0.113.24`.

`fail2ban-regex` prints how many lines matched. To see it on lines that hold
every case, give it `deploy/crowdsec/.tests/baitwire/baitwire.log`: 3 of
21 match, and 4 are ignored.

## What was tried

On 23 December 2026, without root:

| What | How |
|---|---|
| The parser and the scenarios | `cscli hubtest` of CrowdSec 1.8.3, by [`deploy/crowdsec/test.sh`](../../deploy/crowdsec/test.sh): 25 lines in two logs, one as a file and one as the journal writes it |
| The whole path | A real `serve` wrote the file, and CrowdSec 1.8.3 read it as it grew. An IPv4 client and an IPv6 network that sent back their fake secrets were banned for a week. A client that only read a trap got an alert and no ban |
| The Fail2Ban filter | `fail2ban-regex` of 1.1.0, on the same lines |

Not tried: a bouncer or a firewall that carries out the ban, CrowdSec reading
a live journal, and a running Fail2Ban jail.
