# Admin listener

`--admin 127.0.0.1:9091` serves the operator's side on a second listener. It has no authentication, so `serve` refuses any address that is not loopback, and whoever has an account on the machine can use it: run `serve` with it on a machine that is yours alone, and leave it off where other people have an account. Without it, clearing one client takes a restart, which clears them all. It answers `403` to a request whose `Host` is not a loopback name or address, or that carries `Origin` or `Sec-Fetch-Site`: those come from a browser, which a web page can drive, by a form, a script or a DNS name rebound to 127.0.0.1. Use `curl` or another local tool. An app on the same machine, or in the same pod, shares that loopback: a hole that lets someone choose where the app sends a request reaches the listener too, and a `POST` from there releases a blocked client. Where the app runs on another machine, in a container with a network of its own, or in another pod, it does not; a second container of the same pod shares the loopback.

**On a socket.** `--admin unix:/run/baitwire/admin.sock` puts the listener on a Unix socket instead, and then the file's owner, group and mode say who reaches it: `serve`'s own user and group, and root. No port is opened. Another account on the machine cannot connect, and neither can an app that runs as another user, through whatever hole. The commands take the same name, and so does `curl`:

```sh
sudo baitwire clients --admin unix:/run/baitwire/admin.sock
sudo curl --unix-socket /run/baitwire/admin.sock http://localhost/health
```

Without the rights, a command says `connect: permission denied: the socket is for serve's user and its group`. What `serve` asks of the path, on Linux, macOS and the BSDs:

- **The whole path,** of at most 100 bytes once the links in it are followed. A link on the way is followed only where nobody else could turn it elsewhere: it belongs to `serve`'s user or to root, and so does the folder it lies in, by the rule for folders below. Another user's link in `/tmp` is refused, whatever it leads to.
- **A folder that is there, or one `serve` makes.** Where the socket's folder is not there, `serve` makes it: that one folder, in a folder that is there, for its user and its own group (mode 0750, less where the umask takes more away). It makes nothing in a place it would then refuse, and follows no link that leads nowhere to make one. Of several that start at once, one makes the folder.
- **A folder nobody else can change.** The socket's folder must belong to `serve`'s user or to root, with no write permission for other users, nor for a group that is not `serve`'s own. Every folder above it must belong to `serve`'s user or root too, and one that others write to must be sticky, as `/tmp` is. Whoever can write to the folder, or rename one above it, could put a socket of their own where the commands look for `serve`'s. So a folder in `/tmp` works, and `/tmp` itself does not: `--admin unix:/tmp/baitwire/admin.sock` has `serve` make `/tmp/baitwire`. There another user can take the name first, and `serve` then refuses the folder and does not start: where the machine has other accounts, a folder that only root gives out, as systemd's, is the better place. In a pod the same holds for a volume: [the sidecar example](../deploy.md#the-admin-listener-in-a-pod) names a folder inside an `emptyDir` in memory, which is sticky; the one on disk is not, and is refused.
- **Nothing else at the path.** A file, a folder or a link there is left as it is and refused, and so is a socket that answers. A socket left by a `serve` that is gone is replaced. A file beside it, `admin.sock.lock`, says which `serve` holds the socket: a second one at the same path is refused, also when both start at once. The socket is removed when `serve` stops; the lock file stays.

The socket is made for its owner alone, given `serve`'s group, and only then opened to that group, whatever the process's umask is and whatever group the folder hands down. Under systemd, `RuntimeDirectory=` makes the folder, and a unit that sets `RestrictAddressFamilies=` needs `AF_UNIX` in it: [the unit](../deploy.md#with-systemd) has both. The checks on `Host`, `Origin` and `Sec-Fetch-Site` stay as they are.

| Request | Answer |
|---|---|
| `GET /clients` | JSON list of the clients above normal, most recent signal first, each with why it is there and what that costs it: see [below](#what-clients-says). An IPv6 client is its /64: `"client":"2001:db8:1:2::/64"`. [`baitwire clients`](commands.md#clients) asks this and the next |
| `POST /clients/{client}/release` | `204`: the client is back to normal and reaches the app again. `404`: it was not above normal. An IPv6 client is named as listed (`/clients/2001:db8:1:2::/64/release`) or by any address in its prefix |
| `GET /health` | How the proxy is, as JSON: `200`, or `503` when it names a problem. See [Health](#what-health-says) |
| `GET /metrics` | Its counts since it started, in the Prometheus text format. See [Metrics](#metrics) |
| `GET /webhook` | The `webhook` part of the health, alone. `404` without `--webhook`, as for the two below |
| `POST /webhook/test` | Sends a test message now: `200` and `{"delivered":true}`, or `502` and `{"delivered":false,"error":"it answered 404 Not Found"}` |
| `POST /webhook/resend` | Queues again the alerts that were not delivered: `{"queued":2,"held":0}`, where `held` are those the queue had no room for. [`baitwire webhook`](commands.md#webhook) asks all three |
| `GET /allow` | The allow list in force: `{"file":"baitwire-allow.txt","entries":[{"client":"203.0.113.7","note":"the uptime check"}],"flag":["10.9.0.0/16"]}`, where `flag` is `--allow`'s. `404` without `--allow-file`, as for the one below |
| `POST /allow/reload` | Reads the allow file again: `200` and the list, with the clients it `released`; or `422`, the list as it was, and in `error` the line that could not be read. It takes no entry: the list is changed by whoever may write the file. [`baitwire allow`](commands.md#allow) asks it |

A release is written to the alert log as signal `released`.

## What /clients says

```json
[{"client":"203.0.113.24","level":"confirmed","last_signal":"2026-12-07T13:30:45Z","until":"2026-12-08T13:30:45Z","blocked":true,
  "reason":{"alert":"9d1c0e55a7b2","ts":"2026-12-07T11:20:29Z","signal":"secret_reuse"},
  "first_alert":"2026-12-07T11:19:17Z","served":2,"passed_as_suspect":2,"passed_as_confirmed":0,"passed_on_trail":0,"refused":17}]
```

| Field | Meaning |
|---|---|
| `client`, `level`, `last_signal` | Who, at which level, and when it last gave a signal that renews it |
| `until` | When the level ends if no signal renews it: `last_signal` and `--ttl` |
| `not_blocked` | Why `serve` lets this client through where the policy blocks one at this level: `unlisted_proxy`, its address looks like that of [a proxy that is not named](clients.md#a-proxy-that-is-not-named), or `observe_only`, [`--observe-only`](signals.md#addresses-that-are-never-blocked) names it. Absent otherwise |
| `value_used_by` | Other clients that sent a fake secret made for this one, five at most: often one attacker that changed its address. Counted since `serve` started. Absent if there are none |
| `blocked` | Whether its requests for the app get the not-found answer now: `--policy block` for a confirmed client, `--block-from trail` for a suspect one with a `trail` too, and `--block-from suspect` for every suspect one. `false` for an address that `--allow` or the allow file names, which has `"allowed":true` in its place. An IPv6 client is its /64, and is listed as blocked though one address in it may be allowed, or spared as a proxy |
| `reason` | The alert that raised it to this level: its `signal`, its `decoy` if a trap was read, when, and in `alert` the `id` of its line in the [alert log](logs.md#alert-log), which has the request. A later signal renews the level and does not replace the reason. After a restart with `--keep-levels` it is the line the level was read from |
| `trail` | The alert that put it [on the trail](signals.md#the-trail), as `reason` has one. Absent if none did |
| `first_alert` | When it left normal |
| `served` | Requests the app answered it since then. A request a trap answered is not counted, nor is `robots.txt`, nor one the app took over as an upgraded connection |
| `passed_as_suspect`, `passed_as_confirmed` | Its requests for the app that were passed on while it was at that level: what `--block-from suspect` and `--policy block` would have refused. A request that sends a fake secret back in its headers or address is passed on as `confirmed`, since blocking refuses that very request; one that sends it in its body is passed on at the level before, since the body is read as the app reads it. Where blocking is on, the requests it covers are in `refused` and these stay at 0, but for a client with `not_blocked` |
| `passed_on_trail` | Those of `passed_as_suspect` it sent once on the trail: what `--block-from trail` would have refused |
| `copied` | Requests that went straight to the app and that `serve` saw as copies, at a sensor's [`--tap`](../deploy.md#a-tap-copies-of-the-other-requests). None is in `served`. Absent if there are none |
| `refused` | Requests that got the not-found answer in the app's place |

The counts are of the level the client has now: they start again when a level has run out and the client comes back, after a release, and when `serve` restarts. A `reason` with `"renewal":true` is not the alert that raised the client but a later one that renewed its level: all that was left in the log `serve` read its levels back from. No field holds a path or a value the client sent.

## What /health says

On a quiet day a proxy that works and one that does not look the same: no alerts either way. `GET /health` says which it is, and [`baitwire health`](commands.md#health) reads it for you.

```json
{"status":"degraded","problems":["the last message to the webhook was not delivered: it answered 404 Not Found"],
 "version":"v0.1.0","started":"2026-12-18T06:50:00Z","uptime_seconds":11529,
 "proxy":{"requests":1204,"last_request":"2026-12-18T10:02:07Z"},
 "app":{"reachable":true,"checked":"2026-12-18T10:02:09Z","last_answer":"2026-12-18T10:02:07Z","learned":true},
 "webhook":{"last_delivery":"2026-12-18T09:15:44Z","last_failure":"2026-12-18T10:01:58Z","failing":true,
            "last_error":"it answered 404 Not Found","delivered":3,"failed":1,"dropped":0,"held":1},
 "logs":{"alerts":{"failing":false,"write_errors":0,"dropped":0},"access":{"failing":false,"write_errors":0,"dropped":0}}}
```

| Field | Meaning |
|---|---|
| `status`, `problems` | `ok`, or `degraded` with what is wrong, a line each |
| `proxy` | The requests it has seen, and when the last one came. That it answers at all is that the proxy is up: the admin listener and the proxy are one process |
| `app.reachable` | Whether the app took a TCP connection at `--upstream`'s address, asked when the health is, and at most once a second. No request is made, so the app logs nothing. It does not say that the app answers well: `last_answer` is when the app last answered a client that is not in `--allow`, and the [metrics](#metrics) count its answers by status |
| `app.learned` | Whether `serve` has [learned](commands.md#what-it-learns-at-start-up) how the app answers |
| `webhook` | Absent without `--webhook`. `failing` is true when the last message was not delivered. `last_error` says why: what the webhook answered, or why it could not be reached, which names its host and never its path or query, where a chat webhook's token is; for mail it is the server's reply, at most 300 bytes of it. A message is `failed` when the webhook refused it or gave no answer, after the tries a confirmation gets; it is `dropped` when 256 were waiting already. `held` are the alerts among those that `serve` still has, to [send again](commands.md#webhook). Every alert is in the alert log either way |
| `logs.alerts`, `logs.access` | How the writing of each log goes. `failing` is true when the last write failed, and `last_error` says why. `write_errors` counts the lines that could not be written; such an alert is in the process log. `dropped` counts the access-log lines that found the queue full; an alert is never dropped. `last_loss` is when a line was last lost, either way, and `stalled_seconds` how long a write has waited, from 5 s on |

A [proxy that `--trusted-proxies` does not name](clients.md#a-proxy-that-is-not-named) is a problem too, since every visitor through it is one client. The line names its address and the flag to add. At most three addresses get a line, and one more counts the rest.

An app that `serve` has not learned yet is a problem: the traps and a blocked client's not-found answer do not look like the app's until then. The line says why, as when the app takes no connection. `serve` [goes on asking](commands.md#what-it-learns-at-start-up), and the problem ends by itself once the app is learned. It stays for an app whose not-found answer is never the same twice, which [`baitwire check`](commands.md#check) reports as G4.

The webhook is a problem while its last message was not delivered, and stops being one with the next that is: the next alert, the next [digest](logs.md#webhook-messages), or a test message, which [`baitwire webhook --test`](commands.md#webhook) sends at once. Whoever can read a trap can make it one: a flood of trap reads at a webhook that answers "too many requests" ends in a message that failed. So route nothing by this status, and restart nothing for it: [`--alive`](commands.md#health) is for that.

A log is a problem while its last write failed, while a write has waited for 5 s or more, and for 5 minutes after a line was lost, so that who asks every few minutes hears of a disk that was full for a second. The alert log is written only when there is an alert: once the disk has room it stays a problem until the next one, or a restart. [When a log cannot be written](logs.md#when-a-log-cannot-be-written) says what becomes of the lines.

## Metrics

`GET /metrics` is for Prometheus, or anything that reads its text format. No series has a label a client can write: no address, no path. Those are in the logs.

| Metric | Type | What it counts |
|---|---|---|
| `baitwire_requests_total{handled}` | counter | Requests, by who answered: `app`, `trap`, `blocked` (the not-found answer a blocked client gets) or `allowed` (an address in `--allow`, sent straight to the app). A request at a trap's path that the app answered after all, as when it [refuses there](commands.md#what-a-trap-takes-from-the-app-each-time), is `app` |
| `baitwire_unlisted_proxy_requests_total` | counter | Requests that came through a proxy that `--trusted-proxies` [seems to leave out](clients.md#a-proxy-that-is-not-named). They are in `baitwire_requests_total` too. It should stay at 0 |
| `baitwire_app_requests_above_normal_total{level}` | counter | Requests for the app that were passed on from a client above normal, by its level then: `suspect` or `confirmed`. `--policy block` would have refused those of `confirmed`, and `--block-from suspect` those of both: this is their dry run. What blocking does refuse is `handled="blocked"`, and not here |
| `baitwire_app_requests_on_trail_total` | counter | Those of `suspect` above whose client was [on the trail](signals.md#the-trail): `--block-from trail` would have refused these and those of `confirmed` |
| `baitwire_app_responses_total{code}` | counter | The app's answers to the `app` requests, by class, `2xx` to `5xx`. A `502` is also what the proxy answers when the app gives none. The answers to `allowed` requests are not counted |
| `baitwire_app_learned` | gauge | 1 once `serve` has learned how the app answers, 0 until then |
| `baitwire_bodies_unsearched_total` | counter | Request bodies that were not searched for fake secrets, or not in every way, since the [search budget](commands.md#what-searching-costs) was used up. The app got them as any other |
| `baitwire_tap_copies_total{result}` | counter | Copies of requests sent to [`--tap`](../deploy.md#a-tap-copies-of-the-other-requests): `searched`, `trap` (a trap's path, passed over since the request came through `serve` too), `refused` (from an address `--trusted-proxies` does not name) or `unreadable` ([what Go's server does not take](../deploy.md#a-tap-copies-of-the-other-requests), or a connection that ended early). None is in `baitwire_requests_total`. If `searched` stays at 0 while the site has visitors, the edge sends no copies |
| `baitwire_alerts_total{signal}` | counter | Alert lines written, by [signal](signals.md#signals-and-levels); `other` counts a signal that is none of those |
| `baitwire_confirmations_total` | counter | Clients raised to `confirmed` |
| `baitwire_clients{level}` | gauge | Clients that are `suspect` and `confirmed` now |
| `baitwire_webhook_messages_total{result}` | counter | Messages for the webhook: `delivered`, `failed` or `dropped`, as [above](#what-health-says) |
| `baitwire_webhook_last_delivery_timestamp_seconds` | gauge | When the webhook last took a message; 0 if never |
| `baitwire_log_write_errors_total{log}` | counter | Lines a log could not be written, `alerts` or `access`, as on a full disk. Such an alert is in the process log; such an access-log line is lost |
| `baitwire_log_lines_dropped_total{log}` | counter | Lines of the `access` log that were dropped, since the log did not take them as fast as they came. No alert is dropped |
| `baitwire_added_latency_seconds` | histogram | What the proxy spent on a forwarded request before the app got it: the search of its target and headers for fake secrets. It leaves out the copy of the body it searches while the app reads, and the connection to the app |
| `baitwire_build_info{version}`, `baitwire_start_time_seconds` | gauge | The version that runs, and when it started |

Prometheus scrapes addresses, not sockets: where it reads baitwire's counts, give `--admin` an address. That address is on loopback, so the scraper runs on the same machine, or in a container that shares baitwire's network (`network_mode: "service:baitwire"` in Compose, a sidecar in a pod), with `127.0.0.1:9091` as its target. What to alert on: `baitwire_webhook_messages_total{result="failed"}` rising, `baitwire_app_responses_total{code="5xx"}` rising, `baitwire_log_write_errors_total` or `baitwire_log_lines_dropped_total` rising, `baitwire_unlisted_proxy_requests_total` rising, `baitwire_bodies_unsearched_total` rising, `baitwire_app_learned` at 0 for more than a few minutes, and no scrape at all.
