# Shipping the logs to a SIEM

`serve` writes two logs as JSON lines: the alert log and the access log.
`vector.yaml` is a [Vector](https://vector.dev) configuration that reads
both, checks each line's [version](../../docs/reference/logs.md#log-versions),
and sends them to Elasticsearch or OpenSearch, where a SIEM built on one
of them can search them and alert on them.

1. Give the store the index template, once, before the first line
   arrives:

   ```sh
   curl -u USER -X PUT https://search.example:9200/_index_template/baitwire \
     -H 'Content-Type: application/json' --data-binary @index-template.json
   ```

   Do not leave this out. Without it the store guesses each field's type
   from the first value it sees, and a client chooses some of those
   values: a request whose `User-Agent` is a date, first in a day's
   index, makes the store refuse every later line of that day whose
   `User-Agent` is none. The template turns the guessing off.
2. In `vector.yaml`, change the lines marked `# yours`: the logs' paths,
   and the store's URL and user.
3. Write the password to the file that `secret` names there, as
   `{"password": "..."}`, mode 0600 and Vector's own. It is not in the
   configuration, and Vector 0.64 reads no environment variable into one
   unless started with a flag it calls dangerous.
4. Check, then run:

   ```sh
   vector validate /etc/vector/vector.yaml
   vector --config /etc/vector/vector.yaml
   ```

Both logs must be files: give `serve` `--alert-log` and `--access-log`.
Where both name one file, name it once in `vector.yaml`. `serve` makes
its logs mode 0600: run Vector as the user `serve` runs as, or give the
files a group Vector is in and `chmod 640` them.

It was tried with Vector 0.64 against OpenSearch 3.10, on 2026-12-18, with
the logs of a real `serve`: the lines arrived while it wrote them, after a
rotation, with both logs in one file, and after the store had been down
with Vector stopped in between. Elasticsearch was not tried.

## What arrives

| Index | A document is | Its id |
|---|---|---|
| `baitwire-alert-YYYY.MM.DD` | A line of the alert log, with its fields as [the reference](../../docs/reference/logs.md#alert-log) names them | The alert's `id`; for a line without one, as of a message the webhook did not take, a digest of the line |
| `baitwire-access-YYYY.MM.DD` | A line of the access log | A digest of the line |

A line read twice is therefore stored once: Vector remembers how far it
read in its `data_dir`, and when that is lost and it reads the logs from
their start, nothing doubles. It notes how far it read only once the
store has taken the lines, so what it had read and not delivered when it
stopped is read again.

The day is the line's own, from `ts`, in UTC. Each document also has
`@timestamp` (the line's `ts`), `log` (`alert` or `access`), `v` (1 also
for a line that had none), and on an alert `confirms`: true on the line
that raises a client to `confirmed`. That is the line to page on:

```text
log:alert AND confirms:true
```

The template maps what baitwire chooses (`client`, `signal`, `level`,
`decoy`, the ids, `status`) as exact values and numbers. What a client
chooses (`path`, `query`, `ua`, `method`) is searchable text with an
exact copy beside it: `path.keyword`.

The [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html)'s
names are there too, so rules and dashboards written for them see baitwire's
lines: `source.ip` (the exact address, `addr`, or the client where that is one
address; an IPv6 client of a request line is its /64, which has none),
`url.path`, `user_agent.original`, and `event.kind`, `alert` or `event`.

`vector.test.yaml` holds tests of the transform, which Vector runs:

```sh
vector test vector.yaml vector.test.yaml
```

A client that reads traps and uses nothing stays `suspect`, so look at
those lines too: [When an alert comes](../../docs/alerts.md) says which
matter.

## What does not arrive

- **A line this file does not understand**: one that is no JSON object,
  or whose `v` is above 1 or no whole number. This file was written for
  version 1, and a higher number means that a field no longer holds what
  it held. Vector says so on its own standard error, a line for each:
  which log, why, and how long the line was. The line itself is not
  repeated there, so it is in the log file alone. When baitwire's
  changelog names a new version, read what changed, change the `remap`
  block, and raise the number in it. Until then nothing of the newer
  log arrives: watch Vector's output after you upgrade baitwire.
- **A line the store refuses**, as one whose field does not fit the type
  the index has for it. Vector logs the refusal and goes on. With the
  template in place no line `serve` writes is known to be refused.
- **Lines written just before a rotation** that Vector had not read yet:
  see [Rotation](#rotation).

## What is in these logs

The access log holds every client's address, the paths they asked for and
their `User-Agent`: personal data in most places, and it now lives in the
SIEM too, for as long as the SIEM keeps it. Query values are not in it
unless `serve` was told to keep them. The alert log holds addresses, paths,
`User-Agent`s, hosts and the ids of fake secrets, never a secret's value.

## Rotation

Rotate the files with logrotate's `copytruncate`, as
[the deploy guide](../../docs/deploy.md#logs) says. Vector goes on at the
start of the emptied file. Lines that `serve` wrote and Vector had not
read when the file was emptied are in the rotated copy alone, which this
file does not read; so are lines written between the copy and the
truncation, which no reader of a file rotated so gets. Vector reads every
second or so, so this is a moment's lines, unless Vector was stopped:
rotate while it runs.

## Another destination

Only the `siem` block under `sinks` names the destination. Vector has
sinks for Splunk, Loki, Kafka, S3 and others; put one in its place and
keep the rest. Only this destination was tried; another sink is yours to
try.
