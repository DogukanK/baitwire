# Deploying

How to run `baitwire serve` in front of a real app. Make the plan and the
secret first, and check them against the app, as the
[getting started](getting-started.md) shows: `baitwire init` or `scan` leaves
them as `baitwire-plan.json` and `baitwire-secret`, the names every command
looks for. `https://shop.example` stands for your site's public address: with it baitwire asks the app for its own pages as a visitor would,
under the host name the app expects. Every flag is in the
[reference](reference/README.md).

**If you want one way that is worked through,** take
[the recipe](../deploy/compose/README.md): Docker Compose with Caddy or nginx
in front, a script that checks the running result before clients come, and
one command that takes baitwire out of the path again. The rest of this page
is for every other layout.

## Getting it

baitwire runs on Linux and macOS, on amd64 and arm64.

- **With Homebrew:**

  ```sh
  brew trust --formula dogukank/tap/baitwire   # Homebrew 7 asks you to trust a tap first
  brew install dogukank/tap/baitwire
  ```

  It installs the release's own binary. `brew upgrade baitwire` takes the next.
- **With Go 1.27.5 or later:**
  `go install github.com/DogukanK/baitwire/cmd/baitwire@latest`
- **As a binary:** take the one for your system and `SHA256SUMS` from the
  [release page](https://github.com/DogukanK/baitwire/releases), then, in the
  folder they are in:

  ```sh
  sha256sum -c --ignore-missing SHA256SUMS # on macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
  sudo install -m 755 baitwire_v0.4.0_linux_amd64 /usr/local/bin/baitwire
  ```

- **As an image:** `ghcr.io/dogukank/baitwire:v0.4.0`, for Linux. See
  [With Docker](#with-docker).

A release binary or image can be checked to come from the release
workflow and its tag: `gh attestation verify FILE --repo DogukanK/baitwire`,
or `gh attestation verify oci://ghcr.io/dogukank/baitwire:v0.4.0 --repo DogukanK/baitwire`.
You can also build the same bytes yourself: see
[Verifying a release](reference/verify.md).

## Where it sits

```mermaid
flowchart LR
    accTitle: Where baitwire sits
    accDescr: A client reaches an optional CDN, then the server that ends TLS, such as nginx, Caddy or a load balancer, then baitwire, which passes requests on to your app.
    C([client]) --> CDN["CDN<br/><i>optional</i>"]
    CDN --> TLS["TLS<br/><i>nginx, Caddy, a load balancer</i>"]
    TLS --> B[baitwire]
    B --> A([your app])
    class B hot
```

baitwire must see every request on its way to the app, and know each
request's real client:

- **Run one hop in front of the app.** It can end TLS itself
  (`--tls-cert`, `--tls-key`), or sit behind a proxy that does.
- **Name the proxies in front** with `--trusted-proxies`, so a client is
  read from their `X-Forwarded-For`. Without it, every request from a
  proxy is one client. See [client identity](reference/clients.md#client-identity).
- **No shared cache may keep a trap.** Each trap answer holds secrets made
  for one client. See [Shared caches](reference/clients.md#shared-caches) and
  [Cloudflare](#behind-cloudflare-or-another-cdn) below.
- **Tell the app to trust baitwire's headers.** Its requests now come from
  baitwire's address. The client is in `X-Forwarded-For`, and the scheme in
  `X-Forwarded-Proto`: turn on your framework's setting for a proxy in front
  (Express' `trust proxy`, Laravel's `TrustProxies`, Spring's
  `server.forward-headers-strategy`), or its rate limits and logs see one
  client.
- **Let your own tools through**: uptime checks, your scanners, the
  address you test from. `--allow` takes those you know now. Run `serve`
  with `--allow-file baitwire-allow.txt` too, and one you find later is a
  command away, with no restart:
  `baitwire allow --add 203.0.113.7 --note "the uptime check"`
  ([reference](reference/commands.md#allow)).

Then check the client address: request any page from outside and read the
access log. If every line names the same address, clients are not told
apart, and blocking one blocks them all:

- **A proxy's address:** name that proxy in `--trusted-proxies`. `serve`
  logs a warning when it sees [one left out](reference/clients.md#a-proxy-that-is-not-named).
- **The gateway of baitwire's Docker network** (what
  `docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' myapp`
  prints): Docker hides the address of whoever
  connects. Never trust the gateway while the port is open to the outside:
  everyone arrives from it, so anyone could write the `X-Forwarded-For` that
  baitwire then believes, and get another client blocked. See
  [With Docker](#with-docker).

## With Docker

The image holds only the binary and runs as user and group 65532, with no
shell. It reads the plan and the secret through their group, so give them
mode 0640 and add their group to the container (on macOS, `stat -f %g`
in place of `stat -c %g`):

```sh
chmod 640 baitwire-plan.json baitwire-secret
docker run -d --name baitwire --network myapp -p 8080:8080 \
  --group-add "$(stat -c %g baitwire-secret)" --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/baitwire-plan.json:/etc/baitwire/plan.json:ro" \
  -v "$PWD/baitwire-secret:/etc/baitwire/secret:ro" \
  ghcr.io/dogukank/baitwire:v0.4.0 serve --listen :8080 --upstream http://app:3000 \
  --plan /etc/baitwire/plan.json --secret-file /etc/baitwire/secret \
  --alert-log - --admin 127.0.0.1:9091 --public-url https://shop.example
```

`--listen :8080` is needed in a container: left out, `serve` listens on the
container's own loopback, which the published port does not reach.

Both logs go to standard output, where an alert is a line with a `signal`.
`watch` and `report` read them from there, on the host, in the folder with
the plan:

```sh
docker logs -f --tail 0 baitwire 2>/dev/null | baitwire watch --alert-log -          # alerts as they come
docker logs baitwire 2>/dev/null | baitwire report --alert-log - --access-log -     # what each client did
docker logs baitwire 2>/dev/null | jq -c 'select(.signal)'                           # the alert lines themselves
```

The admin listener is on the container's own loopback, which a second
container can share:

```sh
docker exec baitwire /baitwire clients                           # who is above normal, why, and whether blocked
docker exec baitwire /baitwire clients --release 203.0.113.24
docker run --rm --network container:baitwire busybox wget -qO- http://127.0.0.1:9091/metrics
```

- `myapp` is the Docker network the app's container is on, under the name
  `app`. Docker's default network does not resolve names.
- Build the image yourself with `docker build -t baitwire .` from the
  repository. Pin a release by its version or digest: none is tagged
  `latest`.
- `docker rm` deletes the container's logs with it. Have a
  [logging driver](https://docs.docker.com/engine/logging/configure/) ship
  them, or keep the alerts in a volume: `-v baitwire-alerts:/var/log/baitwire`
  with `--alert-log /var/log/baitwire/alerts.jsonl`.
- With rootless Docker, a file of yours belongs to root inside the
  container: use `--group-add 0`.
- Rootless Docker's port forwarding hides the client's address, as can the
  userland proxy of rootful Docker. If the access log names the gateway,
  either run baitwire with `--network host` (without `-p`, and with the
  app's port published on loopback for `--upstream`), or put a proxy on the
  host in front: publish baitwire on loopback only,
  `-p 127.0.0.1:8080:8080`, and give `--trusted-proxies` the gateway's
  address, which only the host itself can then come from.

The same with Compose, beside the app:

```yaml
services:
  app:
    image: your-app # listens on 3000, published nowhere
  baitwire:
    image: ghcr.io/dogukank/baitwire:v0.4.0
    command: [serve, --listen, ":8080", --upstream, "http://app:3000",
              --plan, /etc/baitwire/plan.json, --secret-file, /etc/baitwire/secret,
              --alert-log, "-", --admin, "127.0.0.1:9091",
              --public-url, "https://shop.example"]
    ports: ["8080:8080"]
    group_add: ["1000"] # the group of the two files: stat -c %g baitwire-secret
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    volumes:
      - ./baitwire-plan.json:/etc/baitwire/plan.json:ro
      - ./baitwire-secret:/etc/baitwire/secret:ro
```

## With systemd

Install the binary as `/usr/local/bin/baitwire`, and the plan and the secret
in `/etc/baitwire` as `plan.json` and `secret`, owned by root, mode 0600. systemd hands them to the
service as credentials, readable by the service alone (`%d` is their
directory), so the service's user needs no access to `/etc/baitwire`:

```ini
# /etc/systemd/system/baitwire.service
[Unit]
Description=baitwire in front of the app
After=network-online.target
Wants=network-online.target

[Service]
LoadCredential=plan:/etc/baitwire/plan.json
LoadCredential=secret:/etc/baitwire/secret
ExecStart=/usr/local/bin/baitwire serve --listen 127.0.0.1:8080 --upstream http://127.0.0.1:3000 \
  --plan %d/plan --secret-file %d/secret \
  --alert-log /var/log/baitwire/alerts.jsonl --admin unix:/run/baitwire/admin.sock \
  --public-url https://shop.example --trusted-proxies 127.0.0.1
Restart=on-failure
DynamicUser=yes
LogsDirectory=baitwire
RuntimeDirectory=baitwire
RuntimeDirectoryMode=0750
UMask=0077
CapabilityBoundingSet=
NoNewPrivileges=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
```

This one listens on loopback behind a proxy on the same host. To take a
port below 1024 itself, add `AmbientCapabilities=CAP_NET_BIND_SERVICE` and
set `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`. The access log goes to
the journal, with what baitwire itself says:
`journalctl -u baitwire -o cat | grep '^{'` gives the log alone. To read
them:

```sh
sudo baitwire watch --alert-log /var/log/baitwire/alerts.jsonl
journalctl -u baitwire -o cat | sudo baitwire report --alert-log /var/log/baitwire/alerts.jsonl \
  --access-log - --plan /etc/baitwire/plan.json
```

The admin listener has no password, so the unit puts it on a socket in a
folder of the service's own, `/run/baitwire`, which systemd makes at start
and removes at stop. The socket is for the service's user and group, so
root reaches it and no other account on the host does, nor an app that
runs there as a user of its own:

```sh
sudo baitwire clients --admin unix:/run/baitwire/admin.sock
sudo baitwire health --admin unix:/run/baitwire/admin.sock
```

Without `sudo` the answer is `connect: permission denied: the socket is
for serve's user and its group`: with `DynamicUser=yes` that group has no
members. To use the commands as yourself, add `Group=` with a group your
account is in to the unit; the folder and the socket are then that
group's. `AF_UNIX` in `RestrictAddressFamilies` is what lets the service
make a socket; without it `serve` stops at start and says so.
On an address instead (`--admin 127.0.0.1:9091`), everyone with an account
on the host reaches the listener: use that only on a host that is yours
alone, or where Prometheus reads the counts, which it does from an address
and not from a socket.

A webhook's URL goes the same way as the secret: put it in
`/etc/baitwire/webhook`, add `LoadCredential=webhook:/etc/baitwire/webhook`,
and give `serve` `--webhook @%d/webhook`.

**Rotating the logs.** The journal rotates what goes to it. For the alert
log, and for the access log where `--access-log
/var/log/baitwire/access.jsonl` makes it a file, a logrotate piece:

```text
# /etc/logrotate.d/baitwire
/var/log/baitwire/alerts.jsonl /var/log/baitwire/access.jsonl {
    size 100M
    rotate 8
    compress
    missingok
    notifempty
    copytruncate
}
```

`copytruncate` is needed: `serve` keeps its files open, and would go on
writing to the one that was moved away. A line written between the copy and
the cut is lost. With `--keep-levels` give the alert log a piece of its own
that rotates rarely ([why](reference/signals.md#levels-across-a-restart)).

**When a log cannot be written,** as on a full disk, `serve` goes on
answering: a log never fails a request. An alert that could not be written
goes to the journal instead, and an access-log line is lost. `baitwire
health` says so and ends with 1, and both logs go on by themselves once
there is room. A start is stricter: `serve` ends if it cannot open one of
its logs. The [reference](reference/logs.md#when-a-log-cannot-be-written) has
the rest.

## On Kubernetes

Two ways, and both read the plan from a ConfigMap and the secret from a
Secret:

- **A Deployment of its own, in front of the app's Service:** the chart in
  [`deploy/helm/baitwire`](../deploy/helm/baitwire). The ingress sends the
  site to baitwire's Service, and baitwire asks the app's. The app's own
  objects stay as they are. Without Helm, copy from
  [what the chart makes](../deploy/kubernetes/from-chart) of five sets of
  values.
- **A sidecar in the app's pod:**
  [`deploy/kubernetes/sidecar.yaml`](../deploy/kubernetes/sidecar.yaml), a
  Deployment, a Service and a NetworkPolicy to copy from. The Service points
  at baitwire's port, and baitwire asks the app on the pod's loopback. Its
  [admin listener](#the-admin-listener-in-a-pod) is on a socket file.

Where the whole site should not pass through baitwire, the chart also
runs it in [sensor mode](#on-kubernetes-the-ingress-controller-as-the-edge):
the trap paths alone come its way.

Both take Kubernetes 1.30 or later. Make the two objects from the files
`scan` wrote, in the app's namespace:

```sh
kubectl create configmap baitwire-plan --from-file=plan.json=baitwire-plan.json
kubectl create secret generic baitwire --from-file=secret=baitwire-secret
```

Then the chart, with the least it takes:

```sh
helm install baitwire deploy/helm/baitwire \
  --set upstream=http://shop.default.svc.cluster.local:3000 \
  --set publicURL=https://shop.example \
  --set 'trustedProxies={10.244.0.0/16}' \
  --set 'networkPolicy.from[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=traefik' \
  --set ingress.enabled=true --set ingress.className=traefik --set ingress.host=shop.example
```

[`values.yaml`](../deploy/helm/baitwire/values.yaml) says what each value is
for. `httpRoute` is the same route for a cluster with a Gateway; a Gateway
of another namespace must allow routes from this one. With neither set the
chart makes no route: point the one you have at baitwire's Service. The
chart ends with what is wrong, and makes nothing, where a value is missing
or two do not go together: no `upstream`, no `networkPolicy.from`, or
`policy: block` without `trustedProxies`, which would block the whole site
with the first client.

- **The secret** is mounted as a file of mode 0440 and read through the
  pod's `fsGroup`: baitwire refuses a secret that others can read, which a
  Secret volume's default mode, 0644, makes it. The chart takes no secret
  as a value: a value stays in the release's history.
  [Keep the secret](#restarts-and-several-instances) across deploys.
- **The plan** is read at start. After a change, make the ConfigMap again
  and restart: `kubectl rollout restart deployment/baitwire`.
- **The client's address** comes from the ingress controller, in
  `X-Forwarded-For`. baitwire reads the header only on a connection from a
  range in `trustedProxies`, and takes from it the last address that is in
  none of them. Three things decide what that is:
  - `trustedProxies` names the range the controller's pods get their
    addresses from. Without it every visitor is one client, the
    controller.
  - The controller sees the visitor's address. Behind a Service with
    `externalTrafficPolicy: Cluster`, the default, it sees an address of
    the node, and that often lies in the pod range: set `Local`, or have
    the load balancer in front pass the address on as your provider's
    guide says.
  - The controller writes the header itself and keeps nothing a visitor
    sent. Traefik does so; told to trust forwarded headers, it adds its
    own entry to the visitor's.

  What an alert named in the trial, for a visitor who sent
  `X-Forwarded-For: 203.0.113.9`:

  | The controller sees | and its header | The alert names |
  |---|---|---|
  | the visitor | is its own | the visitor |
  | the visitor | adds to the visitor's | the visitor |
  | the node, at an address in the pod range | is its own | the controller's pod, for every visitor |
  | the node, at an address in the pod range | adds to the visitor's | 203.0.113.9: **a visitor passes for any address**, and with `policy: block` gets it blocked |

  So hold the last two: the controller sees the visitor, and it trusts no
  header of a visitor's. To see it, read a trap from outside with such a
  header of your own: the alert's `client` must be your own address. The
  controller must also set or strip `X-Forwarded-Host` and
  `X-Forwarded-Proto` itself, as the
  [reference](reference/clients.md#client-identity) says of every trusted proxy.
- **Who can reach baitwire.** A pod's address lies in the trusted range
  too: in a cluster the range holds more than the proxies, which the
  [reference](reference/clients.md#client-identity) warns against, because a
  controller's pods get a new address with every start. So a pod that can
  connect to baitwire can ask it with a header of its own making, pass for
  any visitor, and get that visitor blocked. What keeps the others out is
  not the range but a policy. The
  chart's NetworkPolicy lets in, of the cluster's pods, only those
  `networkPolicy.from` names, and the sidecar example has the same. Know
  what it does not do:
  - A namespace selector lets in every pod of that namespace. Add a
    `podSelector` beside it where the controller shares its namespace.
  - It does not keep out the pod's own node: the kubelet, and a pod on
    the node's network there. Where a node's address lies in the trusted
    range, whoever runs such a pod can name any client.
  - A controller that runs on the node's network is matched by no
    selector: name the nodes' addresses with an `ipBlock`, or the site is
    cut off.
  - It takes a network plugin that enforces NetworkPolicy, and one that
    does not gives no error: try it from a pod of another namespace.
- **Who can reach the app.** With the chart, the app's Service still
  answers every pod in the cluster, around baitwire. A policy on the app's
  pods closes that. This one is for a baitwire in the app's namespace; for
  one in another, add a `namespaceSelector` beside the `podSelector`:

  ```yaml
  apiVersion: networking.k8s.io/v1
  kind: NetworkPolicy
  metadata:
    name: shop-through-baitwire
  spec:
    podSelector:
      matchLabels:
        app: shop # the app's pods
    policyTypes: [Ingress]
    ingress:
      - from:
          - podSelector:
              matchLabels:
                app.kubernetes.io/name: baitwire
  ```

  In the sidecar, have the app listen on 127.0.0.1 alone; the example's
  policy opens baitwire's port and no other.
- **Health.** The image has no shell and no `wget`, so the chart's checks
  run baitwire: `baitwire health --alive`, which fails only when `serve`
  gives no answer. A new pod mends neither an app that is down nor a
  webhook that refuses. `serve` waits up to two minutes for an app that is
  not up yet, and the startup check gives it three. The
  [metrics](#health-and-metrics) are on the admin listener, on the pod's
  loopback, where no Prometheus of the cluster reaches them:
  `kubectl port-forward deployment/baitwire 9091` brings them to your own
  machine.
- **Stopping.** A pod that is told to stop is sent requests for a moment
  longer, until the ingress controller has heard, and `serve` closes its
  listener at once. So the pod waits 5 seconds first, with the kubelet's
  own `sleep`, which is what takes Kubernetes 1.30. In the sidecar the
  app's container waits the same.
- **Logs.** Both logs go to standard output, a line of JSON each, where
  the cluster's log collection takes them. To read them yourself, in the
  folder with the plan:

  ```sh
  kubectl logs deployment/baitwire | baitwire report --alert-log - --access-log -
  kubectl logs -f --tail 0 deployment/baitwire | baitwire watch --alert-log -
  kubectl exec deployment/baitwire -- /baitwire clients
  kubectl exec deployment/baitwire -- /baitwire health
  ```

  `kubectl logs` has only what the node keeps of a container's log, 10 MiB
  unless the cluster says otherwise, and a pod's log ends with the pod:
  on a busy site that is minutes, and the cluster's log collection is
  where the rest is. A [webhook](alerts.md) is what tells you of an alert:
  its address is a secret too, read from a Secret of its own
  (`webhook.secretName`).
- **Levels across a restart.** They live in memory, so a new pod starts
  with every client normal. `keepLevels.enabled` puts the alert log on a
  volume and starts `serve` with `--keep-levels`
  ([what comes back](#restarts-and-several-instances)). There is then one
  pod, stopped before its successor starts: the site is down for those
  seconds, and for as long as the volume takes to move where the new pod
  lands on another node. The volume must give its files to the pod's
  group, as the usual block volumes do and NFS and `hostPath` do not. The
  claim the chart makes stays when the release is removed. And the alerts
  are in the file, not on standard output:

  ```sh
  kubectl exec deployment/baitwire -- /baitwire report \
    --plan /etc/baitwire/plan/plan.json --alert-log /var/log/baitwire/alerts.jsonl
  ```
- **More than one pod.** Each keeps its own levels, as
  [several instances](#restarts-and-several-instances) do. Behind the
  chart's Ingress, Traefik sent one address's requests to two pods in
  turn, six of twelve to each: a client confirmed on one pod was normal on
  the other, where `policy: block` would let its every second request
  through.
  So have the controller keep a visitor's address on one pod. Traefik
  does with the strategy `hrw` on a route of its own kind, in place of
  the chart's Ingress (`ingress.enabled: false`):

  ```yaml
  apiVersion: traefik.io/v1alpha1
  kind: IngressRoute
  metadata:
    name: baitwire
  spec:
    entryPoints: [web]
    routes:
      - match: Host(`shop.example`)
        kind: Rule
        services:
          - name: baitwire
            port: 80
            strategy: hrw
  ```

  With it all twelve requests of each of four addresses went to one pod.
  When a third pod was added, one of the four addresses moved to it and
  was normal there: a change in the number of pods moves some clients,
  as a restart loses them all. `kubectl exec deployment/baitwire` reaches
  one pod of them: `clients` lists that pod's clients, and a release
  there releases the client on that pod alone; name the pod to ask
  another. `keepLevels` is for one pod.
- **What the pod asks for.** 50m of CPU and 64 MiB, and no limit: an idle
  `serve` holds about 16 MiB, and a pod killed for its memory takes the
  site with it. Set `resources` to what your site needs.
- **Caches.** Nothing between baitwire and the visitor may keep a trap's
  answer: it holds one client's fake secrets
  ([shared caches](reference/clients.md#shared-caches)). An ingress controller
  caches only where it is told to; a CDN in front caches some file types
  by itself. To see it, read one trap from two addresses: the secrets
  must differ.

### The admin listener in a pod

The admin listener has no password and listens on loopback. In the chart's
pod that loopback is baitwire's alone, and the way in is `kubectl exec` or
`kubectl port-forward`: whoever may do either in the namespace may list
the clients and release one. In a sidecar the loopback is the app's too:
whatever can make the app send a request of its choosing, or runs in its
container, could do the same. So the sidecar example gives `--admin` a
[socket file](reference/admin.md) instead, in a volume that
only baitwire's container mounts. The app shares the pod's network, not
that folder:

```sh
kubectl exec deploy/shop -c baitwire -- /baitwire clients --admin unix:/run/baitwire/admin/admin.sock
```

The checks ask `baitwire health` there as the chart's do. What is still
missing in a sidecar is the metrics: a scraper reads an address, not a
socket. Take the chart where you need them.

The volume is an `emptyDir` in memory, and that is more than a saving.
Kubernetes makes every `emptyDir` for all users to write to, and `serve`
keeps no socket in such a folder: it makes one of its own inside, `admin`,
for its user and group. It does that only where nobody else could move the
new folder aside, which takes the sticky bit that `/tmp` has. The volume in
memory has it and the one on disk does not: there `serve` ends at start
and says so. If your cluster gives the volume in memory without the bit
either, have a container that starts first make the folder, as `serve`'s
user (`mkdir -m 0750`, from an image that has one: baitwire's has only
`baitwire`), and mount that folder alone with `subPath`.

What keeps the app out is the mount, not the folder's mode: the pod's
`fsGroup` is a group of every container's processes, the app's too, and
the socket is open to `serve`'s group. So mount the volume in baitwire's
container alone, and do not set `shareProcessNamespace`, with which one
container reaches another's files under `/proc`.

### What was tried

On one node of kind (Kubernetes 1.37), with Traefik 3.8 as the ingress
controller and a static site behind nginx as the app:

| Check | The chart | The sidecar example |
|---|---|---|
| `check --served` through the ingress | passed, 7 traps; also through a Gateway route | passed, 7 traps |
| An alert's `client` | the visitor's address, a different one for each of two visitors | the visitor's address |
| A visitor's own `X-Forwarded-For` | the four cases in the table above | changed nothing |
| No `trustedProxies` | every alert named the controller's pod | not tried |
| A pod of another namespace asks baitwire with a header of its own | without the policy it passed for 203.0.113.77; with it, no connection | no connection, to either port |
| The app asked around baitwire | 200 without the app's policy, no connection with it | no connection |
| The pod replaced under 20 requests a second | none of 2,019 failed in four replacements; one of about 365 in each of two without the wait | none of 1,000 failed in two replacements |
| Two pods | one address's requests went to both in turn behind the Ingress, and to one with `hrw`; a confirmed client was listed on one pod only | not tried |
| `keepLevels` | a confirmed client was still confirmed after a restart; the claim stayed when the value was turned off | not in the example |
| The metrics | read through `kubectl port-forward` | none: the admin listener is a socket |
| `health` and `clients` | in the pod, at `127.0.0.1:9091` | in baitwire's container, at the socket: a client listed and released; nothing of it in the app's container, no admin port on the loopback |
| `serve`'s container stopped, then killed | not tried | a new one took the folder and the socket that were left, both times |
| The socket's volume on disk | no socket | `serve` ended at start: others can write to the folder above the socket's |

Not tried: a cloud load balancer, another ingress controller or network
plugin, a controller on the node's network, a volume that does not take
the pod's group, and more than one node. The trial loaded an image built
from this repository; an image from a registry was tried since, with kind
pulling the released `ghcr.io/dogukank/baitwire:v0.1.0`. The socket's folder
made beforehand by another container, for a volume without the sticky bit,
was tried once with a build before `serve` made the folder itself.

## Behind nginx

nginx ends TLS and passes every request to baitwire, uncached:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off; # a held trap streams, as the app's would
}
```

Run baitwire with `--trusted-proxies 127.0.0.1` (or nginx's address).
nginx must set `X-Forwarded-Host` and `X-Forwarded-Proto` itself, as here,
or a client's own reach the app. Keep `proxy_cache` off for these
locations. If the app compresses its answers, compress here with `gzip on`
instead, so traps and app answers come compressed alike: baitwire copies
the app's gzip, but [not all of it](limits.md#what-can-give-a-trap-away). With a CDN in
front of nginx, see [below](#behind-cloudflare-or-another-cdn).

**So that the site stays up when baitwire does not,** name the app as a
backup, and a request that finds no baitwire to connect to goes there:

```nginx
upstream through {
    server 127.0.0.1:8080 max_fails=0; # baitwire, and no count against it
    server 127.0.0.1:3000 backup;      # the app itself
}
# and in the location:
#     proxy_pass http://through;
#     proxy_next_upstream error timeout;
#     proxy_next_upstream_timeout 2s; # only a request that failed at once
#     proxy_connect_timeout 250ms;
```

Keep `max_fails=0`. With a count, nginx takes baitwire out of the path for
every client after one request that failed, and a client can cause one: a
trap that holds its answer longer than nginx waits did, when tried.

Meanwhile there are no traps, no alerts and no blocks, and nothing tells you
so by itself: [the recipe](../deploy/compose/README.md#when-baitwire-stops)
says what is lost, how to learn of it, and what was tried.

## Behind Caddy

```caddyfile
shop.example {
    reverse_proxy 127.0.0.1:8080
}
```

Caddy sets `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto` to
what it saw, and drops a client's own unless you trust that client. Run
baitwire with `--trusted-proxies 127.0.0.1`. With a CDN in front of Caddy,
see below.

So that the site stays up when baitwire does not, send a request that found
no baitwire to connect to on to the app, with the same
[losses](../deploy/compose/README.md#when-baitwire-stops) as under nginx:

```caddyfile
shop.example {
    reverse_proxy 127.0.0.1:8080 {
        transport http {
            dial_timeout 250ms
        }
    }
    handle_errors 502 504 {
        # "dial tcp" starts the error of a connection that was not made
        @gone expression `{err.message}.startsWith("dial tcp")`
        reverse_proxy @gone 127.0.0.1:3000
    }
}
```

Tried with Caddy 2.11. Here, where every request goes through baitwire, do
not name the app as a second upstream with `fail_duration` instead: Caddy
then counts every failed request against baitwire, an upload that a client
broke off too, and leaves baitwire out of the path for every client
meanwhile. [Sensor mode](#sensor-mode-only-the-trap-paths) is the
exception: there `baitwire edge --for caddy --app` writes exactly that
second upstream, because only the trap paths go to `serve`. A failed request
then costs a few seconds in which those paths, and not the whole site, reach
the app instead of `serve`, for every client, and no trap alerts.

## Behind Cloudflare, or another CDN

The server the CDN connects to must find the client's address, and must
believe the CDN alone. As written above, nginx and Caddy pass on the CDN's
address instead, and every visitor is one client. Cloudflare's ranges are at
<https://www.cloudflare.com/ips/>; they change, so keep the list current.

- **nginx:** let it read the client from Cloudflare's header, and leave the
  `location` block as it is. baitwire still trusts only nginx:

  ```nginx
  # in http or server, one set_real_ip_from for each of Cloudflare's ranges
  set_real_ip_from 173.245.48.0/20;
  real_ip_header CF-Connecting-IP;
  ```

- **Caddy:** the same, and the site's own name for the app, since Caddy
  passes on what a proxy it trusts sent:

  ```caddyfile
  {
      servers {
          trusted_proxies static 173.245.48.0/20 # and the other ranges
          client_ip_headers CF-Connecting-IP
      }
  }
  shop.example {
      reverse_proxy 127.0.0.1:8080 {
          header_up X-Forwarded-For {client_ip}
          header_up X-Forwarded-Host {host}
      }
  }
  ```

- **Let no one else be Cloudflare.** Its ranges are shared by all its
  customers, so a connection from one does not prove that the request came
  through your site: anyone's Worker can connect to your server from there
  with a `CF-Connecting-IP` of its own making, and so get one of your
  visitors blocked. Have nginx or Caddy ask for a client certificate of
  yours ([authenticated origin pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/),
  for your zone or host name, not the global one), or connect through a
  [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/)
  and close the server's ports. See
  [Trust visitor IP headers](https://developers.cloudflare.com/fundamentals/reference/http-headers/#trust-visitor-ip-headers).
- **Never give `--trusted-proxies` the CDN's ranges.** For the same reason,
  a sender inside them can write any client's address before its own. Keep
  nginx or Caddy between, as above, or have the edge send
  [a secret](#an-edge-with-no-address-of-its-own-the-edge-secret).
- **Cache:** Cloudflare caches some file types by default, `.gz`, `.zip`
  and `.js` among them, whatever the path. Add a cache rule that bypasses
  the cache for every trap path, which `jq -r '.decoys[].path' baitwire-plan.json`
  lists, or for the whole site if you cache nothing of the app.
- **Its own firewall** may answer some trap paths before baitwire sees
  them. Run `check` with `--served https://shop.example`, the public
  address, to see what clients get.

## Sensor mode: only the trap paths

Where you will not put a proxy in front of every request, the edge you
already have can send baitwire the trap paths and nothing else:

```mermaid
flowchart LR
    accTitle: Sensor mode
    accDescr: A client reaches the edge, such as nginx, Caddy, a Worker, a Next.js proxy or an ingress controller. The edge sends a trap path to baitwire, which passes requests on to your app, and every other request straight to your app.
    C([client]) --> E["edge<br/><i>nginx, Caddy, a Worker,<br/>Next.js, an ingress controller</i>"]
    E -- a trap path --> B[baitwire]
    B --> A([your app])
    E -- every other request --> A
    class B hot
```

> [!IMPORTANT]
> No request of a visitor passes through baitwire. You give up most of what
> confirms a client, so read this first.

**What this mode does not tell you:**

- **A fake secret used against the app.** `serve` reads a secret only in a
  request that reaches it, and those are the trap paths. A key from the
  trap `.env` that is sent to your login, your API or your database is not
  seen. [A tap](#a-tap-copies-of-the-other-requests) closes this for the
  login and the API, with copies of the other requests. Without one, what
  still confirms a client is a secret sent to a trap path: the
  fake key opens the trap behind the lock, and that request comes through
  `serve`. When tried, the key sent to a page of the app raised nothing,
  and the same key at the locked trap confirmed the client.
- **Nobody is blocked.** `serve` refuses `--policy block` and
  `--block-suspects` with `--sensor`: a client's requests for the app do
  not come its way. Block at the edge, by the address an alert names, if
  you must. Nor is there a count of what blocking would have refused:
  `clients` and `report` leave it out.
- **What else the client did.** Without [a tap](#a-tap-copies-of-the-other-requests),
  the access log holds its requests for the trap paths and no other, and so does [`report`](reference/commands.md#report). The
  rest is in the edge's own log, under the same address. Each line of the
  access log and each alert has `"sensor":true`. `report` then says that
  the logs are not all the client asked, and a message about a confirmed
  client does not say how many requests the app answered it.

What stays as it is: the traps and their fake secrets, the alerts and the
webhook, `watch`, `clients`, and how a trap is made to look like the app.
For that last, `serve` still asks the app one made-up path beside each trap
that is read, so it needs the app itself as its `--upstream`.

**Set it up:**

1. Run `serve` with `--sensor`, the edge's address in `--trusted-proxies`,
   and the app as `--upstream`. An edge on a shared platform has no address of
   its own and [sends a secret](#an-edge-with-no-address-of-its-own-the-edge-secret):

   ```sh
   baitwire serve --sensor --trusted-proxies 127.0.0.1 --upstream http://127.0.0.1:3000 \
     --plan baitwire-plan.json --secret-file baitwire-secret --alert-log alerts.jsonl
   ```

2. Have [`baitwire edge`](reference/commands.md#edge) write the edge's piece, and
   include it:

   ```sh
   baitwire edge --for nginx --app 127.0.0.1:3000 > /etc/nginx/baitwire.conf
   # in the server block:   include /etc/nginx/baitwire.conf;
   baitwire edge --for caddy --app 127.0.0.1:3000 > /etc/caddy/baitwire.caddy
   # first in the site block:   import /etc/caddy/baitwire.caddy
   ```

   In Caddy the import goes before any `handle` block of your own: of
   several that match, Caddy runs the first, and a `handle /api/*` above
   it would keep a trap under `/api/`. The piece matches the request as
   the client sent it, so a `try_files` or a `rewrite` of the site's does
   not take a trap's request elsewhere first: tried with a single-page
   app's `try_files {path} /index.html`. In nginx a `location` you already
   have for one of the paths, as `location = /robots.txt`, is a duplicate
   and nginx will not load: take yours out. A name in `--to` or `--app`
   must resolve when nginx loads, or it will not start; an address always
   does.

3. Check through the edge, at the address clients use:

   ```sh
   baitwire check --plan baitwire-plan.json --upstream http://127.0.0.1:3000 --served https://shop.example
   ```

   It ends with 1 when a trap's path is not routed, as after a change of
   the plan, and when the edge sets a trap's answer apart from the app's:
   a header that your own `location /` adds does not go on the trap
   locations, nor does compression set there.

4. Read a trap from outside and look at the alert. Its client must be your
   address, not the edge's.

**The upstream is the app, never the edge.** (Only [a Next.js app](#a-nextjs-app-as-the-edge)
is both, and `serve` passes no request on to it.) `serve` asks its upstream for
`robots.txt`, and passes on a trap's path that is spelled another way. An
edge that is named as the upstream sends both straight back, and the
request would go round between the two until one of them is out of
connections. So a sensor puts a header on what it passes on, `X-Loop-Check`
with a value of its own, which the app sees and no client does. At start
`serve` asks its upstream for each trap path with it, which the app's log
shows as so many not-found answers, and ends with a message if one comes
back. A request that comes back later is answered 508 and logged: from an
edge that routes the paths only for the `Host` of your site, or one whose
piece was added after `serve` started. If the upstream gave no answer at
start, `serve` says that it could not ask. A site whose files
the edge serves itself needs a port for `serve` to ask: a `server` block
on loopback with the same `root` and without the include, named with
`--upstream` and with `edge`'s `--app`, and the public address with
`--public-url`. Tried so with nginx.

**While baitwire is away,** with `--app` the trap paths go to the app: its
own `robots.txt`, without the lines the plan adds, and its not-found answer
where a trap was. Only a request for which no connection to `serve` was
made goes there: at once where the connection is refused, after 250 ms
where the address does not answer. Caddy then keeps to the app for five
seconds before it asks `serve` again. Where `serve` was reached and gave no
answer in time, as a held trap may behind nginx's `proxy_read_timeout`, the
client gets nginx's own 504 and the app is not asked. Without `--app` the
paths answer 502 meanwhile, `robots.txt` among them, and a crawler may take
a `robots.txt` that fails for "keep out". Nothing alerts in that time, and nothing tells you so by itself:
watch [`baitwire health`](#health-and-metrics).

**A trap's path spelled another way** (`//.env`, `/%2eenv`, `/.ENV`) may
reach `serve` or the app, as the edge reads it: nginx matches the path
decoded, the Caddy piece and the Worker to the letter. Both give the app's
not-found answer: of seven spellings tried through nginx and Caddy, each
got the status the app gives it. For a trap whose path ends in a slash the
nginx piece routes the path without it too, which nginx would otherwise
answer with a redirect of its own.

Tried with nginx 1.31 and Caddy 2.11 in front of a static site: `check
--served` through each edge, a visit that reads a trap and opens the lock,
`serve` stopped and started, a trap held past nginx's read timeout, a
route taken out, Caddy as a single-page app's server, and `serve` started
with the edge as its upstream, also one that routes by `Host`. With a CDN in front of the edge, the edge must
find the client's address [as above](#behind-cloudflare-or-another-cdn).

### A tap: copies of the other requests

With `--tap`, `serve` listens on a second address for copies of the
requests the edge sends straight to the app. The app still gets and answers
each request itself.

**What it adds:**

- **A fake secret used against the app confirms its client,** in a header,
  the query, a cookie, the path or the first MiB of the body, within
  [`--search-budget`](reference/commands.md#what-searching-costs). The
  alert has `"tap":true`.
- **The client's other requests are in the access log,** with `"tap":true`
  and the status `0`. [`report`](reference/commands.md#report) lists them as
  `answer not seen`, and [`clients`](reference/commands.md#clients) counts
  them apart.

**What it still cannot do:** block, since the app has the request before
`serve` has read the copy; tell what the app answered; or see a request the
edge makes no copy of.

**The copies hold passwords and cookies,** and the tap takes them as plain
HTTP: keep them on one machine or a private network. Only addresses in
`--trusted-proxies` may send them, whatever `--edge-secret` says. Any other gets a 403 and is counted in
`baitwire_tap_copies_total{result="refused"}`.

**With nginx,** add `--tap` to both commands:

```sh
baitwire serve --sensor --tap 127.0.0.1:8091 --trusted-proxies 127.0.0.1 --upstream http://127.0.0.1:3000 \
  --plan baitwire-plan.json --secret-file baitwire-secret --alert-log alerts.jsonl --access-log access.jsonl
baitwire edge --for nginx --app 127.0.0.1:3000 --tap 127.0.0.1:8091 > /etc/nginx/baitwire.conf
```

The piece sets nginx's
[`mirror`](https://nginx.org/en/docs/http/ngx_http_mirror_module.html) for
the `server` block and turns it off for the trap paths. To check it, read a
trap from outside, send its fake key to a page of the app, and look for the
alert.

- `--tap` takes an address, not a name: nginx would need a `resolver`.
- A `location` with a `mirror` of its own needs `mirror baitwire.tap;` too.
- A request nginx answers with `return`, or refuses by a login or an address
  rule, is not copied.
- The piece turns `proxy_cache` off for the copies and the trap paths: a
  cached trap answer would hand one client's fake secrets to the next.

> [!WARNING]
> A `rewrite` in the `server` block, outside any `location`, also runs on
> the copy, whose path is `baitwire.tap`, with no slash before it. One that
> takes every path sends the copy to the app as a second request, body and
> all, and the tap sees nothing:
>
> ```nginx
> if (!-e $request_filename) { rewrite ^(.*)$ /index.php?q=$1 last; }   # takes the copy too
> if (!-e $request_filename) { rewrite ^(/.*)$ /index.php?q=$1 last; }  # paths alone
> ```
>
> Write the pattern with the slash, `^(/.*)$` or `^/`.

**What it costs in nginx:**

- **A request's body is read whole before the app gets any of it,** and
  `proxy_request_buffering off` has no effect. For a path that streams
  uploads, write `mirror off;` in its `location`: its requests are then not
  seen.
- **A slow tap holds up the next request on the same keepalive connection,**
  not the answer before it. The piece gives up after 250 ms without a
  connection and after 1 s without an answer.
- **Each copy is one more request for nginx to send.** While `serve` is away,
  nginx logs an error for each.

Median times with nginx 1.30, a small Flask app and one keepalive connection:

| Request | Without | With |
|---|---|---|
| A file nginx serves | 0.63 ms | 0.74 ms |
| A page of the app | 2.28 ms | 2.14 ms |
| A login POST | 2.56 ms | 2.66 ms |
| A 1 MB POST | 5.71 ms | 8.61 ms |

With `serve` stopped, pages were not slowed. With `serve` frozen, each
further request on a connection waited 1 s.

**Other edges:**

| Edge | `edge --tap` |
|---|---|
| HTTPRoute | Writes a `RequestMirror` filter in the piece's head, to add to each rule of the app's own route. The controller must support it. `--trusted-proxies` must hold the Gateway pods' own addresses: Envoy adds its own to `X-Forwarded-For` of a copy, and else passes for the client |
| Caddy | Refused: no mirror directive without a plugin |
| Worker, Next.js, Ingress, Helm chart | Refused: not supported yet |

A mirror you set up yourself, as with ingress-nginx or Traefik, must keep
the method, path, query, headers and body, put the client's address in
`X-Forwarded-For`, and send from a trusted address. A copy of a trap path is
passed over. Neither controller was tried.

**What a copy looks like in the logs.** Go's server refuses some requests
that an edge passes on, so the tap mends a copy's head before Go reads it.
An alert and the access log show it mended:

- In the target, `#`, a `%` that begins no escape, a space and a control
  character are written as escapes.
- In the `Host`, so is every byte Go does not take there: `shop"example` is
  `shop%22example`. A copy with no `Host` has none in its alert, and a second
  `Host` is read as `X-Host`.
- An `Expect` other than `100-continue` is read as `X-Expect`, and a
  `Trailer` as `X-Trailer`.
- In other headers, a control character is a space, and a byte that no
  header's name may have is `_`.

Envoy may add `-shadow` to the host of a copy, by its version and settings:
`shop.example-shadow` in an alert is then `shop.example`.

**What the tap may still miss** is a request whose method or protocol version
Go does not know, whose lengths contradict each other, whose target is a
whole URL with a host Go cannot parse, or whose head is over 1 MiB, if your
edge passes one on. These count in
`baitwire_tap_copies_total{result="unreadable"}`: look at the edge's log when
it rises.

Tried with nginx 1.24 and 1.30, and with Envoy Gateway 1.10 outside a cluster, with
its `Backend` objects in place of Services.

### On Kubernetes: the ingress controller as the edge

In a cluster the edge is the ingress controller or the Gateway you already
have. The app's own Ingress or route stays as it is, and a second one
beside it names the trap paths alone, each as an exact path (or as a prefix, for the
folder of an export endpoint with a value in its path: [what that
asks of you](reference/commands.md#edge), and for a service that answers a
whole folder), with
baitwire's Service behind them:

```text
client ─▶ controller ─┬─ the trap paths (a second Ingress or route) ─▶ baitwire ─▶ app
                      └─ the app's own Ingress or route ──────────────▶ app
```

**With the chart.** It cannot read the plan, so `edge` writes the paths as
values, and the chart does the rest: `serve` runs with `--sensor`, and its
Ingress or its HTTPRoute has those paths and no other.

```sh
baitwire edge --plan baitwire-plan.json --for helm > sensor-values.yaml
helm upgrade --install baitwire deploy/helm/baitwire -f values.yaml -f sensor-values.yaml
```

`values.yaml` is what [the chart](#on-kubernetes) takes in any case:
`upstream` (the app's Service), `trustedProxies`, `networkPolicy.from`, and
`ingress` or `httpRoute` with the class, host and certificate that the
app's own has. In this mode the chart refuses what `serve` would: `policy:
block`, `blockSuspects`, and an empty `trustedProxies`. It also refuses a
route with no `hostnames`, and paths that are not written as paths.

**With an Ingress or a route of your own.** Where the cluster's objects are
written by hand, or the chart runs without its Ingress
(`ingress.enabled=false`, `sensor.enabled=true`), `edge` writes the object:

```sh
baitwire edge --for ingress --to baitwire:80 --host shop.example --class traefik --tls shop-tls | kubectl apply -f -
baitwire edge --for httproute --to baitwire:80 --host shop.example --gateway gateways/web | kubectl apply -f -
```

`--to` is baitwire's Service and port. Apply it in that Service's
namespace. Give `--host`, `--class` and `--tls` what the app's own Ingress
or route has. `--host` is needed: rules with no name are for every site
the controller serves. With Traefik they would take these paths from each
of them, and on a Gateway that keeps to the API they would lose to the
route that names the site.

Then check through the controller, as with any edge:

```sh
kubectl port-forward svc/shop 3000:3000 &     # the app, for check to compare with
baitwire check --plan baitwire-plan.json --upstream http://127.0.0.1:3000 --served https://shop.example
```

What to know on a cluster:

- **Traefik puts the longer rule first, not the exact one.** Its rule for
  the site's `/` is longer than its rule for an exact `/.env`, so without
  help the short trap paths went to the app, and `check --served` said so.
  The Ingress that `edge` and the chart write has
  `traefik.ingress.kubernetes.io/router.priority: "100000"`, which no other
  controller reads. If the app's own Ingress sets a priority above that,
  raise this one's: an annotation of your own in the chart's
  `ingress.annotations` wins. Through Traefik's Gateway the exact matches
  came first with nothing added. The Gateway API has it so where both
  routes name the site alike; a route with a longer name for the site
  comes before both, so give the trap route the name the app's has.
- **An annotation for the whole site,** as a redirect to HTTPS or a limit
  on the request's size, is on the app's Ingress and not on the second
  one. Copy what applies, or a trap answers where a page redirects.
- **While baitwire has no ready pod, the trap paths fail** and the rest of
  the site does not: Traefik answered them `503`, `robots.txt` among them.
  There is no `--app` here to fall back to, and a crawler may take a
  `robots.txt` that fails for "keep out". So run two pods
  (`replicaCount: 2`); each keeps its own levels, as
  [Restarts and several instances](#restarts-and-several-instances) says.
  With one pod, replacing it under 20 requests a second lost one request
  of 200 once and none of 240 in three more runs; with two pods, none of
  240.
- **The app must let the controller in.** The policy on the app's pods in
  [the Kubernetes section](#on-kubernetes) lets in baitwire alone, which is
  right when the whole site passes through baitwire and wrong here: with
  it, the site's pages got no answer and the traps still did. Add the
  controller's namespace to its `from`.
- **The path as the controller reads it.** Traefik cleans a path before it
  matches: `//.env`, `/./.env`, `/x/../.env` and `/%2eenv` reached the trap,
  as `//about.html` reached the app's page. `/.ENV` and `/.env/` stayed
  with the app. Another controller may read them another way: either way
  the app or `serve` gives the app's own not-found answer.
- **A route holds 128 exact matches,** sixteen rules of eight, in every
  version of the Gateway API. `edge` and the chart stop above that and say
  so: write a second route for the rest. An Ingress has no such limit.
- **What was not tried, and is read from the controllers' own rules.**
  ingress-nginx, as it is set by default, takes only letters, digits and
  `. _ - /` in an exact path, and refuses the whole Ingress for one path
  with another character, as `/config.php~`: look at the plan's paths
  before you apply it there. And a controller that makes a load
  balancer for each Ingress, as the cloud ones do unless told to share
  one, gives the second Ingress an address of its own, where no visitor
  goes: there the trap paths belong in the app's own Ingress.
- **Make it again when the plan changes,** the values or the object: a trap
  whose path is not routed is never served.

Tried on one node of kind (Kubernetes 1.37) with Traefik 3.8 and the
Gateway API 1.7, a static site behind nginx as the app: the chart's
Ingress, the Ingress `edge` writes beside a chart without one, the route
`edge` writes, and the chart's route, also one of ten paths in two rules.
With each of the four the trap paths and `robots.txt` came from baitwire,
the site's pages from the app, and `check --served` passed. Behind the
chart's Ingress an alert named the visitor's address, a different one for
each of two visitors, whatever `X-Forwarded-For` they sent; a fake key
sent to a page of the app raised nothing, and the same key at the locked
trap confirmed the client; and a pod of another namespace that asked
baitwire's Service got no connection. Not tried: another ingress
controller, an Ingress with a certificate (`--tls`), a cloud load
balancer.

### An edge with no address of its own: the edge secret

`--trusted-proxies` knows an edge by its address. A Worker and an app on
Vercel have none of their own: the addresses they send from are shared by
every customer. Give such an edge a secret instead:

```sh
(umask 077; openssl rand -hex 32 > baitwire-edge-secret)
baitwire serve --sensor --edge-secret baitwire-edge-secret --upstream https://shop.example \
  --plan baitwire-plan.json --secret-file baitwire-secret --alert-log alerts.jsonl
```

- **With the secret** in the header `X-Baitwire-Edge`, a request came through
  your edge, whatever address it came from. Its `X-Forwarded-For` names the
  client, and its `X-Forwarded-Host` is the `Host` the app is asked for.
- **Without it, or with a wrong one,** a request is named by the address it
  came from, and a made-up `X-Forwarded-For` gains nothing. It still gets the
  trap, as any client does. With `--sensor` it gets nothing else: any other
  path answers as the app answers one it does not have, and the app is not
  asked. Only the edge is meant to reach `serve`, so close its port to everyone
  else where your edge has addresses to allow.
- **Either is enough.** With `--trusted-proxies` as well, a request from an
  address there is believed without the secret. So where the secret has to
  hold, leave out any address that others can send through, `127.0.0.1`
  behind a tunnel or a web server among them.
- **The secret goes no further than `serve`.** It takes the header off before
  anything is searched, logged or sent to the app. It must not be the
  deployment secret, and `serve` refuses to start if it is.
- **An app that shows the headers it got** in a page's body shows the mark that
  `serve` puts on what it sends the app, `X-Loop-Check`; `serve` takes it out of
  headers. It is good for that method and path, for ten seconds. Sent to a
  Next.js app's `/robots.txt` it gets the file without the plan's lines, and
  who compares the two sees which paths the plan names. That needs an app that
  writes request headers into its `robots.txt`.
- **Send it over HTTPS only.** Whoever reads it can name any client.

To rotate it, start `serve` with the new file as `--edge-secret` and the old
one as `--previous-edge-secret`, give the edge the new one, then start `serve`
without the old. If the old one has leaked, leave `--previous-edge-secret`
out. `SIGHUP` does not read either again.

**What takes TLS off in front of `serve`** must leave `X-Forwarded-For` and
`X-Forwarded-Host` as the edge wrote them. `serve` does it itself with
`--tls-cert` and `--tls-key`. nginx passes them on if you set neither. Caddy
replaces both, so give them back:

```nginx
server {
    listen 443 ssl;
    server_name traps.shop.example;
    # ssl_certificate and ssl_certificate_key, as you have them
    # What the app takes, this must take: only the trap paths come through here.
    client_max_body_size 0;
    large_client_header_buffers 4 32k;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_read_timeout 300s; # as long as a trap may be held
    }
}
```

```caddyfile
traps.shop.example {
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-For {header.X-Forwarded-For}
        header_up X-Forwarded-Host {header.X-Forwarded-Host}
    }
}
```

Both were tried, with nginx 1.30 and Caddy 2.11. A CDN in front of the trap
host adds the address that connected to it, by
[Cloudflare's documentation](https://developers.cloudflare.com/fundamentals/reference/http-headers/),
and the alert then names that one: point the trap host straight at the server.

nginx and Caddy can send the secret too: `baitwire edge --edge-secret FILE`
writes it into the piece, which must then be mode 0600. On one machine
`--trusted-proxies 127.0.0.1` does the same with no secret to keep.

### A Cloudflare Worker as the edge

```sh
baitwire edge --for worker --to https://traps.shop.example > worker.js
wrangler secret put BAITWIRE_EDGE_SECRET < baitwire-edge-secret
```

The Worker goes on the route `shop.example/*`. It sends a request for a
trap path to `serve` at the address `--to` names, with the client's address
in `X-Forwarded-For` and [the edge secret](#an-edge-with-no-address-of-its-own-the-edge-secret)
from its binding `BAITWIRE_EDGE_SECRET`, and every other request to your
origin. When `serve` cannot be reached, the path goes to the origin too: when
Cloudflare answers 521 to 523 or 530 in its place, and for a `GET` or `HEAD`
also when the request fails or the answer is 502 or 520. Those may come after
`serve` had the request, so any other method is not sent twice.
A Worker on that route runs for every request of the site, and Cloudflare
counts each.

**Run `serve` with `--edge-secret` and without `--trusted-proxies`.** Another
customer's Worker can ask your trap host too, with an `X-Forwarded-For` of its
own making. Without the secret it is now named by the address it came from,
so it cannot raise an alert on one it chooses. With `--trusted-proxies
127.0.0.1` behind a tunnel it still could: a Worker made before this needs the
binding, and `serve` the change of flags.

**The routing was tried in `workerd` on one machine (wrangler 4), and not on
Cloudflare,** before the Worker sent the secret. There, the plan's paths
reached `serve` and no other request did, `check --served` passed through the
Worker, the locked trap confirmed a client, and with `serve` stopped the paths
went to the origin. The secret was tried only under Node, where the tests run
the Worker with a fetch that stands in for Cloudflare's. Two things only
Cloudflare itself can show, so settle them before you rely on it:

- **Whose address an alert names.** Cloudflare's documentation does not say
  what `X-Forwarded-For` a Worker's own request carries when it arrives.
  Read a trap from outside: the alert must name your address. If it names
  one of Cloudflare's, take Cloudflare's proxy off the trap host, so that its
  name leads straight to your server.
- **Which host the app is asked for.** With the secret, `serve` asks the app
  for the site's own, from `X-Forwarded-Host`. An app that checks the host
  refuses any other, and `check --served https://shop.example` then fails.

Add the cache rule for the trap paths [as above](#behind-cloudflare-or-another-cdn).

### A Next.js app as the edge

For an app on Next.js 16, on Vercel or under `next start`. Next.js runs a file
named [`proxy.ts`](https://nextjs.org/docs/app/api-reference/file-conventions/proxy)
(`middleware.ts` before version 16) in front of the app, for the paths its
`matcher` lists. `edge` writes one that sends the trap paths to `serve`:

```sh
baitwire edge --for nextjs --to https://traps.shop.example --client-ip vercel > proxy.ts
```

That is for an app on Vercel. [`--client-ip`](#the-clients-address) has no
default, since `serve` believes the address it gives.

1. Save it beside the folder `app` or `pages`, so in `src` where that is.
2. Set `BAITWIRE_EDGE_SECRET` in the app's environment to
   [the edge secret](#an-edge-with-no-address-of-its-own-the-edge-secret). On
   Vercel: `vercel env add BAITWIRE_EDGE_SECRET production < baitwire-edge-secret`.
   Without it every request is the app's.
3. If the file's head says so, add its lines to `next.config`. A trap such as
   `/.git/` ends in a slash, which Next.js takes off with a redirect before
   `proxy.ts` runs, whatever its `matcher`. The lines keep that redirect for
   every other path, but one with a part that begins with an encoded slash or
   backslash, which gets the app's not-found answer.
4. Run `serve` with `--sensor` and `--edge-secret`, on a machine of yours the
   app can reach over HTTPS. Its `--upstream` is the app's public address.
   Without `--sensor` the traps are off here: `serve` answers 508 to what comes
   from this edge, the app answers the client, nobody is alerted on, and the log
   warns once a minute.
   `serve` passes no client's request on to it, and asks it only a few questions
   of its own, with a mark by which `proxy.ts` leaves them to the app. The mark
   counts for ten seconds, so the clocks of both machines must agree to that.
   Any number of instances of `serve` may share the secret.
5. Check it. `--upstream` must be the app without the traps, as a build of it
   on your machine with `BAITWIRE_EDGE_SECRET` not set:

   ```sh
   baitwire check --plan baitwire-plan.json --upstream http://127.0.0.1:3000 --served https://shop.example
   ```

**The app has a `proxy.ts` or `middleware.ts` already?** Next.js takes one
file. Copy everything but `proxy` and `config` into yours, add the trap paths
to its `matcher` if it has one, and begin its function with:

```ts
const trap = await baitwire(request);
if (trap) return trap;
```

**What it does:**

- **A request for a trap's path** goes to `serve` with its method, headers and
  body. `serve` answers it, with status, headers and body, or gives it back, and
  then the app answers the client's own request, once. A `POST` or `PUT` to a
  trap's path so is searched for fake secrets and still the app's.
- **For `robots.txt`** `serve` asks the app for its own, with a `GET` that has
  nothing of the client's in it, and adds the plan's lines. It asks beside a
  trap too. All of these come from `serve`'s address: where the app or what is
  in front limits it, `serve` uses its last copy of the file, and traps answer
  as learned at start. Let its address past such limits all the same. A cookie
  the app sets on these answers is `serve`'s, and no client gets it.
- **While `serve` is away,** the path is the app's: when no connection is made,
  when the answer has not begun after 10 seconds, or when what takes TLS off in
  front of `serve` answers 413, 431, 502, 503 or 504 in its place, or `serve`
  itself 508, where it runs without `--sensor`.
- **A trap with [`seconds`](traps.md)** has that much longer to answer, and gets
  a 504 when that is over: the app's answer would tell the trap. A web server in
  front of `serve` must wait as long, as with nginx's `proxy_read_timeout 300s`.
- **Left out:** `Accept-Encoding`, since `fetch` would unpack a compressed
  answer, and Vercel's own `x-vercel-*` headers, which are for the app alone.
  Redirects are not followed.
- **In the logs:** a request given back has `"deferred":true` and the status 0 in
  the [access log](reference/logs.md#access-log), since `serve` does not see the
  app's answer.
- **Every other path** does not run it, but for the forms Next.js adds to each
  entry of a `matcher`: `/.env.json` is left to the app, and `/.env.rsc` and
  `/_next/data/BUILD/.env.json` get the trap.

#### The client's address

The secret vouches for the address `proxy.ts` sends, so it must not be one the
client wrote. `edge --client-ip` says where to find it. Only one address is
sent, never the header as it came, and none where the source gives none:
`serve` then names the app's own address.

| `--client-ip` | Use it | What it sends |
|---|---|---|
| `vercel` | For an app deployed on Vercel, and nowhere else | `X-Forwarded-For`, and only where the environment has `VERCEL=1` and a `VERCEL_ENV` other than `development` |
| `last-xff` | Behind a proxy of yours that adds the client to `X-Forwarded-For` or sets it | The last address in it |
| `header:NAME` | Behind a proxy of yours that sets that header anew on every request | That header, if it is one address |
| `none` | Where clients reach `next start` directly, and anywhere else | Nothing |

- **On Vercel** a client cannot write it: by Vercel's documentation the
  platform [overwrites `X-Forwarded-For`](https://vercel.com/docs/headers/request-headers#x-forwarded-for)
  and does not pass on what was sent. The exception is its Trusted Proxy, an
  Enterprise option, under which Vercel does pass on an address that came from
  outside: use `vercel` with it only if nobody but your proxy can reach the
  deployment. The two variables are there when the project gives access to
  [system environment variables](https://vercel.com/docs/environment-variables/system-environment-variables).
- **Never `vercel` on a server of your own.** `vercel env pull` writes both
  variables to `.env.local`, and `next start` reads that file. The check of
  `VERCEL_ENV` catches what it writes for development, and not a file pulled
  with `--environment=preview` or `--environment=production`.
- **`next start` that clients reach directly cannot know the address.**
  Next.js hands on the header as the client wrote it. Choose `none`, or put a
  proxy in front, as [nginx above](#behind-nginx), and let clients reach the
  app through it alone.
- **With a second proxy in front of yours,** as a CDN, the last address is that
  one's: have yours [find the client](#behind-cloudflare-or-another-cdn) first.

**What can still tell a trap from a file of the app's:** `next start` sends the
answers of `proxy.ts` without a `Content-Length` and with their header names in
lower case over HTTP/1.1. A redirect's body is Next.js's own. A `POST` to a
trap's path with `.rsc` after it, or with the header `rsc: 1`, gets the app's
not-found page as HTML, where any other path gets it in the RSC format. And
where the app sets a cookie on every answer, a trap has none.

A trap also takes longer than a path the app does not have, by the way to
`serve` and its question to the app: on one machine 7.3 ms against 2.4 ms, and
with `serve` elsewhere a few round trips more. And a `GET` with `Upgrade:
websocket` on a trap's path hangs, as on a path the app does not have, where a
file of `public/` closes the connection at once. Refuse upgrades on the trap
paths in front of the app.

A request with the method `TRACE` gets a 500 on a trap's path and a 404 on any
other, since Next.js fails before `proxy.ts` runs. Refuse `TRACE` in front of
the app. A trap with `seconds` is held for 285 seconds at most, however many a
client asks for.

A body over 10 MB sent to a trap's path reaches the app cut to its first 10 MB:
Next.js does that wherever a `proxy.ts` runs, and `experimental.proxyClientMaxBodySize`
in `next.config` raises it. It matters only where such a path is a route of the
app's own for uploads.

**What does not work:** an app with a `basePath`, since Next.js then runs
`proxy.ts` below that path alone, and one exported as static files, which has
no `proxy.ts`. With `trailingSlash: true` Next.js redirects some traps'
paths first: `check --served` names them. [A tap](#a-tap-copies-of-the-other-requests)
is not available here.

**Tried** with Next.js 16.5 under `next start` on one machine, with the app as
`serve`'s own upstream: `check --served`; a visit that reads a trap and opens
the lock, named by the address a proxy in front added, with a made-up one
before it; no address sent where the app was reached directly, also with the variables
that `vercel env pull` writes; a `serve` that takes the connection and stays
silent; two instances of `serve` in turn; `PUT`s of 4 MB, one sent over 13
seconds and six at once, each at the app whole and once; 6,000 requests with odd
queries, each once at `serve` and none under its address; the redirect
with 13 paths that name another site; requests straight to `serve` with no
secret or a wrong one; a rotation; `serve` stopped; and a search of both logs
for the secret. **Not tried on Vercel.** There, look at three things first: the
alert must name your own address; `serve`'s requests must get past Deployment
Protection and the firewall; and `check --served` must pass.

## Logs

- **The alert log** is JSON lines, append only, mode 0600. Ship it with
  your log shipper (Vector, Fluent Bit, Promtail) and page on lines whose
  `level` is `confirmed` and whose `from` is not. An agent that expects
  traps often reads them and uses nothing, and then stays `suspect`, so send
  those lines where someone looks at them too:
  [When an alert comes](alerts.md) shows which matter. Or use `--webhook`:
  Slack, Discord, Telegram, ntfy or email, with `--webhook-level confirmed`
  for a message only when a client is confirmed and `--webhook-digest 24h`
  for one a day that counts the rest
  ([how](alerts.md#being-told-when-you-are-not-looking)). Give the address
  in a file, `--webhook @/path/to/file`: whoever has it can post there.
- **Rotating it:** baitwire keeps the file open, so rotate with
  logrotate's `copytruncate`, which empties the file in place; baitwire's
  next line goes at its new end. With `--keep-levels` the levels are read
  from this file: rotate it rarely, by size, and not just before a deploy
  ([why](reference/signals.md#levels-across-a-restart)).
- **The access log** goes to standard output unless `--access-log` names a
  file; rotate a file the same way.
- **To a SIEM:** `deploy/shipping` holds a Vector configuration that reads
  both logs and sends them to Elasticsearch or OpenSearch, the index
  template the store needs first, and what arrives there and what does not. Every line starts with its version, `v`, and the
  [reference](reference/logs.md#log-versions) says what may change under one
  number: build a parser on that.
- **To CrowdSec or Fail2Ban:** `deploy/crowdsec` and `deploy/fail2ban` hold
  what they need to read the alert log and ban a confirmed client
  ([how, and when CrowdSec alone is enough](integrations/crowdsec.md)).

## Health and metrics

No alerts for a week is what a proxy that works says, and one that stopped
forwarding its alerts. With `--admin`, `serve` tells which:

```sh
baitwire health        # ok, or what is wrong; status 0, 1 or 2
```

That asks at `127.0.0.1:9091`. Where the listener is elsewhere, name it as
`serve` does: `sudo baitwire health --admin unix:/run/baitwire/admin.sock`
for the systemd unit above.

It says whether the app takes a connection, whether the webhook took its
last message and whether the logs are written, and ends with 2 when `serve` gives no answer at all
([reference](reference/commands.md#health)). Have something run it, or fetch
`GET /health` on the admin listener, and tell you when it fails: a cron job,
your uptime monitor's agent on the host, or the container's own health
check.

- **Docker.** The image holds nothing but baitwire, so baitwire is the
  check. With `--alive` only a `serve` that does not answer is unhealthy: an
  app that is down is not mended by what Docker or an orchestrator does to
  baitwire's container.

  ```yaml
  healthcheck:
    test: [CMD, /baitwire, health, --alive, --admin, "127.0.0.1:9091"]
    interval: 30s
    timeout: 5s
    retries: 3
    start_period: 30s
  ```

  `docker run --health-cmd` runs its command through `/bin/sh`, which the
  image does not have, so give the check in the exec form, as Compose's
  `[CMD, ...]` above does.
  Docker marks the container `unhealthy` and does nothing more. Something
  must read that mark, or restart on it.
- **Prometheus.** `GET /metrics` on the admin listener has the counts:
  requests by who answered them, the app's answers by status class, alerts,
  confirmations, the webhook's deliveries and failures, and the time the
  proxy adds ([the list](reference/admin.md#metrics)). The listener is on
  loopback, so scrape it from the same machine, or from a container that
  shares baitwire's network.

  ```yaml
  scrape_configs:
    - job_name: baitwire
      static_configs:
        - targets: ["127.0.0.1:9091"]
  ```

A digest (`--webhook-digest 24h`) says the same from the other side: a
channel that got no digest today has a proxy that is down, or a webhook that
is. Once the webhook is mended, `baitwire webhook --test` sends a message at
once, and `--resend` the alerts it missed
([reference](reference/commands.md#webhook)).

## Restarts and several instances

- **Levels live in memory, and `--keep-levels` reads them back.** Without
  that flag every client is normal again after a restart. The fake secrets
  do not change, since they come from the secret, so a client that sends
  one it was given before the restart is confirmed again on that request;
  until then, a blocked client reaches the app. With `--keep-levels`,
  `serve` reads its alert log at start and gives each client the level it
  had, for what is left of its `--ttl`: a deploy lifts no block. It needs
  the alert log as a file that outlasts the restart (a volume, in a
  container). After the log is rotated, the levels from before are in the
  old file, so do not rotate just before a deploy. The
  [reference](reference/signals.md#levels-across-a-restart) says what does not
  come back.
- **Keep the secret across deploys**, and back it up. A new secret means
  that fake secrets already handed out are no longer recognised, unless
  `serve` is [given the old one too](reference/clients.md#rotating-it).
- **A new plan confirms fewer of the old values.** Each scan draws the forms of
  its fake secrets anew. With the same secret, one from the old plan that the new
  one does not make in that name and form is `foreign_secret`: it raises an alert
  and mostly makes a [suspect](reference/signals.md), and confirms nobody.
- **Several instances** behind one balancer share the plan, the secret and `--secret-period`,
  and each keeps its own levels. A client confirmed on one is normal on
  another until it reads a trap or sends a fake secret there. Keep a client
  on one instance (a balancer's session affinity by client address) so
  blocking holds.

## In CI: when the app moves

A plan is made once. Months later someone adds a download page at
`/backup/{file}`, and the trap at `/backup/config.json` answers in its
place. Two commands notice, and `deploy/ci` runs both:

- `baitwire scan --dir . --against PLAN` reads the source, with nothing
  running, and ends with status 1 when the app has a route where a trap
  is, or a page in a folder the plan's `robots.txt` entries name.
  [What it tells and what it cannot](reference/commands.md#when-the-app-moves).
- `baitwire check --plan PLAN --upstream URL --strict` asks a running copy
  of the app, such as a preview deploy, and finds what the source does not
  show. Without `--strict` too it ends with status 3 when it could judge no
  path at all.

```sh
sh deploy/ci/plan-check.sh baitwire-plan.json                              # the source alone
sh deploy/ci/plan-check.sh baitwire-plan.json https://pr-142.preview.example # and the preview
```

The script ends with 0 when the plan still fits, 1 on a conflict, 3 when
`check` could not judge (a preview behind a login: `BAITWIRE_LENIENT=1`
lets that pass) and 2 when a command could not run or `baitwire` is not
installed. Its header lists the settings it reads. The URL is the app's own: with baitwire in front,
`check` would be asking for the traps.

Two things to know before a build runs it, since the plan is private:

- **Both commands name trap paths in what they print.** Where the build's
  log is read by people who must not know them, as in a public
  repository, set `BAITWIRE_QUIET=1`: only each verdict is printed, and
  you run the command yourself to see what a conflict is about.
- **`check` asks the preview for every trap path**, so the app there
  learns them. Give the URL only for a deploy of code you trust, not for a
  preview of a stranger's pull request.

For GitHub Actions, `deploy/ci/github-actions.yml` is a workflow to copy
into the app's repository, on its default branch. It runs the first
command on each pull request, and the second when a preview deploy says
that it is ready. The plan is private configuration, so the workflow reads
it from a secret:

```sh
gzip -9 < baitwire-plan.json | base64 -w0 | gh secret set BAITWIRE_PLAN
```

Set the secret again when the plan changes, and set `BAITWIRE_VERSION` in
the file to the release you run.

**How the preview says it is ready.** With a `repository_dispatch` event:
Vercel sends `vercel.deployment.success` by itself, and any other pipeline
can send `baitwire.preview` with the preview's URL and commit (the file's
header has the command). The workflow does not listen to
`deployment_status`, though most providers report a preview that way. A
run for a deployment belongs to the deployed commit, and GitHub does not
say that it reads the workflow file from anywhere else, so a deploy of
someone else's commit could run their copy of the file, with your
secrets. A `repository_dispatch` run reads the file on the default branch.

The workflow keeps the plan from those it is not for:

- A pull request from a fork has no secrets: the job says that the plan
  was not checked, and passes.
- A pull request from a branch of the repository itself has them, and
  runs its own copy of the workflow. Whoever can push a branch there can
  read the plan, as any secret a pull request's workflow uses.
- A preview is asked only when the deployed commit is the head of a
  branch of the repository itself, which a fork's is not.
- In a public repository it prints only each verdict.
- It runs nothing of the app: `scan` reads files, and the commands are
  written in the workflow itself.

The workflow has not run on GitHub: its commands were run by hand, and
its file was read against GitHub's and Vercel's documentation.

After a conflict, take the trap out of the plan, or scan again into a new
file with `--plan-out` and run `check` on it. The secret stays, so fake
secrets already handed out [still raise an alert](#restarts-and-several-instances).

## Before going live

- The secret is mode 0600 (or 0640 for the container's group), outside
  version control, and backed up.
- `baitwire check` ended in `passed` against the app, and again with
  `--served https://shop.example`, the public address. If it ends in
  `could not judge`, you have compared the paths it names with your
  routes. In a deploy script, `--strict` makes that an error too.
- The access log names real client addresses.
- You have seen a trap fire: `baitwire rehearse --upstream
  http://127.0.0.1:3000` plays an attacker against a throwaway copy and
  shows each answer, alert and level.
- An alert reaches you: with `baitwire watch` open, or the webhook set,
  run `curl https://shop.example/.env` from outside and see the
  `trap_hit` line or the message arrive.
- Your own monitoring and scanners are in `--allow` or the allow file.
- Something runs `baitwire health`, or reads `/health`, and tells you
  when it fails ([Health and metrics](#health-and-metrics)).
- `--admin`, if used, is on a socket (`unix:PATH`: for `serve`'s user
  and group, and root), or on loopback on a machine where nobody else
  has an account. `serve` refuses any other address.
- Start with the default policy, `observe`, and read the alerts for a
  while before `--policy block`.
- You know how to take it out: point the web server in front at the
  app again. [The recipe](../deploy/compose/README.md#taking-it-out)
  does it in one command and asks what a client gets afterwards.
- Optional: [`--detect-masked`](reference/signals.md#a-masked-secret) also
  confirms an agent whose tools hide the middle of a secret from its
  model. It is off by default; read what it takes and what it misses.
