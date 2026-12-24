# Clients, caches and the secret

How baitwire tells clients apart, what must not stand between it and them, and the secret every fake value is made from.

## Shared caches

Do not put a shared cache (a CDN, Varnish, nginx's `proxy_cache`) in front of the trap paths, or between baitwire and its clients at all unless it passes the trap paths through uncached. Each trap answer holds the fake secrets of the client it was made for, but carries the app's own caching headers, as a trap must look like the app's files: `Cache-Control: public, max-age=0` from serve-static, or none at all from nginx. A cache that serves one client's copy to another breaks what the alerts say: the second client's use of the secret is `foreign_secret` and never confirms it, the alert names the first client, and whoever reads a copy cached from a visitor's browser can get that visitor confirmed (see [Signals and levels](signals.md#signals-and-levels)).

A file trap's `ETag` is each client's own, and only that `ETag` earns a 304, so a cache that asks baitwire whether a stored copy is still current gets the file for another client, not a 304. That covers only a cache that asks. One that keeps a copy fresh by itself (a default lifetime, as Fastly and Varnish give an answer without `Cache-Control`, or one worked out from `Last-Modified`) never asks, and nothing baitwire could add to the answer would stop it without a header the app does not send. Configure the cache to pass every path of the plan straight through, the locked endpoint's too.

## Client identity

A client is an IP address:
- **IPv4:** an address, or an IPv4-mapped IPv6 one (`::ffff:203.0.113.7`), is one client.
- **IPv6:** an address is its /64, written `2001:db8:1:2::/64` in the alerts and the admin listener. A host or a home network is given a /64 at least and may send from any address in it for free, so a client blocked at one address would otherwise step to the next. Its fake secrets are the /64's, so a secret read at one address and used from another in it confirms. `--ipv6-prefix` sets the length, from 48 to 128: `128` where users share a /64, as on some hosting networks, so each address is a client of its own.
- **IPv6 that holds a client's IPv4 address:** that IPv4 client, as if it had come over IPv4. A NAT64 translator in front of an IPv6-only app shows every IPv4 client in `64:ff9b::/96`, one /64, which would otherwise make them all one client. The same goes for Teredo (`2001::/32`, whose /64 is its relay's) and 6to4 (`2002::/16`).
- **IPv6 that names one host by design, or whose IPv4 address cannot be found:** the address itself. These are link-local addresses (`fe80::/10`, with their zone), IPv4-compatible ones (`::/96`, `::1` among them) and the local-use NAT64 prefix `64:ff9b:1::/48`, which may hold the IPv4 address at any of six places.

`--allow` and the access log still go by the address itself. The [allow file](commands.md#allow) goes by the client, as named here, and by the address.

The address is:
- **Without `--trusted-proxies`:** the connection's source address. `X-Forwarded-For` from clients is ignored, because anyone can write it.
- **With `--trusted-proxies`:** a request whose peer is one of those proxies gets the rightmost `X-Forwarded-For` address that is not itself a trusted proxy. Reading stops at the first entry that does not parse. If no entry qualifies, the request keeps the proxy's address. So list the proxies only, never a range others can send from, such as a CDN's: a sender inside a listed range is believed whatever it writes before its own address, and can pass for any client.
- **With `--edge-secret`:** the same for a request that carries the secret in `X-Baitwire-Edge`, from any address. One without it keeps its own, unless `--trusted-proxies` names that. See [the edge secret](../deploy.md#an-edge-with-no-address-of-its-own-the-edge-secret).

**What the app gets:** `X-Forwarded-For` set to that address, and `X-Forwarded-Host` and `X-Forwarded-Proto`:

- **Without `--trusted-proxies`:** the `Host` and scheme baitwire was asked with. What the client wrote in those headers is dropped, also spelled with underscores (`X_Forwarded_For`), which PHP, WSGI and Rack read as the same.
- **With it:** the values a trusted proxy's request carries, since baitwire cannot tell the proxy's from the client's. So the proxy must set or strip both headers itself, or a client can tell the app another host or scheme, as for its password-reset links. nginx passes a client's `X-Forwarded-Host` on unless told otherwise; [Deploying](../deploy.md#behind-nginx) has the lines.

**When one address is not one person:**

- Behind a load balancer that is not listed, or a NAT, every user is one client. `serve` can often tell the first, see [below](#a-proxy-that-is-not-named).
- An attacker with many addresses is many clients. Enough of them push older ones [out of the table](signals.md#how-many-clients-are-tracked), confirmed ones too once the newer ones are confirmed. Alerts already written stay.

### A proxy that is not named

Behind a proxy that `--trusted-proxies` does not name, every visitor has the proxy's address, so they are all one client. `serve` can tell most such proxies. A peer that sends `X-Forwarded-For` or `Forwarded` from a loopback, private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) or link-local address is almost surely one. `serve` still believes nothing the header says, but:

- **It says so:** once in its log, with the flag to add (`start serve with --trusted-proxies 127.0.0.1`), for ten such addresses at most; as a problem in the [health](admin.md#what-health-says); and in the metric `baitwire_unlisted_proxy_requests_total`.
- **It does not block that address,** under `--policy block` or `--block-suspects`, if you named no proxy at all: that would cut every visitor off for what one of them did. Its level rises and its alerts go out as ever, and each says why it is let through: `"not_blocked":"unlisted_proxy"`.

Anyone in your own network can write the header too, so the exception is narrow:

- **Only without `--trusted-proxies` and `--edge-secret`.** Once you name any proxy or give the edge a secret, another address that sends the header is warned of, and blocked like any client. With no proxy in front, say so with `--trusted-proxies none`: then no address is spared, and the warning stays.
- **Only for an address that sent the header while its client was `normal`,** as a real proxy does from its first request. A client already above normal gets nothing by it, until it is [released](commands.md#clients) or its level runs out. An alert on such an address holds it as `unlisted_proxy`, so with [`--keep-levels`](signals.md#levels-across-a-restart) it is spared after a restart too.
- **Only for that exact address,** also over IPv6, where the rest of its /64 is blocked.

The problem and the exception last until the address has sent no such header for `--ttl`, or until a restart with the proxy named. Name an address only if nobody else sends from it: not the gateway of Docker's network while the port is open to the outside, as [Deploying](../deploy.md#where-it-sits) says.

What this leaves:

- **A public address is never taken for a proxy.** Anyone can write the header, and an attacker would send it to escape a block. So a proxy at a public address is not noticed, nor is one that sends neither header.
- **Someone in your own network** who reaches `serve` directly, where you named no proxy, and sends the header from the first request on is not blocked. The alerts still name their address. Naming your proxy ends this.

## The secret

Every fake secret is an HMAC of the deployment secret, the client, the setting name and a [period](signals.md#an-expired-secret). Nothing is stored per client.
- **Keep it across deploys.** With a new secret, fake secrets already handed out are no longer recognised, unless you name the old one: see [Rotating it](#rotating-it).
- **Keep it private.** Whoever has it can mint fake secrets for any client, or recognise them.
- **Let a tool make it.** One fake secret is enough to try guesses at the deployment secret against, without a request to you. `baitwire init` and `baitwire scan` write 32 random bytes as hex where no secret is.

`serve` refuses a secret that looks made up, and says why. It wants at least 32 bytes, and:

- no short pattern that repeats, such as one byte, or `deadbeef` eight times;
- text only as hex, with at least 8 different digits, or as base64. A passphrase is refused;
- in base64, or in bytes that are no text, at least 16 different ones. Base64 that runs on in small letters, in capitals or in digits, in two places of three or more, reads as words and is refused.

This catches the usual mistakes, not every secret that can be guessed.

### Rotating it

Rotate it when someone may have read it, or as often as your own rules ask:

1. Move the file away, `mv baitwire-secret baitwire-secret.old`, and run `baitwire init`: it can keep the plan that is there, and writes a new secret.
2. Start `serve` with the new file as `--secret-file` and the old one as `--previous-secret`.
3. Two periods later nothing made with the old secret counts any more. Take the flag out and delete the old file.

The traps hand out the new secret's values from the first start. One made with the old secret confirms its client as it would have without the rotation: in the period it was handed out in and the next, so for one period at least. With `--secret-period 0` it counts for as long as the flag is there.

**If the old secret leaked, leave `--previous-secret` out.** Whoever has it can make a value for any client, and with the flag that value would confirm the client.
