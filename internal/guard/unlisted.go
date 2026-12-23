package guard

import (
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/DogukanK/baitwire/internal/proxy"
)

// unlisted.go holds the peers that look like a proxy in front which
// --trusted-proxies does not name: see proxy.Unlisted. Every visitor through
// such a proxy is one client, so blocking that client would cut them all off
// for what one of them did. It is not blocked, and its alerts say so.

// NotBlockedProxy is an alert's NotBlocked: the client's address is that of
// a proxy in front which --trusted-proxies does not name.
const NotBlockedProxy = "unlisted_proxy"

// WhyNotBlocked says in words what an alert's NotBlocked means.
func WhyNotBlocked(reason string) string {
	if reason == NotBlockedProxy {
		return "Not blocked: this looks like the address of a proxy in front that --trusted-proxies does not name, so every visitor through it is this one client."
	}
	return "Not blocked, for a reason this version does not know."
}

const (
	maxUnlisted     = 1000 // clients remembered as such; the one seen least lately makes room
	maxUnlistedTold = 3    // of them that Health names
)

// unlistedPeers are the clients that are such a proxy's address. One is
// forgotten when it has not sent the header for as long as a level lasts.
type unlistedPeers struct {
	mu sync.Mutex
	m  map[string]unlistedPeer
}

type unlistedPeer struct {
	proxy.Unlisted
	last time.Time
}

func (u *unlistedPeers) note(client string, p proxy.Unlisted, now time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.m == nil {
		u.m = map[string]unlistedPeer{}
	}
	if _, ok := u.m[client]; !ok && len(u.m) >= maxUnlisted {
		oldest := ""
		for c, e := range u.m {
			if oldest == "" || e.last.Before(u.m[oldest].last) {
				oldest = c
			}
		}
		delete(u.m, oldest)
	}
	u.m[client] = unlistedPeer{p, now}
}

func (u *unlistedPeers) has(client string, now time.Time, ttl time.Duration) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	e, ok := u.m[client]
	return ok && now.Sub(e.last) < ttl
}

// problems are the lines Health has for them, by address.
func (u *unlistedPeers) problems(now time.Time, ttl time.Duration, blocks bool) []string {
	u.mu.Lock()
	var peers []proxy.Unlisted
	for _, e := range u.m {
		if now.Sub(e.last) < ttl {
			peers = append(peers, e.Unlisted)
		}
	}
	u.mu.Unlock()
	slices.SortFunc(peers, func(a, b proxy.Unlisted) int { return a.Addr.Compare(b.Addr) })
	var out []string
	for i, p := range peers {
		if i == maxUnlistedTold {
			out = append(out, fmt.Sprintf("%d more addresses send such a header, and --trusted-proxies does not name them", len(peers)-i))
			break
		}
		line := p.String()
		if blocks {
			line += ". Until then that client is not blocked, since that would cut them all off"
		}
		out = append(out, line)
	}
	return out
}

// spared says whether the client is one that blocking leaves alone.
func (g *Guard) spared(client string) bool {
	return g.unlisted.has(client, g.Now(), g.TTL)
}

// covered says whether the policy blocks a client at that level.
func (g *Guard) covered(level Level) bool {
	return g.Block && (level == Confirmed || g.BlockSuspects && level == Suspect)
}

// refuses says whether a client at that level gets the app's not-found
// answer instead of the app.
func (g *Guard) refuses(client string, level Level) bool {
	return g.covered(level) && !g.spared(client)
}
