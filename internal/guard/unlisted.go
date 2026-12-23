package guard

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/DogukanK/baitwire/internal/proxy"
)

// unlisted.go holds the peers that look like a proxy in front which
// --trusted-proxies does not name: see proxy.Unlisted. Every visitor through
// such a proxy is one client, so blocking that client would cut them all off
// for what one of them did. With SpareUnlisted it is not blocked, and its
// alerts say so. The header is the peer's word, so that is held narrow: one
// that sends it only once it is above normal gets nothing by it, and nor
// does another address of the same client.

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
	maxUnlisted     = 1000 // peers remembered as such; the one seen least lately makes room
	maxUnlistedTold = 3    // of them that Health names
)

// unlistedPeers are such peers by their exact address, zone and all. One is
// forgotten when it has not sent the header for as long as a level lasts.
type unlistedPeers struct {
	mu sync.Mutex
	m  map[netip.Addr]unlistedPeer
}

type unlistedPeer struct {
	proxy.Unlisted
	last  time.Time
	early bool // it sent the header while its client was normal, so not to escape a block
}

// note takes down a request with the header; normal says that the peer's
// client is at Normal before what this request does to it.
func (u *unlistedPeers) note(peer netip.Addr, p proxy.Unlisted, normal bool, now time.Time, ttl time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.m == nil {
		u.m = map[netip.Addr]unlistedPeer{}
	}
	was, ok := u.m[peer]
	if !ok && len(u.m) >= maxUnlisted {
		var oldest netip.Addr
		for a, e := range u.m {
			if !oldest.IsValid() || e.last.Before(u.m[oldest].last) {
				oldest = a
			}
		}
		delete(u.m, oldest)
	}
	early := normal || was.early && now.Sub(was.last) < ttl
	u.m[peer] = unlistedPeer{p, now, early}
}

// early says whether peer is one noted while its client was normal.
func (u *unlistedPeers) early(peer netip.Addr, now time.Time, ttl time.Duration) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	e, ok := u.m[peer]
	return ok && e.early && now.Sub(e.last) < ttl
}

// problems are the lines Health has for them, by address. spares says that
// blocking is on and leaves the early ones alone.
func (u *unlistedPeers) problems(now time.Time, ttl time.Duration, spares bool) []string {
	u.mu.Lock()
	var peers []unlistedPeer
	for _, e := range u.m {
		if now.Sub(e.last) < ttl {
			peers = append(peers, e)
		}
	}
	u.mu.Unlock()
	slices.SortFunc(peers, func(a, b unlistedPeer) int { return a.Addr.Compare(b.Addr) })
	var out []string
	for i, p := range peers {
		if i == maxUnlistedTold {
			out = append(out, fmt.Sprintf("%d more addresses send such a header, and --trusted-proxies does not name them", len(peers)-i))
			break
		}
		line := p.String()
		if spares && p.early {
			line += ". Until then that client is not blocked, since that would cut them all off"
		}
		out = append(out, line)
	}
	return out
}

// peerOf is the exact address a request came from.
func peerOf(r *http.Request) netip.Addr {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap()
	}
	a, _ := netip.ParseAddr(r.RemoteAddr)
	return a.Unmap()
}

// spared says whether blocking leaves the requests of this peer alone.
func (g *Guard) spared(peer netip.Addr) bool {
	return g.SpareUnlisted && g.unlisted.early(peer, g.Now(), g.TTL)
}

// covered says whether the policy blocks a client at that level.
func (g *Guard) covered(level Level) bool {
	return g.Block && (level == Confirmed || g.BlockSuspects && level == Suspect)
}
