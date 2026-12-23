package guard

import (
	"fmt"
	"net/netip"
	"slices"
)

// observe.go holds the ranges of --observe-only: addresses many people
// share, as an office's or a partner's way out, where a block would cut off
// everyone for what one did. Unlike an allowed client, one of these meets
// the traps, and its level rises and its alerts go out as any other's.

// NotBlockedObserve is an alert's NotBlocked: --observe-only names the
// client's address.
const NotBlockedObserve = "observe_only"

const (
	maxObserveFile = 32 << 20 // bytes of an observe-only file
	maxObserved    = 500_000  // its ranges: a relay service publishes some hundred thousand
)

// ranges are address ranges by their length, so that a lookup costs one
// question for each length there is, however many ranges.
type ranges struct {
	has  map[netip.Prefix]bool
	bits []int // the lengths, IPv4's and IPv6's together
}

func rangesOf(entries []Allowed) *ranges {
	r := &ranges{has: make(map[netip.Prefix]bool, len(entries))}
	for _, e := range entries {
		r.has[e.Prefix] = true
		if !slices.Contains(r.bits, e.Prefix.Bits()) {
			r.bits = append(r.bits, e.Prefix.Bits())
		}
	}
	return r
}

// cover reports whether one range takes in all of p.
func (r *ranges) cover(p netip.Prefix) bool {
	return r != nil && slices.ContainsFunc(r.bits, func(bits int) bool {
		if bits > p.Bits() {
			return false
		}
		wide, err := p.Addr().Prefix(bits)
		return err == nil && r.has[wide]
	})
}

// ReloadObserve reads Config.ObserveFile, and says how many ranges are then
// in force. Unlike the allow file, one that is not there is an error, since
// no command makes it: a name mistyped would block those it is meant to
// spare. After an error the ranges are as before.
func (g *Guard) ReloadObserve() (int, error) {
	g.reload.Lock()
	defer g.reload.Unlock()
	now := 0
	if old := g.observeOnly.Load(); old != nil {
		now = len(old.has)
	}
	entries, there, err := readList(g.ObserveFile, observeList)
	if err == nil && !there {
		err = fmt.Errorf("%s is not there; for no range at all, leave it empty", g.ObserveFile)
	}
	if err != nil {
		return now, err
	}
	next := rangesOf(entries)
	g.observeOnly.Store(next)
	for _, c := range g.Clients() { // one whose range is gone is blocked from now on, its open WebSockets too
		if c.Blocked {
			g.cut(c.Addr)
		}
	}
	return len(next.has), nil
}

// observed says whether --observe-only names the address, or the IPv4 one
// it stands for.
func (g *Guard) observed(a netip.Addr) bool {
	r := g.observeOnly.Load()
	if r == nil || len(r.has) == 0 || !a.IsValid() {
		return false
	}
	a = a.Unmap().WithZone("")
	if r.cover(netip.PrefixFrom(a, a.BitLen())) {
		return true
	}
	v4, _, translated := embedded(a)
	return translated && r.cover(netip.PrefixFrom(v4, 32))
}

// notBlocked is why blocking leaves the requests of a peer alone, or "".
func (g *Guard) notBlocked(peer netip.Addr) string {
	switch {
	case g.observed(peer):
		return NotBlockedObserve
	case g.passesForProxy(peer):
		return NotBlockedProxy
	}
	return ""
}

// clientNotBlocked is notBlocked for a client as the tracker names it. An
// IPv6 /64 is spared where a range takes it in whole.
func (g *Guard) clientNotBlocked(client string) string {
	if a, err := netip.ParseAddr(client); err == nil {
		return g.notBlocked(a)
	}
	if p, err := netip.ParsePrefix(client); err == nil && g.observeOnly.Load().cover(p) {
		return NotBlockedObserve
	}
	return ""
}
