package guard

import (
	"hash/maphash"
	"sync"
	"time"
)

// budget is the time the search of request bodies may take, all together.
// An ordinary body costs microseconds, but one made for it, of nothing but
// what looks like tokens, costs a hundred times what it costs to send: a
// client that sends many would have the machine for itself. Time comes in
// at a steady rate and is saved up for a burst.
//
// What is saved up lies in three pools, so that a flood hides little beside
// itself: half is for any body, a quarter for small ones, and a quarter for
// clients above normal, which read a trap. The last two take from the first
// when their own is used up, and nobody else takes from theirs.
//
// Small ones are read on credit when there is no time left: that is how a
// secret is mostly sent, and one costs less to search than the request
// around it. The credit ends for a client at twice its share, and for all
// together at as much as the budget saves up, so a flood of them is no way
// to take the machine. Past that a small body is still searched for a fake
// secret as it was handed out, in the text as sent and with its escapes
// decoded: one pass over 4 KiB, outside the budget. No flood hides that.
// What a flood can hide in a small body is a secret in another form: a
// token signed or a payload sealed with one, one masked, split by a soft
// line break, or compressed. When the first pool runs short, no client gets more
// than its share, a quarter of the whole. While it does not, a client's own
// use is no reason to look away.
//
// The time is the clock's, which on a busy machine is more than the CPU's:
// the search then gives way sooner.
type budget struct {
	rate float64 // of a second, for each second; no limit if zero

	mu    sync.Mutex
	left  [3]time.Duration // in each pool; below zero when searches took longer than was set aside
	at    time.Time        // when left was right; zero before the first search
	now   func() time.Time
	seed  maphash.Seed
	spent [2][clientSlots]spending // by client: those at level normal, and those above
}

// spending is what the clients of one slot have used of their share, and
// when that was right: it is given back at the rate the share comes in.
type spending struct {
	used time.Duration
	at   time.Time
}

// The pools.
const (
	byAny   = iota
	bySmall // for bodies no longer than smallBody
	byAbove // for clients above normal
)

// cut says why a body was not searched, or not in every way; where both
// were met, the client's own share, which names somebody, counts.
type cut int

const (
	notCut   cut = iota
	cutPool      // there was no time left
	cutShare     // little was left, and this client had used up its share
)

const (
	// searchCost is what is set aside for a byte before it is read in one
	// way. The costliest of bench_test.go's bodies take about that, and an
	// ordinary one a fifth: what was not used is given back.
	searchCost = 100 * time.Nanosecond
	// smallBody is a body as a login or an API call sends one. Reading it
	// takes a few milliseconds at most, whatever is in it.
	smallBody = 4 << 10
	// share is the part of the budget one client may have: one in four.
	share = 4
	// clientSlots is how many slots the clients are put in, by a hash that
	// nobody outside knows. Two in one slot have one share between them,
	// which is rare: a table by name would grow with a flood of addresses.
	clientSlots = 4096
)

func newBudget(rate float64) *budget {
	return &budget{rate: rate, now: time.Now, seed: maphash.MakeSeed()}
}

// most is what is saved up: two seconds' worth, and enough for a few of
// the largest bodies in each pool on a small machine.
func (b *budget) most() time.Duration {
	return max(2*time.Second, time.Duration(2*b.rate*float64(time.Second)))
}

// holds is how much of that a pool takes.
func (b *budget) holds(pool int) time.Duration {
	if pool == byAny {
		return b.most() / 2
	}
	return b.most() / 4
}

// fill adds the time that came in since it was last called, and returns the
// time now. What a full pool does not take goes to the first. Hold mu to
// call it.
func (b *budget) fill() time.Time {
	now := b.now()
	if b.at.IsZero() {
		for pool := range b.left {
			b.left[pool] = b.holds(pool)
		}
	} else {
		in := time.Duration(b.rate * float64(max(0, now.Sub(b.at))))
		over := in / 2
		for _, pool := range []int{bySmall, byAbove} {
			b.left[pool] += in / 4
			if more := b.left[pool] - b.holds(pool); more > 0 {
				b.left[pool] -= more
				over += more
			}
		}
		b.left[byAny] = min(b.holds(byAny), b.left[byAny]+over)
	}
	b.at = now
	return now
}

// deepest is how far below zero a pool goes. Only small bodies are read on
// credit; the others get there when a search took longer than was set aside.
func (b *budget) deepest(pool int) time.Duration {
	if pool == bySmall {
		return -b.most()
	}
	return -b.holds(pool)
}

// take sets time aside for reading n bytes of a client's body, or says why
// it does not. above says that the client is above normal, and small that
// the body is no longer than smallBody: n is then all its readings
// together. Call what it returns when they are read; it is nil where they
// are not to be.
func (b *budget) take(client string, above, small bool, n int) (done func(), why cut) {
	if b.rate <= 0 {
		return func() {}, notCut
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	start, aside, most := b.fill(), time.Duration(n)*searchCost, b.most()/share
	level := 0
	if above { // apart: a flood from clients at level normal must not fill the slot of one that is not
		level = 1
	}
	s := &b.spent[level][maphash.String(b.seed, client)%clientSlots]
	back := func(now time.Time) {
		s.used, s.at = max(0, s.used-time.Duration(b.rate/share*float64(max(0, now.Sub(s.at))))), now
	}
	back(start)
	within, short := s.used+aside <= most, b.left[byAny]-aside < b.holds(byAny)/2
	pool := byAny
	switch {
	case small && b.left[bySmall] >= aside:
		pool = bySmall
	case small && within && above && b.left[byAbove] >= aside:
		pool = byAbove
	case small && within && !short:
	case small: // on credit, and never out of what large bodies have
		if pool = bySmall; s.used+aside > 2*most {
			return nil, cutShare
		} else if b.left[bySmall]-aside < b.deepest(bySmall) {
			return nil, cutPool
		}
	case short && !within:
		return nil, cutShare
	case above && b.left[byAbove] >= aside:
		pool = byAbove
	case b.left[byAny] < aside:
		return nil, cutPool
	}
	b.left[pool] -= aside
	s.used += aside
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		// No deeper than that: a process that was stopped for a while must
		// not go without a search for as long.
		now := b.fill()
		took := now.Sub(start)
		b.left[pool] = min(b.holds(pool), max(b.deepest(pool), b.left[pool]+aside-took))
		back(now)
		s.used = min(2*most, max(0, s.used-aside+took))
	}, notCut
}
