package guard

import (
	"sync"
	"time"
)

// budget is the time the search of request bodies may take, all together.
// An ordinary body costs microseconds, but one made for it, of nothing but
// what looks like tokens, costs a hundred times what it costs to send: a
// client that sends many would have the machine for itself. Time comes in
// at a steady rate and is saved up for a burst.
//
// The time is the clock's, which on a busy machine is more than the CPU's:
// the search then gives way sooner.
type budget struct {
	rate float64 // of a second, for each second; no limit if zero

	mu   sync.Mutex
	left time.Duration // below zero when searches took longer than was set aside
	at   time.Time     // when left was right; zero before the first search
	now  func() time.Time
}

const (
	// searchCost is what is set aside for a byte before it is read in one
	// way. The costliest of bench_test.go's bodies take about that, and an
	// ordinary one a fifth: what was not used is given back.
	searchCost = 100 * time.Nanosecond
	// smallBody is a body as a login or an API call sends one.
	smallBody = 4 << 10
)

// most is what is saved up: two seconds' worth, and enough for a few of
// the largest bodies on a small machine.
func (b *budget) most() time.Duration {
	return max(time.Second, time.Duration(2*b.rate*float64(time.Second)))
}

// fill adds the time that came in since it was last called, and returns the
// time now. Hold mu to call it.
func (b *budget) fill() time.Time {
	now := b.now()
	if b.at.IsZero() {
		b.left = b.most()
	} else {
		b.left = min(b.most(), b.left+time.Duration(b.rate*float64(now.Sub(b.at))))
	}
	b.at = now
	return now
}

// take sets time aside for reading n bytes, or says that there is none. Call
// what it returns when they are read. Large bodies of clients at level
// normal get no more than half of what is saved. all is for the others, who
// may have the rest too: a flood of large bodies must not hide a client that
// read a trap, nor a small body, which is how a secret is mostly sent.
func (b *budget) take(n int, all bool) (done func(), ok bool) {
	if b.rate <= 0 {
		return func() {}, true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	start, most := b.fill(), b.most()
	aside, floor := time.Duration(n)*searchCost, most/2
	if all {
		floor = 0
	}
	if b.left-aside < floor {
		return nil, false
	}
	b.left -= aside
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		// No deeper than what is saved up: a process that was stopped for a
		// while must not go without a search for as long.
		b.left = max(-most, b.left+aside-b.fill().Sub(start))
	}, true
}
