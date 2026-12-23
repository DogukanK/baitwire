package guard

import (
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	sameWritten = 20          // alerts alike that are all written
	sameEvery   = time.Minute // after those, one is written in this time
	maxKinds    = 10_000      // kinds of alert remembered for that
)

// repeats thins out alerts that say nothing new: the same signal from the
// same client, for the same trap, at the same level, and no fake secret that
// was not in one before. An agent that sends its fake token with every path
// of a word list makes tens of thousands, and an operator would have to find
// the one line that matters among them.
//
// The secrets are looked at one by one, not as a set: a client chooses which
// it sends together and in what order, and could make a new set for every
// request. Of one kind the first 64 are news: more take the addresses of many
// clients to collect, and would fill the memory or the log.
type repeats struct {
	mu sync.Mutex
	m  map[string]*kind
}

type kind struct {
	written, skipped int
	last             time.Time // when one was last written
	used             time.Time // when it was last looked up
	ids              map[string]bool
}

// skip says whether to leave e, with all its ids, out of the log. One that is
// written carries in Skipped how many like it were left out before it, and
// has its new ids first, where the cut to maxAlertIDs leaves them.
func (r *repeats) skip(e *Event, now time.Time) bool {
	if e.From != e.Level {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	k := r.get(strings.Join([]string{e.Client, e.Signal, e.Level, e.Decoy}, " "), now)
	var news, known []string
	for _, id := range e.IDs {
		if k.ids[id] || len(k.ids) >= maxAlertIDs {
			known = append(known, id)
			continue
		}
		k.ids[id] = true
		news = append(news, id)
	}
	all := sameWritten
	if e.Signal == "body_unsearched" { // the first says it all, and a client can have any number written
		all = 1
	}
	if len(news) == 0 && k.written >= all && now.Sub(k.last) < sameEvery {
		k.skipped++
		return true
	}
	e.IDs = append(news, known...)
	e.Skipped, k.skipped = k.skipped, 0
	k.written++
	k.last = now
	return false
}

// get finds an entry or makes it. When the table is full, the tenth not used
// for longest makes room: an alert like a forgotten one is written again.
func (r *repeats) get(key string, now time.Time) *kind {
	if k := r.m[key]; k != nil {
		k.used = now
		return k
	}
	if r.m == nil {
		r.m = map[string]*kind{}
	}
	if len(r.m) >= maxKinds {
		keys := make([]string, 0, len(r.m))
		for s := range r.m {
			keys = append(keys, s)
		}
		slices.SortFunc(keys, func(a, b string) int { return r.m[a].used.Compare(r.m[b].used) })
		for _, s := range keys[:maxKinds/10] {
			delete(r.m, s)
		}
	}
	k := &kind{used: now, ids: map[string]bool{}}
	r.m[key] = k
	return k
}
