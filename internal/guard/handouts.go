package guard

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"
)

// handouts.go remembers who was handed which fake secret, so that an alert
// about another client's secret can say whose it was. A secret names its
// client only to whoever knows the client: it is recognised by computing it
// again. This is memory alone, and ends with the process.

// Reader is a client that was handed a fake secret which another one sent:
// where it last read it, and when.
type Reader struct {
	Client string    `json:"client"`
	Decoy  string    `json:"decoy"`
	Path   string    `json:"path"` // of the trap, as the plan has it
	TS     time.Time `json:"ts"`
}

const (
	maxHandouts = 50_000 // fake secrets remembered; the tenth read least lately makes room
	maxReaders  = 8      // named on one alert
)

type handouts struct {
	mu sync.Mutex
	m  map[string]handout // by the secret's id
}

type handout struct {
	client string
	d      *Decoy
	at     time.Time
}

// note takes down that client was handed the secrets of trap d. One client
// always gets the same few, so it cannot fill the table by itself.
func (h *handouts) note(ids []string, client string, d *Decoy, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = map[string]handout{}
	}
	for _, id := range ids {
		if _, ok := h.m[id]; !ok && len(h.m) >= maxHandouts {
			old := slices.SortedFunc(maps.Keys(h.m), func(a, b string) int { return h.m[a].at.Compare(h.m[b].at) })
			for _, id := range old[:maxHandouts/10] {
				delete(h.m, id)
			}
		}
		h.m[id] = handout{client, d, now}
	}
}

// readers are the clients the secrets were handed to in the last ttl, each
// once with its latest read, the latest of them first.
func (h *handouts) readers(ids []string, now time.Time, ttl time.Duration) []Reader {
	h.mu.Lock()
	defer h.mu.Unlock()
	last := map[string]handout{}
	for _, id := range ids {
		if o, ok := h.m[id]; ok && now.Sub(o.at) < ttl && !o.at.Before(last[o.client].at) {
			last[o.client] = o
		}
	}
	var out []Reader
	for _, o := range last {
		out = append(out, Reader{Client: o.client, Decoy: o.d.ID, Path: o.d.Path, TS: o.at.UTC()})
	}
	slices.SortFunc(out, func(a, b Reader) int { return cmp.Or(b.TS.Compare(a.TS), cmp.Compare(a.Client, b.Client)) })
	return out
}

// Whose says for whom the fake secrets of an alert were made, and who sent
// them: "made for 203.0.113.24, which read /.env 40 s before; sent by
// 198.51.100.7". It is empty where that is not known.
func (e Event) Whose() string { return note{parts: e.whose()}.plain() }

func (e Event) whose() []part {
	if len(e.MadeFor) == 0 {
		return nil
	}
	var n note
	n.say("made ")
	for i, r := range e.MadeFor {
		if i > 0 {
			n.say(", and ")
		}
		n.say("for ")
		n.code(r.Client)
		n.say(", which read ")
		n.code(r.Path)
		n.say(" %s before", since(e.TS.Sub(r.TS)))
	}
	n.say("; sent by ")
	n.code(cmp.Or(e.Addr, e.Client))
	return n.parts
}

// since is a length of time in its largest unit, rounded down.
func since(d time.Duration) string {
	switch {
	case d < time.Second:
		return "a moment"
	case d < time.Minute:
		return strconv.Itoa(int(d/time.Second)) + " s"
	case d < time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + " min"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d/time.Hour)) + " h"
	}
	return strconv.Itoa(int(d/(24*time.Hour))) + " days"
}
