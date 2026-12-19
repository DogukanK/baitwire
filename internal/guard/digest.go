package guard

import (
	"encoding/json"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Digest is what the webhook is sent every --webhook-digest: the alerts of
// that time in one message. It also says the proxy is up: a channel that
// only hears of confirmed clients is silent for weeks, as a proxy that has
// stopped is.
type Digest struct {
	V         int       `json:"v"`
	TS        time.Time `json:"ts"`
	Signal    string    `json:"signal"` // "digest"
	Seconds   int       `json:"period_seconds"`
	Requests  int64     `json:"requests"`
	Alerts    int       `json:"alerts"`
	Suspect   int       `json:"suspect"`   // clients that read a trap, and did no more
	Confirmed int       `json:"confirmed"` // clients that were confirmed
	Clients   []string  `json:"confirmed_clients,omitempty"`
	Traps     []TrapUse `json:"traps,omitempty"` // the most read, at most five
	// Messages the webhook did not take since the last digest, this one
	// not counted: refused, unanswered, or more than could wait.
	NotDelivered int `json:"not_delivered,omitempty"`
}

// TrapUse is how often a trap was read.
type TrapUse struct {
	Path  string `json:"path"`
	Reads int    `json:"reads"`
}

const (
	maxTally       = 10_000 // clients a digest tells apart; alerts of more are counted, their clients not
	digestClients  = 5      // confirmed clients a digest names
	digestTraps    = 5
	minDigestEvery = time.Minute
)

// tally gathers what the next digest says.
type tally struct {
	requests atomic.Int64
	mu       sync.Mutex
	alerts   int
	level    map[string]Level
	traps    map[string]int
}

func (t *tally) count(e Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.alerts++
	if e.Signal == "trap_hit" && e.Decoy != "" && (t.traps[e.Path] > 0 || len(t.traps) < maxTally) {
		if t.traps == nil {
			t.traps = map[string]int{}
		}
		t.traps[e.Path]++ // a trap answers at its own path alone, so the plan bounds these
	}
	l := levelOf(e.Level)
	if _, known := t.level[e.Client]; l == Normal || !known && len(t.level) >= maxTally {
		return
	}
	if t.level == nil {
		t.level = map[string]Level{}
	}
	t.level[e.Client] = max(t.level[e.Client], l)
}

// take is the digest of what was counted since the last, and starts anew.
func (t *tally) take(now time.Time, every time.Duration) Digest {
	t.mu.Lock()
	defer t.mu.Unlock()
	d := Digest{V: AlertSchema, TS: now.UTC(), Signal: signalDigest, Seconds: int(every / time.Second), Requests: t.requests.Swap(0), Alerts: t.alerts}
	for c, l := range t.level {
		if l == Confirmed {
			d.Confirmed++
			d.Clients = append(d.Clients, c)
		} else {
			d.Suspect++
		}
	}
	sort.Strings(d.Clients)
	if len(d.Clients) > digestClients {
		d.Clients = d.Clients[:digestClients]
	}
	for p, n := range t.traps {
		d.Traps = append(d.Traps, TrapUse{p, n})
	}
	sort.Slice(d.Traps, func(i, j int) bool {
		if d.Traps[i].Reads != d.Traps[j].Reads {
			return d.Traps[i].Reads > d.Traps[j].Reads
		}
		return d.Traps[i].Path < d.Traps[j].Path
	})
	if len(d.Traps) > digestTraps {
		d.Traps = d.Traps[:digestTraps]
	}
	t.alerts, t.level, t.traps = 0, nil, nil
	return d
}

// note is the digest as a message.
func (d Digest) note() (n note) {
	every := span(time.Duration(d.Seconds) * time.Second)
	n = note{title: "baitwire: the last " + every, quiet: true}
	n.say("baitwire, the last %s: %s", every, plural(int(d.Requests), "request"))
	lost := ""
	if d.NotDelivered > 0 {
		lost = " " + plural(d.NotDelivered, "message") + " did not reach this address in that time; the alert log has every alert, and baitwire webhook --resend sends again what serve still holds."
	}
	if d.Alerts == 0 {
		n.say(", no alerts.%s", lost)
		return n
	}
	defer func() { n.say("%s", lost) }()
	n.say(", %s. ", plural(d.Alerts, "alert"))
	if d.Suspect > 0 {
		n.say("%s read a trap and did no more (suspect). ", plural(d.Suspect, "client"))
	}
	switch {
	case d.Confirmed == 0:
		n.say("None was confirmed.")
	default:
		n.say("Confirmed: ")
		for i, c := range d.Clients {
			if i > 0 {
				n.say(", ")
			}
			n.code(shown(c))
		}
		if more := d.Confirmed - len(d.Clients); more > 0 {
			n.say(" and %d more", more)
		}
		n.say(".")
	}
	if len(d.Traps) > 0 {
		n.say(" Most read: ")
		for i, t := range d.Traps {
			if i > 0 {
				n.say(", ")
			}
			n.code(shown(t.Path))
			n.say(" (%d)", t.Reads)
		}
		n.say(".")
	}
	return n
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return itoa(n) + " " + word + "s"
}

// itoa writes a count with a comma at each thousand.
func itoa(n int) string {
	s, out := []byte(strconv.Itoa(n)), []byte{}
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, c)
	}
	return string(out)
}

// digest is what was counted since the last one, with the messages the
// webhook did not take in that time.
func (g *Guard) digest(every time.Duration) Digest {
	d := g.tally.take(g.Now(), every)
	d.NotDelivered = int(g.hook.lostSince.Swap(0))
	return d
}

// digests sends one every time that long has passed, until the server ends.
func (g *Guard) digests(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			line, _ := json.Marshal(g.digest(every))
			g.hook.tell(line)
		case <-g.ending.Done():
			return
		}
	}
}
