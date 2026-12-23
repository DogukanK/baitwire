package guard

import (
	"encoding/json"
	"slices"
	"time"
)

// flood.go keeps a flood of confirmations from filling a chat. Each needs a
// client of its own, but an IPv6 /48 holds 65,536 of those, and a chat
// service takes some twenty messages a minute: what is past that is lost,
// and with it the one that matters. So past the first few, the
// confirmations of one network go out as one message that counts them. The
// alert log has every line, whatever is folded here.
const (
	foldAfter  = 10               // confirmations told one by one in a foldWindow
	foldFresh  = 10               // and as many more, each the first of its network in that time
	foldWindow = 10 * time.Minute // counted back from now
	foldEvery  = time.Minute      // how long a network's confirmations are gathered for one message
	maxFolds   = 8                // networks gathered apart at once; those of more go together
	foldNamed  = 5                // clients a summary names
)

const signalFolded = "folded"

// Folded is a summary: the confirmations of one network in one message. It
// is no line of the alert log.
type Folded struct {
	V          int       `json:"v"`
	TS         time.Time `json:"ts"`
	Signal     string    `json:"signal"`            // "folded"
	Network    string    `json:"network,omitempty"` // a /24 or a /48; empty for several
	Since      time.Time `json:"since"`             // when the first of them was confirmed
	Count      int       `json:"count"`             // clients confirmed
	Clients    []string  `json:"clients"`           // the first foldNamed of them
	NotBlocked int       `json:"not_blocked,omitempty"`
}

// toldOf is a confirmation that got a message of its own.
type toldOf struct {
	network string
	at      time.Time
}

// networkOf is the network a client is folded with: the /24 of an IPv4
// address, the /48 of an IPv6 one.
func networkOf(client string) string {
	p, err := ParseClient(client)
	if err != nil {
		return client
	}
	bits := 48
	if p.Addr().Is4() {
		bits = 24
	}
	wide, _ := p.Addr().Prefix(min(bits, p.Bits()))
	return wide.String()
}

// fold takes in a line that confirms a client, if it is to go out in a
// summary; false says that it gets a message of its own.
func (w *webhook) fold(line []byte) bool {
	var e struct {
		Client     string
		NotBlocked string `json:"not_blocked"`
	}
	json.Unmarshal(line, &e)
	network, now := networkOf(e.Client), time.Now()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ending { // nobody would send the summary
		return false
	}
	w.oneByOne = slices.DeleteFunc(w.oneByOne, func(t toldOf) bool { return now.Sub(t.at) >= foldWindow })
	room := foldAfter
	if !slices.ContainsFunc(w.oneByOne, func(t toldOf) bool { return t.network == network }) {
		room += foldFresh
	}
	if w.folds[network] == nil && len(w.oneByOne) < room {
		w.oneByOne = append(w.oneByOne, toldOf{network, now})
		return false
	}
	if w.folds[network] == nil && len(w.folds) >= maxFolds {
		network = ""
	}
	f := w.folds[network]
	if f == nil {
		f = &Folded{V: AlertSchema, Signal: signalFolded, Network: network, Since: now.UTC()}
		if w.folds == nil {
			w.folds = map[string]*Folded{}
		}
		w.folds[network] = f
		time.AfterFunc(w.foldEvery, func() { w.unfold(network) })
	}
	f.Count++
	if len(f.Clients) < foldNamed {
		f.Clients = append(f.Clients, e.Client)
	}
	if e.NotBlocked != "" {
		f.NotBlocked++
	}
	return true
}

// unfold queues a network's summary, if it has one waiting.
func (w *webhook) unfold(network string) {
	w.mu.Lock()
	f := w.folds[network]
	delete(w.folds, network)
	w.mu.Unlock()
	if f != nil {
		f.TS = time.Now().UTC()
		line, _ := json.Marshal(f)
		w.enqueue(line)
	}
}

// unfoldAll queues every summary that waits, and has none made after it.
func (w *webhook) unfoldAll() {
	w.mu.Lock()
	w.ending = true
	var all []string
	for network := range w.folds {
		all = append(all, network)
	}
	w.mu.Unlock()
	for _, network := range all {
		w.unfold(network)
	}
}

// of names the network a summary is about, in words.
func (f Folded) of() string {
	if f.Network == "" {
		return "of other networks"
	}
	return "of " + f.Network
}

// note is the summary as a message; blocks says that the policy blocks
// a confirmed client.
func (f Folded) note(blocks bool) note {
	more, were, they := plural(f.Count, "more client"), "were", "They are"
	if f.Count == 1 {
		were, they = "was", "It is"
	}
	n := note{title: "baitwire: " + more + " confirmed", urgent: true}
	n.say("baitwire: %s of ", more)
	if f.Network == "" {
		n.say("other networks")
	} else {
		n.code(shown(f.Network))
	}
	n.say(" %s confirmed from %s to %s UTC, folded into this one message: ", were, f.Since.UTC().Format("15:04:05"), f.TS.UTC().Format("15:04:05"))
	for i, c := range f.Clients {
		if i > 0 {
			n.say(", ")
		}
		n.code(shown(c))
	}
	if more := f.Count - len(f.Clients); more > 0 {
		n.say(" and %s more", itoa(more))
	}
	switch {
	case !blocks || f.NotBlocked >= f.Count:
		n.say(". %s still served.", they)
	case f.NotBlocked > 0:
		n.say(". They are blocked from now on, but for %s: the alert log says why.", itoa(f.NotBlocked))
	default:
		n.say(". %s blocked from now on.", they)
	}
	n.say(" The alert log has a line for each, and baitwire report tells what they did.")
	return n
}
