package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/DogukanK/baitwire/internal/guard"
)

const (
	maxHeld    = 1000                  // alerts the live screen holds
	oneRequest = 50 * time.Millisecond // alerts this close together, on one path, are one request's
	settling   = 500 * time.Millisecond
	frameEvery = time.Second / 15
	leastWide  = 80
	leastHigh  = 24
)

// act is a line of a client's story: the alerts one request raised.
type act struct {
	client  string
	events  []guard.Event
	skipped int // alerts like these that serve left out of the log
	shown   int // how heavy a bite the scene has shown of it
}

// visit is a client on the list. Its level is that of its last alert, which
// is all the log tells: it has no line for a level that ran out.
type visit struct {
	client string
	level  string
	trail  bool
	at     time.Time // of the last alert
	last   *act
	story  []*act
	gap    bool // earlier acts are no longer held
}

// catch is what the live screen knows: the alerts it holds, by client.
type catch struct {
	visits map[string]*visit
	acts   []*act // every one held, in the order they came
	held   int    // alerts in them
	ids    map[string]bool
	from   map[string]guard.Event // the trap read that gave a fake secret, by the secret's id
	gone   bool                   // clients were dropped to make room
}

func newCatch() *catch {
	return &catch{visits: map[string]*visit{}, ids: map[string]bool{}, from: map[string]guard.Event{}}
}

// signals is every signal of a client, the one that says most first.
var signals = []string{"secret_reuse", "masked_secret", "trap_unlocked", guard.SignalTrail, "foreign_secret", "stale_secret", "trap_hit", "body_unsearched"}

// weight is what an alert is worth to the scene.
func weight(e guard.Event) int {
	switch e.Rests() {
	case guard.EvidenceSecret, guard.EvidenceMasked, guard.EvidenceLock:
		if e.Level == "confirmed" {
			return hooked
		}
	case "":
		return 0
	}
	if e.Signal == guard.SignalTrail {
		return pull
	}
	return nibble
}

// tells is the alert of an act that says most: at its highest level, the
// weightiest signal.
func (m *act) tells() guard.Event {
	rank := func(e guard.Event) int {
		n := slices.Index(signals, e.Signal)
		if n < 0 {
			n = len(signals)
		}
		if e.Level != "confirmed" {
			n += 100
		}
		return n
	}
	return slices.MinFunc(m.events, func(a, b guard.Event) int { return cmp.Compare(rank(a), rank(b)) })
}

func (m *act) has(signal string) bool {
	return slices.ContainsFunc(m.events, func(e guard.Event) bool { return e.Signal == signal })
}

func (m *act) trail() bool {
	return slices.ContainsFunc(m.events, func(e guard.Event) bool { return e.Trail || e.Signal == guard.SignalTrail })
}

// add takes an alert in and returns the act it is part of, nil for one
// that tells nothing of a client on the list: the client stayed at normal,
// or the alert was held already.
func (c *catch) add(e guard.Event) *act {
	if e.ID != "" && c.ids[e.ID] || e.Level != "suspect" && e.Level != "confirmed" {
		return nil
	}
	v := c.visits[e.Client]
	if v == nil {
		v = &visit{client: e.Client}
		c.visits[e.Client] = v
	}
	m := v.joins(e)
	if m == nil {
		m = &act{client: e.Client}
		v.story, c.acts = append(v.story, m), append(c.acts, m)
	}
	m.events, m.skipped = append(m.events, e), m.skipped+max(0, e.Skipped)
	v.take(m, e)
	c.held++
	if e.ID != "" {
		c.ids[e.ID] = true
	}
	if e.Signal == "trap_hit" {
		for _, id := range e.IDs {
			c.from[id] = e
		}
	}
	if c.held > maxHeld {
		c.shed()
	}
	return m
}

// take sets what the list says of a client by an alert. Requests at the same
// time can write their lines the wrong way round, and a log that was copied
// anew is read again from its start: neither takes back what is known. From
// confirmed a client gets back to suspect through normal alone.
func (v *visit) take(m *act, e guard.Event) {
	trail := e.Trail || e.Signal == guard.SignalTrail
	older := e.TS.Before(v.at)
	switch {
	case v.level == "confirmed" && e.Level == "suspect" && (older || e.From == "suspect"):
	case older && v.at.Sub(e.TS) > time.Second:
	default:
		v.level, v.trail = e.Level, trail || v.trail && e.From != "normal"
	}
	if !older {
		v.last, v.at = m, e.TS
	}
}

// joins finds the act that an alert belongs to. One request can raise
// several, and the last can come late: a trap that was unlocked asks the app
// before it answers.
func (v *visit) joins(e guard.Event) *act {
	for _, m := range slices.Backward(v.story) {
		first := m.events[0]
		if e.TS.Sub(first.TS) > oneRequest && e.Signal != "trap_unlocked" {
			break
		}
		if first.Method != e.Method || first.Path != e.Path {
			continue
		}
		if !m.has(e.Signal) && (e.TS.Sub(first.TS).Abs() <= oneRequest ||
			e.Signal == "trap_unlocked" && slices.ContainsFunc(m.events, func(h guard.Event) bool { return h.Signal == "trap_hit" && h.Decoy == e.Decoy })) {
			return m
		}
		if e.Signal == "trap_unlocked" { // the newest request there is the only one it can be part of
			break
		}
	}
	return nil
}

// shed makes room, a tenth at once: the oldest alerts that raised nobody go
// first, then those that made a suspect, and proof last. A flood of scanners
// is not to push out the one client that was confirmed.
func (c *catch) shed() {
	worth := func(m *act) int {
		n := 0
		if v := c.visits[m.client]; v != nil && v.level == "confirmed" && len(v.story) == 1 {
			return 2 // all that is left of it: what confirmed it may be in an older log
		}
		for _, e := range m.events {
			if e.Level == "confirmed" && e.From != "confirmed" {
				return 2
			} else if e.Rises() {
				n = 1
			}
		}
		return n
	}
	for least := 0; least <= 2; least++ {
		c.acts = slices.DeleteFunc(c.acts, func(m *act) bool {
			if c.held <= maxHeld-maxHeld/10 || worth(m) != least {
				return false
			}
			c.drop(m)
			return true
		})
	}
}

// drop forgets an act, and its client with the last one.
func (c *catch) drop(m *act) {
	c.held -= len(m.events)
	for _, e := range m.events {
		delete(c.ids, e.ID)
		for _, id := range e.IDs {
			if c.from[id].ID == e.ID {
				delete(c.from, id)
			}
		}
	}
	if v := c.visits[m.client]; v != nil {
		v.story, v.gap = slices.DeleteFunc(v.story, func(o *act) bool { return o == m }), true
		if len(v.story) == 0 {
			delete(c.visits, m.client)
			c.gone = true
		}
	}
}

// release takes a client off the list, as the admin listener did.
func (c *catch) release(client string) {
	if v := c.visits[client]; v != nil {
		c.acts = slices.DeleteFunc(c.acts, func(m *act) bool { return m.client == client })
		gone := c.gone
		for _, m := range slices.Clone(v.story) {
			c.drop(m)
		}
		c.gone = gone
	}
}

// standing is a visit's place in the list, and its mark and word.
func standing(level string, trail bool) (order int, mark string, k ink, word string) {
	switch {
	case level == "confirmed":
		return 0, "●", pink, "confirmed"
	case trail:
		return 1, "◐", brass, "on the trail"
	}
	return 2, "○", brass, "suspect"
}

// list is the clients as the screen shows them: confirmed first, then on the
// trail, then suspect, the latest first in each.
func (c *catch) list() []*visit {
	l := make([]*visit, 0, len(c.visits))
	for _, v := range c.visits {
		l = append(l, v)
	}
	slices.SortFunc(l, func(a, b *visit) int {
		x, _, _, _ := standing(a.level, a.trail)
		y, _, _, _ := standing(b.level, b.trail)
		return cmp.Or(cmp.Compare(x, y), b.at.Compare(a.at), cmp.Compare(a.client, b.client))
	})
	return l
}

// lands is the trap an act's bite is at: the one it asked for, else the
// one that gave it the secret it sent, else the last that this client read.
func (c *catch) lands(m *act) (guard.Event, bool) {
	for _, e := range m.events {
		if e.Decoy != "" {
			return e, true
		}
	}
	for _, e := range m.events {
		for _, id := range e.IDs {
			if g, given := c.from[id]; given {
				return g, true
			}
		}
	}
	if v := c.visits[m.client]; v != nil {
		for _, o := range slices.Backward(v.story) {
			for _, e := range o.events {
				if e.Decoy != "" {
					return e, true
				}
			}
		}
	}
	return guard.Event{}, false
}

// news is what the live screen is told of its log.
type news struct {
	alerts  []logged
	old     bool    // they were there before: nothing moves
	trouble string  // what is wrong with the log now
	newer   float64 // the version of a line that a newer baitwire wrote
	say     string  // the demo's word on what it does
	failed  any     // a panic in what reads the log
}

// key is one that the live screen knows.
type key int

const (
	keyUp key = 1 + iota
	keyDown
	keyQuit
)

// live is the screen of watch --live and demo --live.
type live struct {
	out    io.Writer
	codes  map[ink]string
	size   func() (w, h int)
	source string // what is watched, for the header
	piped  bool
	demo   bool
	past   bool // a pipe may still bring what was written before the start

	catch   *catch
	scene   scene
	began   time.Time
	bites   []*act // that the scene has yet to show
	chosen  string // the client the keys chose, "" for the top row
	top     int    // the first row of the list on the screen
	trouble string
	newer   float64
	notice  string // the last thing worth a line of its own
	about   string // and the client it is about
	proof   bool   // it is a confirmation

	drawn time.Time
	lines []string // as the terminal shows them now
	w, h  int
	dirty bool
}

func newLive(out io.Writer, source string) *live {
	l := &live{out: out, source: source, codes: inks(), catch: newCatch(), began: time.Now(), dirty: true}
	l.scene.size(leastWide, low)
	return l
}

// inks is the colours the terminal has. A few names stand for one with 16.
func inks() map[ink]string {
	if os.Getenv("NO_COLOR") != "" {
		return inksNo
	}
	switch t := os.Getenv("TERM"); {
	case os.Getenv("COLORTERM") != "":
	case strings.HasPrefix(t, "vt"), slices.Contains([]string{"linux", "xterm", "screen", "tmux", "ansi"}, t):
		return inks16
	}
	return inks256
}

func (l *live) clock(now time.Time) float64 { return now.Sub(l.began).Seconds() }

// hear takes in what came from the log. Facts are there at once; the scene
// follows at the next frame.
func (l *live) hear(n news) {
	if n.failed != nil {
		panic(n.failed)
	}
	l.dirty = true
	l.trouble = n.trouble
	l.newer = max(l.newer, n.newer)
	if n.say != "" {
		l.tell(ascii(n.say), "", false)
	}
	for _, a := range n.alerts {
		e := cleaned(a.Event, ascii)
		switch {
		case e.Signal == guard.SignalNotDelivered:
			l.tell(clock(e.TS)+"  the webhook did not take a message: "+ascii(a.Reason), "", false)
			continue
		case e.Signal == "released":
			l.catch.release(e.Client)
			l.scene.free(e.Client, l.clock(time.Now()))
			if l.about == e.Client {
				l.tell("", "", false)
			}
			continue
		}
		m := l.catch.add(e)
		if m == nil {
			continue
		}
		if e.Level == "confirmed" && e.From != "confirmed" {
			said := e.Client + " used a fake secret at " + clock(e.TS)
			if l.demo {
				said = "I sent the secret back: proof, and the bell rings. That was all, q ends it."
			}
			l.tell(said, e.Client, true)
		}
		if n.old || l.past && e.TS.Before(l.began) {
			if e.Decoy != "" {
				l.scene.hang(e.Decoy, e.Path)
			}
			if weight(e) == hooked {
				l.scene.settle(l.bite(m, hooked), l.clock(time.Now()))
			}
			m.shown = max(m.shown, weight(e))
			continue
		}
		if weight(e) > m.shown && !slices.Contains(l.bites, m) {
			l.bites = append(l.bites, m)
		}
	}
}

func (l *live) tell(notice, about string, proof bool) {
	l.notice, l.about, l.proof = notice, about, proof
}

// clock is a time of an alert: of today, or with its day.
func clock(at time.Time) string {
	at = at.UTC()
	if y, m, d := time.Now().UTC().Date(); at.Year() != y || at.Month() != m || at.Day() != d {
		return at.Format("01-02 15:04")
	}
	return at.Format("15:04:05")
}

func (l *live) bite(m *act, heavy int) bite {
	e, _ := l.catch.lands(m) // where that is not known, a trap with no name
	return bite{trap: l.scene.hang(e.Decoy, e.Path), weight: heavy, client: m.client,
		again: !slices.ContainsFunc(m.events, func(e guard.Event) bool { return e.Level == "confirmed" && e.From != "confirmed" })}
}

// strike shows the scene the weightiest of what came since the last frame.
// The traps that were read all hang there afterwards.
func (l *live) strike(now time.Time) {
	var most *act
	heavy := 0
	for _, m := range l.bites {
		n := 0
		for _, e := range m.events {
			n = max(n, weight(e))
		}
		if e, ok := l.catch.lands(m); ok && n > m.shown {
			l.scene.hang(e.Decoy, e.Path)
		}
		if n > m.shown && n >= heavy {
			most, heavy = m, n
		}
		m.shown = max(n, m.shown)
	}
	l.bites = nil
	if most != nil && l.catch.visits[most.client] != nil {
		l.scene.strike(l.bite(most, heavy), l.clock(now))
	}
}

// press does what a key asks for. false ends the screen.
func (l *live) press(k key) bool {
	step := 1
	switch k {
	case keyQuit:
		return false
	case keyUp:
		step = -1
	}
	if list := l.catch.list(); len(list) > 0 {
		l.chosen = list[min(max(l.at(list)+step, 0), len(list)-1)].client
	}
	l.dirty = true
	return true
}

// at is the chosen row: the client's, wherever it is now, or the top one.
func (l *live) at(list []*visit) int {
	return max(0, slices.IndexFunc(list, func(v *visit) bool { return v.client == l.chosen }))
}

// run shows the screen until ctx ends or a key quits it.
func (l *live) run(ctx context.Context, feed <-chan news, keys <-chan key, resized <-chan os.Signal) error {
	var quiet <-chan time.Time
	if l.piped { // docker logs without --tail 0 starts with all there was
		quiet, l.past = time.After(settling), true
	}
	for {
		now := time.Now()
		due := l.dirty || len(l.bites) > 0 || l.scene.moving(l.clock(now))
		wait := now.Truncate(time.Minute).Add(time.Minute).Sub(now) // for the clock in the header
		if due {
			if wait = l.drawn.Add(frameEvery).Sub(now); wait <= 0 {
				l.strike(now)
				if err := l.draw(now); err != nil {
					return err
				}
				continue
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case n := <-feed:
			if quiet != nil {
				quiet = time.After(settling)
			}
			l.hear(n)
		case <-quiet:
			quiet, l.past = nil, false
		case k, ok := <-keys:
			if !ok {
				keys = nil // no more of them: Ctrl-C still ends it
			} else if !l.press(k) {
				return nil
			}
		case <-resized:
			l.dirty = true
		case <-time.After(wait):
			l.dirty = true
		}
	}
}

// draw writes the lines that differ from what the terminal shows, as one
// update for a terminal that knows them (mode 2026).
func (l *live) draw(now time.Time) error {
	l.drawn, l.dirty = now, false
	w, h := l.size()
	w, h = min(max(w, 1), 1000), min(max(h, 1), 500)
	var b bytes.Buffer
	b.WriteString("\033[?2026h")
	if w != l.w || h != l.h {
		b.WriteString("\033[0m\033[2J")
		l.w, l.h, l.lines = w, h, make([]string, h)
	}
	for y, line := range l.frame(w, h, now).lines(l.codes) {
		if line != l.lines[y] {
			fmt.Fprintf(&b, "\033[%d;1H%s", y+1, line)
			l.lines[y] = line
		}
	}
	b.WriteString("\033[?2026l")
	_, err := l.out.Write(b.Bytes())
	return err
}

// frame is the whole screen at now.
func (l *live) frame(w, h int, now time.Time) *frame {
	f := newFrame(w, h)
	if w < leastWide || h < leastHigh {
		l.scene.next = nil // nobody sees it, and it would wait for ever
		for y, s := range wrap(fmt.Sprintf("The live screen needs %d columns and %d rows, and this terminal has %d by %d. Plain baitwire watch works at any size.", leastWide, leastHigh, w, h), w) {
			f.put(0, y, ownInk, s)
		}
		return f
	}
	list := l.catch.list()
	l.header(f, list, now)

	rows, y := low, 2+low
	if h >= 30 && w >= 100 {
		rows, y = tall, 2+tall+1
	}
	l.scene.size(w, rows)
	l.scene.draw(f, 2, l.clock(now))

	room := h - y - 3 // without the list's heading, the line under it and the keys
	fit := min(room/3, max(2, len(list)))
	at := l.at(list)
	l.top = max(0, min(l.top, at, len(list)-fit), at-fit+1)
	if len(list) == 0 {
		f.put(3, y+1, ownInk, "Nobody has taken the bait yet.")
		f.put(3, y+2, faint, "A client is listed here from the first trap it reads.")
	} else {
		l.table(f, y, list[l.top:min(len(list), l.top+fit)], at-l.top, len(list))
		l.story(f, y+fit+2, h-1, list[at])
	}

	x := f.put(1, h-1, strong, "↑↓")
	x = f.put(x+1, h-1, faint, "choose")
	quit := "q"
	if l.piped { // after q, the shell would wait for what writes the pipe
		quit = "Ctrl-C"
	}
	x = f.put(x+3, h-1, strong, quit)
	f.put(x+1, h-1, faint, "quit")
	return f
}

func (l *live) header(f *frame, list []*visit, now time.Time) {
	confirmed := 0
	for _, v := range list {
		if v.level == "confirmed" {
			confirmed++
		}
	}
	more := ""
	if l.catch.gone {
		more = "+"
	}
	x := f.put(1, 0, strong, "baitwire")
	x = f.put(x+3, 0, pink, "●")
	x = f.put(x+1, 0, strong, fmt.Sprintf("%d confirmed", confirmed))
	x = f.put(x+3, 0, brass, "○")
	x = f.put(x+1, 0, ownInk, fmt.Sprintf("%d%s suspect", len(list)-confirmed, more))
	utc := now.UTC().Format("15:04") + " UTC"
	f.put(f.w-1-len(utc), 0, faint, utc)
	if name := cutMiddle(ascii(l.source), f.w-x-len(utc)-7); name != "" {
		f.put(f.w-4-len(utc)-len([]rune(name)), 0, faint, name)
	}

	k, line := ownInk, l.notice
	if l.proof {
		k = strong
	}
	if l.newer > 0 {
		k, line = strong, fmt.Sprintf("A newer baitwire writes this log (v%v). Its lines are passed over: this one reads up to v%d.", l.newer, guard.AlertSchema)
	}
	if l.trouble != "" {
		k, line = strong, cutMiddle(ascii(l.trouble), f.w-2) // what is wrong stands at its end
	}
	f.put(1, 1, k, cutEnd(line, f.w-2))
}

// table writes the clients that fit, from row y on.
func (l *live) table(f *frame, y int, some []*visit, chosen, all int) {
	wide := len("client")
	for _, v := range some {
		wide = max(wide, len(v.client))
	}
	wide = min(wide, 43)
	level := 3 + wide + 2
	when := level + len("o on the trail") + 2
	what := when + len("01-02 15:04") + 2
	f.put(3, y, faint, "client")
	f.put(level, y, faint, "level")
	f.put(when, y, faint, "last alert")
	f.put(what, y, faint, cutEnd("what it did", f.w-1-what))
	if len(some) < all {
		of := fmt.Sprintf("%d-%d of %d", l.top+1, l.top+len(some), all)
		f.put(f.w-3-len(of), y, none, "  "+of)
		f.put(f.w-1-len(of), y, faint, of)
	}
	for i, v := range some {
		k := ownInk
		y++
		if i == chosen {
			k = strong
			f.put(1, y, strong, "›")
		}
		_, mark, mk, word := standing(v.level, v.trail)
		f.put(3, y, k, cutMiddle(v.client, wide))
		f.put(level, y, mk, mark)
		f.put(level+2, y, k, word)
		f.put(when, y, faint, clock(v.at))
		does, _ := did(v.last.tells())
		f.put(what, y, k, cutEnd(does, f.w-1-what))
	}
}

// act is the client's last one that is worth as much as its level: after a
// proof, one more trap read does not make a hint of it.
func (v *visit) act() *act {
	least := nibble
	if v.level == "confirmed" {
		least = hooked
	} else if v.trail {
		least = pull
	}
	for _, m := range slices.Backward(v.story) {
		if weight(m.tells()) >= least {
			return m
		}
	}
	return v.last
}

// command is what tells the whole of a client's story.
func (l *live) command(client string) string {
	s := "baitwire report --client " + client
	if f := l.source; !l.piped && f != "alerts.jsonl" {
		if strings.ContainsFunc(f, func(r rune) bool {
			return !strings.ContainsRune("/._-+:@%,", r) && !unicode.IsLetter(r) && !unicode.IsDigit(r)
		}) {
			f = "'" + strings.ReplaceAll(f, "'", `'\''`) + "'"
		}
		s += " --alert-log " + ascii(f)
	}
	return s
}

// story writes a client's acts into rows y to end: those that came last,
// what the one that raised it is worth, and where the rest can be read.
func (l *live) story(f *frame, y, end int, v *visit) {
	x := f.put(1, y, strong, cutMiddle(v.client, 43))
	if ua := v.last.events[0].UA; ua != "" { // labelled and quoted: it is the client's own word
		x = f.put(x+2, y, faint, "User-Agent ")
		f.put(x, y, faint, cutEnd(`"`+strings.ReplaceAll(ua, `"`, `\"`)+`"`, f.w-1-x))
	}
	if y++; end-y > 9 {
		y++
	}
	const in = 15
	width := f.w - 1 - in

	// What it rests on, below the acts.
	type tail struct {
		k ink
		s string
	}
	var under []tail
	say := func(k ink, s string) {
		for _, line := range wrap(s, width) {
			under = append(under, tail{k, line})
		}
	}
	proof := v.act()
	if e := proof.tells(); guard.Why(e.Rests()) != "" {
		say(strong, guard.Why(e.Rests()))
		if whose := e.Whose(); whose != "" {
			under = append(under, tail{faint, cutEnd("The value was "+whose, width)})
		}
	}
	// Each alert says anew whether its client is spared: the last one holds.
	if last := v.last.events[len(v.last.events)-1]; last.NotBlocked != "" {
		say(faint, guard.WhyNotBlocked(last.NotBlocked))
	}
	for _, m := range slices.Backward(v.story) {
		if i := slices.IndexFunc(m.events, func(e guard.Event) bool { return e.Reach() != "" && e.Served > 0 }); i >= 0 {
			say(faint, "From its first alert until it was confirmed, "+m.events[i].Reach()+".")
			break
		}
	}
	var whole []string
	if !l.demo { // the demo's log is gone with it
		whole = wrap("whole story: "+l.command(v.client), width)
	}
	more := 0 // the line that counts what is not shown
	if len(v.story) > 1 || v.gap {
		more = 1
	}
	most := max(0, end-y-len(whole)-more-2) // an act and its request always have their rows
	under = under[:min(len(under), most)]
	for _, line := range whole {
		under = append(under, tail{faint, cutEnd(line, width)})
	}

	type row struct {
		m    *act
		text string
	}
	var rows []row
	room := end - y - len(under)
	left := len(v.story)
	for _, m := range slices.Backward(v.story) {
		e := m.tells()
		what, on := did(e)
		if over := len(what) - (width - len("on the trail") - 2); over > 0 && !strings.Contains(on, e.Path) {
			e.Path = cutMiddle(e.Path, max(8, len([]rune(e.Path))-over))
			what, on = did(e)
		}
		if m.skipped > 0 {
			what += fmt.Sprintf(" (+%d alike)", m.skipped)
		}
		these := []row{{m, what}}
		if on != "" {
			these = append(these, row{nil, cutMiddle(on, width)})
		}
		need := len(rows) + len(these)
		if left > 1 || v.gap {
			need++ // for the line that counts the rest
		}
		if need > room && len(rows) > 0 {
			break
		}
		rows = append(these, rows...)
		left--
	}
	if left > 0 || v.gap {
		s := "some of its alerts are no longer held here"
		if left > 0 {
			s = count(left, "earlier request") + " not shown"
			if v.gap {
				s = "at least " + s
			}
		}
		f.put(in, y, faint, s)
		y++
	}
	for _, r := range rows {
		k := ownInk
		if r.m == v.last {
			k = strong
		}
		if r.m == nil {
			f.put(in, y, ownInk, r.text)
			y++
			continue
		}
		e := r.m.tells()
		_, mark, mk, word := standing(e.Level, r.m.trail())
		f.put(1, y, faint, clock(e.TS))
		f.put(in-2, y, mk, mark)
		f.put(in, y, k, cutEnd(r.text, width-len(word)-2))
		f.put(f.w-1-len(word), y, k, word)
		y++
	}
	for _, u := range under {
		if y < end {
			f.put(in, y, u.k, u.s)
			y++
		}
	}
}

// watchLive is watch --live.
func watchLive(file string, still bool, stdout io.Writer) error {
	if !liveable(stdout) {
		return errLive("watch")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	ctx, cancel := context.WithCancel(ctx) // what reads the log ends with the screen
	defer cancel()
	l, feed := newLive(stdout, file), make(chan news)
	l.scene.still = still
	if file != "-" {
		go followed(ctx, file, 500*time.Millisecond, feed)
	} else if terminal(os.Stdin) {
		return errNoPipe
	} else {
		l.piped, l.source = true, "standard input"
		go piped(ctx, os.Stdin, feed)
	}
	return l.onScreen(ctx, feed, "watch")
}

// followed tells feed of the alert log as it grows, until ctx ends.
func followed(ctx context.Context, file string, every time.Duration, feed chan<- news) {
	tell := teller(ctx, feed)
	defer tell.fell()
	log := &follower{file: file}
	defer log.close()
	was := "?"
	for {
		n := news{}
		send := func() {
			n.old = log.fresh
			tell.send(n)
			n.alerts = nil
		}
		there, err := log.look(func(e logged) {
			if n.alerts = append(n.alerts, e); len(n.alerts) == 256 { // a long log is not held whole
				send()
			}
		}, func(v float64) { n.newer = v })
		switch {
		case err != nil:
			n.trouble = "The log cannot be read: " + err.Error()
		case !there:
			n.trouble = file + " is not there: waiting for serve to write it."
		}
		if len(n.alerts) > 0 || n.newer > 0 || n.trouble != was {
			was = n.trouble
			send()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// piped tells feed of the alerts that come in on in, to its end.
func piped(ctx context.Context, in io.Reader, feed chan<- news) {
	tell := teller(ctx, feed)
	defer tell.fell()
	err := streamed(in, func(e logged) { tell.send(news{alerts: []logged{e}}) }, func(v float64) { tell.send(news{newer: v}) })
	s := "Standard input has ended: nothing new comes any more."
	if err != nil {
		s = "Standard input cannot be read: " + err.Error()
	}
	tell.send(news{trouble: s})
}

// telling sends news for as long as someone listens.
type telling struct {
	ctx  context.Context
	feed chan<- news
}

func teller(ctx context.Context, feed chan<- news) telling { return telling{ctx, feed} }

func (t telling) send(n news) {
	select {
	case t.feed <- n:
	case <-t.ctx.Done():
	}
}

// fell hands a panic to the screen, which puts the terminal back before it
// goes on: a goroutine's own would leave it as it is.
func (t telling) fell() {
	if p := recover(); p != nil {
		t.send(news{failed: p})
	}
}

// errLive says where --live works, and what works elsewhere.
func errLive(command string) error {
	return fmt.Errorf("--live draws on a terminal, and this is none, or one that cannot be drawn on (a pipe, CI, TERM=dumb): baitwire %s without --live works anywhere", command)
}

// liveable tells whether the screen can be drawn on w. NO_COLOR asks for no
// colour, and has it.
func liveable(w io.Writer) bool {
	t := os.Getenv("TERM")
	return terminal(w) && os.Getenv("CI") == "" && t != "" && t != "dumb"
}

// onScreen runs l on the terminal, with its keys, and puts the terminal back
// however it ends.
func (l *live) onScreen(ctx context.Context, feed chan news, command string) error {
	tty, err := openTTY(ctx, l.piped)
	if ctx.Err() != nil { // told to end before it began
		return nil
	} else if err != nil {
		return errors.Join(errLive(command), err)
	}
	l.size = tty.size
	const enter = "\033[?1049h\033[?25l\033[?7l"
	const leave = "\033[?2026l\033[0m\033[?7h\033[?25h\033[?1049l"
	keys := make(chan key)
	ctx, stop := context.WithCancel(ctx)
	ended := make(chan struct{})
	defer func() { // the reader first: it must not take the shell's keys
		stop()
		select {
		case <-ended:
		case <-time.After(3 * time.Second / 10): // another program took the terminal back to whole lines, and the read waits for one
		}
		io.WriteString(l.out, leave)
		tty.close()
	}()
	go func() {
		defer close(ended)
		defer teller(ctx, feed).fell()
		tty.read(ctx, keys)
	}()
	if _, err := io.WriteString(l.out, enter); err != nil {
		return err
	}
	resized, forget := tty.resized()
	defer forget()
	return l.run(ctx, feed, keys, resized)
}

// keyParser finds the keys in what a terminal sends. An escape sequence is
// taken whole, also over two reads, so that no letter in it counts as a key.
type keyParser struct {
	in byte // 0, or the last byte that opened a sequence: ESC, [ or O
}

func (p *keyParser) take(b []byte) (keys []key) {
	if len(b) == 0 { // nothing followed: it was the Escape key
		p.in = 0
	}
	arrow := map[byte]key{'A': keyUp, 'B': keyDown}
	for _, c := range b {
		switch {
		case c == 0x1b:
			p.in = c
		case p.in == 0x1b && (c == '[' || c == 'O'):
			p.in = c
		case p.in == '[' && (c < 0x40 || c > 0x7e): // its numbers: the sequence goes on
		case p.in != 0:
			if k := arrow[c]; k != 0 && p.in != 0x1b {
				keys = append(keys, k)
			}
			p.in = 0
		default:
			switch c {
			case 'k':
				keys = append(keys, keyUp)
			case 'j':
				keys = append(keys, keyDown)
			case 'q', 0x03: // Ctrl-C too, where a terminal sends it as a key
				keys = append(keys, keyQuit)
			}
		}
	}
	return keys
}
