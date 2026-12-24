package main

import (
	"math"
	"path"
	"strconv"
	"strings"
)

// ink is how a cell of the live screen is drawn. Where two inks meet in one
// cell of dots the later one here wins.
type ink uint8

const (
	none   ink = iota
	water      // the water line
	ownInk     // the terminal's own colour
	faint
	strong
	brass // the bell, and the mark of a suspect
	pink  // the bait, and the mark of proof
)

// inks are the codes that draw them, with the 256 colours and with 16. Each
// of the three colours has a contrast of 3 to 1 or more on white and on
// black, so the terminal is never asked which it is.
var (
	inks256 = map[ink]string{water: "38;5;66", faint: dim, strong: bold, brass: "38;5;136", pink: "38;5;168"}
	inks16  = map[ink]string{water: cyan, faint: dim, strong: bold, brass: yellow, pink: "35"}
	inksNo  = map[ink]string{faint: dim, strong: bold}
)

// glyphs are the characters outside ASCII that the screen draws itself. What
// a client sent holds none: see ascii.
const glyphs = "›○◐●…↑↓"

type cell struct {
	r   rune
	ink ink
}

// frame is one picture of the screen: characters in cells, and under them
// dots, two by four to a cell, that braille draws.
type frame struct {
	w, h  int
	cells []cell
	dots  []ink
}

func newFrame(w, h int) *frame {
	return &frame{w: w, h: h, cells: make([]cell, w*h), dots: make([]ink, w*2*h*4)}
}

// put writes s from column x on, cut at the edge, and returns the column
// after it. A character that is neither ASCII nor one of the screen's own
// does not get past here, whatever led to it.
func (f *frame) put(x, y int, k ink, s string) int {
	for _, r := range s {
		if (r < ' ' || r > '~') && !strings.ContainsRune(glyphs, r) {
			r = '?'
		}
		if x >= 0 && x < f.w && y >= 0 && y < f.h {
			f.cells[y*f.w+x] = cell{r, k}
		}
		x++
	}
	return x
}

func (f *frame) dot(x, y float64, k ink) {
	i, j := int(math.Round(x)), int(math.Round(y))
	if i < 0 || i >= f.w*2 || j < 0 || j >= f.h*4 {
		return
	}
	if at := &f.dots[j*f.w*2+i]; k == none || k > *at {
		*at = k
	}
}

// dotBits is the bit of each dot of a cell in the braille block, by row and
// column.
var dotBits = [4][2]rune{{0x01, 0x08}, {0x02, 0x10}, {0x04, 0x20}, {0x40, 0x80}}

// lines is the picture as text, each line as wide as the screen.
func (f *frame) lines(codes map[ink]string) []string {
	out := make([]string, f.h)
	for y := range out {
		var b strings.Builder
		code := ""
		for x := range f.w {
			c := f.cells[y*f.w+x]
			if c.r == 0 {
				c = f.braille(x, y)
			}
			if want := codes[c.ink]; want != code && c.r != ' ' {
				if code != "" {
					b.WriteString("\033[0m")
				}
				if want != "" {
					b.WriteString("\033[" + want + "m")
				}
				code = want
			}
			b.WriteRune(c.r)
		}
		if code != "" {
			b.WriteString("\033[0m")
		}
		out[y] = b.String()
	}
	return out
}

// braille is a cell's dots as one character in the strongest ink among them.
// A cell has one colour, so the water gives way to what is in it.
func (f *frame) braille(x, y int) cell {
	top := none
	for j := range 4 {
		for i := range 2 {
			top = max(top, f.dots[(y*4+j)*f.w*2+x*2+i])
		}
	}
	if top == none {
		return cell{' ', none}
	}
	r := rune(0x2800)
	for j := range 4 {
		for i := range 2 {
			if d := f.dots[(y*4+j)*f.w*2+x*2+i]; d > water || d == top {
				r |= dotBits[j][i]
			}
		}
	}
	return cell{r, top}
}

// What an alert is worth to the scene: a trap that was read makes the line
// twitch, a client on the trail pulls the wire, and proof is a hook and the
// bell. Scanners read /.env all day, and a bell that rings all day is not
// heard.
const (
	nibble = 1 + iota
	pull
	hooked
)

const (
	hung     = 4   // traps on the wire
	swim     = 1.1 // seconds the fish takes to a trap
	crossing = 0.9 // seconds a pull takes along the wire to the bell
	settled  = 6.0 // seconds after a bite until nothing moves any more
	speed    = 60  // dots a second of a fish that leaves
)

// trap is one of those that hang from the wire. decoy tells it from the
// others: under a folder trap the path is the client's to choose, and by
// path one client could fill the wire.
type trap struct {
	decoy, label string
	read         int // when it was last read, as a count
}

// bite is what an alert does to the scene.
type bite struct {
	trap, weight int
	client       string
	again        bool // proof of a client that was confirmed before
}

// scene is the wire, its traps, the water, the bell and the fish. Its time
// is in seconds, from any beginning.
type scene struct {
	still bool // no motion: every bite is over as it comes
	g     geometry
	traps [hung]trap
	reads int
	tugs  []tug
	fish  *fish
	next  *bite   // waits for the fish to be done with the one before
	flow  float64 // how far the water has moved
	last  float64 // when it was last drawn
}

type tug struct {
	bite
	at float64
}

// fish is the client of the latest bite.
type fish struct {
	bite
	at   float64 // when it bites
	from float64 // where it set out, in dots
	face float64 // 1 swims to the right, -1 to the left
	left float64 // when it swam off the hook, 0 while it has not
}

// hang puts a trap on the wire, or finds it there, and returns its place.
// The one read longest ago makes room, never the one a fish hangs from.
func (s *scene) hang(decoy, at string) int {
	s.reads++
	place := -1
	for i, t := range s.traps {
		if t.decoy == decoy {
			place = i
			break
		}
		if s.held() && s.fish.trap == i {
			continue
		}
		if place < 0 || t.read < s.traps[place].read {
			place = i
		}
	}
	s.traps[place] = trap{decoy, label(at), s.reads}
	return place
}

// label is a trap's path as the wire has room for it: short, or its end.
func label(at string) string {
	if at = ascii(at); len(at) <= 12 {
		return at
	}
	return "…/" + path.Base(at)
}

func (s *scene) held() bool { return s.fish != nil && s.fish.weight == hooked && s.fish.left == 0 }

// strike shows a bite. One that comes while the fish is busy waits, and the
// weightiest of those that wait is shown; proof waits for nothing. A hooked
// fish stays until another client is hooked or it is freed: until then the
// others only move the line.
//
// A client that sends its secret again rings the bell again, on the hook it
// hangs from.
func (s *scene) strike(b bite, t float64) {
	switch {
	case s.still && b.weight < hooked:
	case s.held() && s.fish.client == b.client && b.weight == hooked && t > s.fish.at:
		s.fish.trap = b.trap
		if !s.still {
			s.tug(b, t)
		}
	case s.held() && (b.weight < hooked || b.again): // the hook stays with whom it caught last
		b.weight = min(b.weight, pull)
		s.tug(b, t)
	case b.weight < hooked && s.fish != nil && t < s.fish.at+0.6:
		if s.next == nil || b.weight >= s.next.weight {
			s.next = &b
		}
	default:
		f := &fish{bite: b, from: -20, face: 1, at: t + swim}
		if s.fish != nil && !s.held() {
			if x, _, ok := s.fish.where(s.g, t); ok {
				f.from = x
			}
		}
		if s.g.x[b.trap] < f.from {
			f.face = -1
		}
		if s.still {
			s.settle(b, t)
			return
		}
		s.fish, s.next = f, nil
		s.tug(b, f.at)
	}
}

// settle hooks a fish as if that had been a while ago.
func (s *scene) settle(b bite, t float64) {
	s.fish, s.next = &fish{bite: b, face: 1, at: t - settled}, nil
}

func (s *scene) tug(b bite, at float64) {
	s.tugs = append(s.tugs, tug{b, at})
	if len(s.tugs) > hung {
		s.tugs = s.tugs[1:]
	}
}

// free lets a client's fish off the hook.
func (s *scene) free(client string, t float64) {
	if s.held() && s.fish.client == client {
		if s.fish.left = t; s.still {
			s.fish = nil
		}
	}
}

// moving says whether the scene would look different a moment later.
func (s *scene) moving(t float64) bool {
	if s.next != nil {
		return true
	}
	if f := s.fish; f != nil {
		if _, _, ok := f.where(s.g, t); ok && (f.weight < hooked || f.left > 0 || t < f.at+settled) {
			return true
		}
	}
	for _, g := range s.tugs {
		if t < g.at+settled {
			return true
		}
	}
	return false
}

// geometry is where things hang, in dots, for a width and a height.
type geometry struct {
	w, h     float64
	top, sag float64 // of the wire
	sea      float64
	x, y     [hung]float64 // of the traps
	label    int           // the row of their names
}

// tall is how many rows the scene takes at its full height, and low at its
// lower one.
const tall, low = 10, 7

// size lays the scene out over w columns and rows rows.
func (s *scene) size(w, rows int) {
	g := geometry{w: float64(w * 2), h: float64(rows * 4), top: 1, sag: 9, sea: 17.5, y: [hung]float64{28, 31, 29, 30}, label: 5}
	at := [hung]float64{.12, .35, .57, .78}
	if rows < tall {
		g.sag, g.sea, g.y, g.label = 6, 9.5, [hung]float64{21, 22, 21, 22}, 3
	}
	if w < 100 {
		at = [hung]float64{.10, .34, .55, .74}
	}
	for i := range at {
		g.x[i] = math.Round(at[i] * g.w)
	}
	s.g = g
}

// ease is a movement from 0 to 1 that starts and ends slowly.
func ease(k float64) float64 {
	k = min(max(k, 0), 1)
	return k * k * (3 - 2*k)
}

// where is the fish at t, by its eye. ok is false once it is out of sight.
func (f *fish) where(g geometry, t float64) (x, y float64, ok bool) {
	x, y = g.x[f.trap]-4*f.face, g.y[f.trap]
	switch {
	case f.left > 0:
		k := t - f.left
		x += f.face * k * speed
		y += min(2, k*4)
	case t < f.at:
		k := ease(1 - (f.at-t)/swim)
		x = f.from + (x-f.from)*k
		y += math.Sin(k*3.1) * 1.2
	case f.weight == hooked: // it pulls, and hangs a little higher
		a := t - f.at
		x += math.Sin(a*7) * 2.5 * math.Exp(-a*.6)
		y -= min(1.5, a*3)
	case t < f.at+0.4: // it nibbles
		x -= f.face * 2 * math.Sin((t-f.at)*16)
	default:
		x += f.face * (t - f.at - 0.4) * speed
	}
	return x, y, x > -25 && x < g.w+25
}

// wire is how low the wire hangs at x.
func (s *scene) wire(x, t float64) float64 {
	g := s.g
	u := x / g.w
	y := g.top + g.sag*u*(1-u)
	for _, b := range s.tugs {
		a, at := t-b.at, g.x[b.trap]/g.w
		if a < 0 || a > settled {
			continue
		}
		deep := [...]float64{nibble: 1.2, pull: 2.4, hooked: 4.2}[b.weight]
		y += deep * math.Exp(-math.Pow((u-at)*9, 2)) * math.Exp(-a*1.7) * math.Cos(a*11)
		if b.weight > nibble && a < crossing { // the pull, on its way to the bell
			y += deep * .95 * math.Exp(-math.Pow((u-at-(1-at)*a/crossing)*26, 2))
		}
	}
	if s.held() && t > s.fish.at {
		y += 2.2 * math.Exp(-math.Pow((u-g.x[s.fish.trap]/g.w)*7, 2)) * ease((t-s.fish.at)*2)
	}
	return y
}

// draw puts the scene into f, its first row at row.
func (s *scene) draw(f *frame, row int, t float64) {
	if s.fish != nil {
		if _, _, ok := s.fish.where(s.g, t); !ok && t > s.fish.at {
			s.fish = nil
		}
	}
	if s.next != nil && (s.fish == nil || t >= s.fish.at+0.6) {
		b := *s.next
		s.next = nil
		s.strike(b, t)
	}
	if s.moving(t) {
		s.flow += min(t-s.last, 0.2) * 2
	}
	s.last = t

	g, up := s.g, float64(row*4)
	dot := func(x, y float64, k ink) {
		if y >= 0 && y < g.h {
			f.dot(x, y+up, k)
		}
	}
	for x := range int(g.w) {
		dot(float64(x), g.sea+math.Sin(float64(x)*.13+s.flow)*1.1, water)
	}
	held := s.held() && t >= s.fish.at
	for i, tr := range s.traps {
		x, y := g.x[i], g.y[i]
		caught := held && s.fish.trap == i
		for d := s.wire(x, t) + 1; d < y-4; d++ {
			k := ownInk
			if d > g.sea {
				k = water
			}
			dot(x, d, k)
		}
		if !caught {
			for d := -4.0; d <= 3; d++ {
				wide := math.Round(2.4 * math.Cos((d+.5)/4*1.4))
				for q := -wide; q <= wide; q++ {
					if d != -1 || q != 0 { // its eye
						dot(x+q, y+d, pink)
					}
				}
			}
			dot(x, y+4, pink) // the hook
			dot(x+1, y+5, pink)
			dot(x+2, y+4, pink)
		}
		if tr.label == "" {
			continue
		}
		k := ownInk
		if caught || s.fish != nil && s.fish.trap == i && t >= s.fish.at && t < s.fish.at+1.2 {
			k = strong
		}
		from, to := int(x/2)+3, int(g.w/2)-9 // the bell is there
		if i < hung-1 {
			to = int(g.x[i+1]/2) - 1
		}
		f.put(from, row+g.label, k, cutEnd(tr.label, to-from))
	}
	for x := range int(g.w) {
		dot(float64(x), s.wire(float64(x), t), ownInk)
	}

	swing, at := 0.0, g.w-9
	for _, b := range s.tugs {
		if a := t - b.at - crossing; b.weight == hooked && a > 0 && a < settled-crossing {
			swing += 5 * math.Exp(-a*1.1) * math.Sin(a*15)
		}
	}
	y := s.wire(at, t) + 1
	for d := range 9 {
		wide := 5.0
		if d < 2 {
			wide = 1
		} else if d < 7 {
			wide = 2 + float64(d)*.35
		}
		for q := -wide; q <= wide; q++ {
			dot(at+q+swing*float64(d)/9, y+float64(d), brass)
		}
	}
	dot(at+swing*1.5, y+10, brass)
	dot(at+1+swing*1.5, y+10, brass)

	if s.fish == nil {
		return
	}
	x, y, _ := s.fish.where(g, t)
	k, wag := ownInk, min(t, s.fish.at+settled)*9
	if held {
		k = pink
	}
	for d := -12.0; d <= 3; d++ {
		at := (d + 4.5) / 7.6
		high := math.Sqrt(max(0, 1-at*at)) * 3.4
		for q := -high; q <= high; q++ {
			dot(x+d*s.fish.face, y+q+math.Sin(wag-d*.25)*.5, k)
		}
	}
	for d := range 5 {
		high := .8 + float64(d)*.75
		for q := -high; q <= high; q++ {
			dot(x-(13+float64(d))*s.fish.face, y+q+math.Sin(wag)*1.2, k)
		}
	}
	dot(x, y-1, none) // its eye
}

// ascii is what someone else wrote, safe to show at a known width: legible,
// each character outside ASCII as its code, and runs of spaces as one, so
// that nothing in it moves what stands beside it or lines up a row of its
// own.
func ascii(s string) string {
	var b strings.Builder
	for _, r := range legible(s) {
		if r > '~' {
			b.WriteString(strings.Trim(strconv.QuoteToASCII(string(r)), `"`))
		} else {
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// cutEnd and cutMiddle bring s to at most n characters, with a mark where
// something is left out. The middle is what a path can best do without.
func cutEnd(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n < 1 {
		return ""
	}
	return string(r[:n-1]) + "…"
}

func cutMiddle(s string, n int) string {
	r := []rune(s)
	if len(r) <= n || n < 3 {
		return cutEnd(s, n)
	}
	head := (n - 1) / 2
	return string(r[:head]) + "…" + string(r[len(r)-(n-1-head):])
}
