package guard

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What serve asks at start shows how the app compresses three answers. The
// rest it learns from the app's own answers as they pass: of each media
// type, the smallest that went out compressed and the largest that went
// out plain, to a client that asked for gzip.
const (
	learnMax   = 256 << 10 // of a compressed answer kept to measure it, while its type's start is not known
	learnPlain = 8 << 20   // the largest answer measured, inflated
	learnKinds = 32        // media types kept: an app has a handful, and a trap has one of them
)

// learnHold is how long one answer may be the one that is measured. A
// client that reads its answer slowly would otherwise keep every other
// answer from teaching for as long as it likes.
var learnHold = 30 * time.Second

// learning is the writer one of the app's own answers is passed through,
// and what to call when the answer is whole: it returns the media type
// that the app was now first seen to compress, or "".
//
// Only an answer to a plain request teaches: a GET that asks for gzip as a
// browser does, for the whole of a thing, and not through another proxy,
// which nginx answers plain by its own rule. The type, the size and the
// compression are the app's. But a client can still ask in a way that this
// app answers plain, by a rule of the app's own that serve cannot know: so
// a plain answer never takes back what serve asked itself at start.
func (p *Parity) learning(w http.ResponseWriter, r *http.Request) (http.ResponseWriter, func() string) {
	if p == nil || r.Method != http.MethodGet || !asksPlainly(r) || r.Header.Get("Range") != "" || r.Header.Get("Via") != "" {
		return w, func() string { return "" }
	}
	l := &learner{ResponseWriter: w, p: p}
	return l, l.done
}

// asksPlainly says whether a request asks for gzip the way a browser does:
// in one Accept-Encoding line of names alone, gzip among them. With a
// weight, with identity or "*" beside it, or with the header that tells
// Express's compression() to leave an answer plain, the answer may be
// plain for the way it was asked.
func asksPlainly(r *http.Request) bool {
	lines := r.Header.Values("Accept-Encoding")
	if len(lines) != 1 || len(r.Header.Values("X-No-Compression")) != 0 {
		return false
	}
	gzip := false
	for _, part := range strings.Split(lines[0], ",") {
		switch name := strings.ToLower(strings.TrimSpace(part)); {
		case name == "gzip":
			gzip = true
		case name == "" || name == "identity" || name == "*" || strings.ContainsAny(name, "; \t="):
			return false
		}
	}
	return gzip
}

type learner struct {
	http.ResponseWriter
	p        *Parity
	decided  bool
	kind     string
	keeping  bool  // this answer is the one being measured: one at a time
	slot     int64 // when it became that one
	over     bool  // it is larger than would tell anything new, or was kept too long
	room     int
	packed   bytes.Buffer
	noLength bool
	vary     []string
}

func (l *learner) WriteHeader(code int) {
	if !l.decided && code >= 200 { // not an informational 103
		l.decide(code)
	}
	l.ResponseWriter.WriteHeader(code)
}

func (l *learner) Write(b []byte) (int, error) {
	if !l.decided {
		l.decide(http.StatusOK)
	}
	if l.keeping && !l.over {
		if l.packed.Len()+len(b) > l.room || l.p.measuring.Load() != l.slot {
			l.over = true
			l.packed = bytes.Buffer{}
			l.release()
		} else {
			l.packed.Write(b)
		}
	}
	return l.ResponseWriter.Write(b)
}

// Unwrap lets the proxy reach Flush through it.
func (l *learner) Unwrap() http.ResponseWriter { return l.ResponseWriter }

// decide reads the answer's headers once: a plain answer with a length
// says at once what it has to say, and a compressed one is kept, if its
// size could tell something new, to be measured when it is whole.
func (l *learner) decide(code int) {
	l.decided = true
	h := l.ResponseWriter.Header()
	if code != http.StatusOK {
		return
	}
	kind := mediaTypeOf(h.Get("Content-Type"))
	if kind == "" {
		return
	}
	if !coded(h) {
		// One too small to compress that names Accept-Encoding in its Vary
		// shows that the app names it on answers it leaves plain too. A
		// large one says nothing: nginx writes Vary before it asks whether
		// this client is one to compress for, as with gzip_disable.
		if n, err := strconv.Atoi(h.Get("Content-Length")); err == nil && n > 0 && namesEncoding(h) {
			l.p.squeezeMu.Lock()
			if !packs(l.p.squeeze[kind], code, n, true) {
				l.p.varySized = false
			}
			l.p.squeezeMu.Unlock()
		}
		// Left plain for a reason of its own, it says nothing of sizes.
		if strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-transform") {
			return
		}
		if n, err := strconv.Atoi(h.Get("Content-Length")); err == nil && n > 0 {
			l.p.passedPlain(kind, n)
		}
		return
	}
	if !strings.EqualFold(h.Get("Content-Encoding"), "gzip") {
		return
	}
	if l.room = l.p.worth(kind); l.room == 0 {
		return
	}
	// One at a time; the place of one that has held it too long is taken.
	now, held := time.Now().UnixNano(), l.p.measuring.Load()
	if held != 0 && now-held < int64(learnHold) || !l.p.measuring.CompareAndSwap(held, now) {
		return
	}
	l.kind, l.keeping, l.slot = kind, true, now
	l.noLength, l.vary = h.Get("Content-Length") == "", slices.Clone(h.Values("Vary"))
}

// release gives up the place of the answer being measured, and says
// whether this answer still had it.
func (l *learner) release() bool {
	if l.slot == 0 {
		return false
	}
	had := l.p.measuring.CompareAndSwap(l.slot, 0)
	l.slot = 0
	return had
}

// done measures the answer that was kept, now that it is whole. One that
// was cut short does not inflate to its end, and teaches nothing; nor does
// one of more gzip streams than one, whose size the first does not tell.
func (l *learner) done() string {
	if !l.keeping {
		return ""
	}
	raw := l.packed.Bytes()
	if !l.release() || l.over || len(raw) < 18 {
		return ""
	}
	in := bytes.NewReader(raw)
	zr, err := gzip.NewReader(in)
	if err != nil {
		return ""
	}
	zr.Multistream(false)
	n, err := io.Copy(io.Discard, io.LimitReader(zr, learnPlain+1))
	if err != nil || n == 0 || n > learnPlain || in.Len() > 0 {
		return ""
	}
	if l.p.passedPacked(l.kind, int(n), l.noLength, l.vary, raw[:10]) {
		return l.kind
	}
	return ""
}

// worth says how much of a compressed answer of this type is worth
// keeping: none where it could say nothing new. An answer no smaller
// compressed than the smallest seen plain is larger than it, give or take
// the few bytes gzip adds to a short one.
func (p *Parity) worth(kind string) int {
	p.squeezeMu.RLock()
	defer p.squeezeMu.RUnlock()
	z := p.squeeze[kind]
	if z == nil {
		if len(p.squeeze) >= learnKinds {
			return 0
		}
		return learnMax
	}
	room := learnMax
	if z.from >= 0 {
		room = min(room, z.from+64)
	}
	if z.seen > 0 {
		room = min(room, z.seen+64)
	}
	return room
}

// passedPlain notes an answer of the app's that went out plain, with a
// length, to a client that asked for gzip. Where an answer no larger was
// seen compressed in passing, that one had no length, which is why it was
// compressed: its size is no longer taken for where the app starts. What
// serve asked itself at start stands: it knows that answer had a length,
// and a client can ask so that the app answers plain.
func (p *Parity) passedPlain(kind string, size int) {
	p.squeezeMu.Lock()
	defer p.squeezeMu.Unlock()
	if was, known := p.plainTo[kind]; known && was >= size || !known && len(p.plainTo) >= 2*learnKinds {
		return
	}
	if p.plainTo == nil {
		p.plainTo = map[string]int{}
	}
	p.plainTo[kind] = size
	if z := p.squeeze[kind]; z != nil && z.seen > 0 && z.seen <= size {
		z.chunked, z.seen = true, 0
	}
	if z := p.squeeze[kind]; z != nil && z.least > 0 && size >= z.least {
		z.least = 0 // left plain at the compressor's default: the app's is set otherwise
	}
}

// passedPacked notes an answer of the app's that went out compressed, of
// size bytes before, and says whether its type is new. head is the start
// of the gzip stream.
//
// An answer larger than every plain one lowers where the app is taken to
// start. One no larger than a plain answer that had a length was
// compressed all the same: it had none, which nginx and Express's
// compression() compress whatever the size.
func (p *Parity) passedPacked(kind string, size int, noLength bool, vary []string, head []byte) (fresh bool) {
	p.squeezeMu.Lock()
	defer p.squeezeMu.Unlock()
	z := p.squeeze[kind]
	if z == nil {
		if len(p.squeeze) >= learnKinds {
			return false
		}
		// What compressing does to an ETag, to ranges and to a HEAD is not
		// in one answer: it is taken from a type serve asked about at
		// start, which the same compressor wrote.
		z = &squeezed{from: -1, noLength: noLength, vary: vary, os: head[9], level: gzipLevel(head[8])}
		if like := p.asked(); like != nil {
			z.head, z.weakens, z.dropsETag, z.dropsRanges, z.whole, z.stamp = like.head, like.weakens, like.dropsETag, like.dropsRanges, like.whole, like.stamp
		}
		// Where the compressor starts by default, if this answer is no
		// smaller and none as large of the type went out plain.
		if d, _ := p.knownStart(); d > 0 && size >= d && p.plainTo[kind] < d {
			z.least = d
		}
		if p.squeeze == nil {
			p.squeeze = map[string]*squeezed{}
		}
		p.squeeze[kind], fresh = z, true
	}
	if plain, known := p.plainTo[kind]; known && size <= plain {
		z.chunked = true
	} else if z.seen == 0 || size < z.seen {
		z.seen = size
	}
	return fresh
}

// asked is how the app compresses a type serve asked about at start: the
// one that showed most, and of those the first by name.
func (p *Parity) asked() *squeezed {
	var kinds []string
	for k, z := range p.squeeze {
		if z.asked {
			kinds = append(kinds, k)
		}
	}
	slices.Sort(kinds)
	var like *squeezed
	for _, k := range kinds {
		if z := p.squeeze[k]; like == nil || !(like.weakens || like.dropsETag || like.dropsRanges || like.whole) && (z.weakens || z.dropsETag || z.dropsRanges || z.whole) {
			like = z
		}
	}
	return like
}

// gzipLevel reads a gzip header's extra flags: 2 for the slowest setting, 4
// for the fastest.
func gzipLevel(flags byte) int {
	switch flags {
	case 2:
		return gzip.BestCompression
	case 4:
		return gzip.BestSpeed
	}
	return gzip.DefaultCompression
}
