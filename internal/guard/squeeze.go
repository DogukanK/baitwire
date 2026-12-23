package guard

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/binary"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// squeezed is how the app sends an answer of one media type compressed,
// as serve saw it at start: asked for the same thing twice, once with no
// compression and once with gzip.
type squeezed struct {
	asked   bool // serve asked the app at start, plain and with gzip; not so for a type seen only in passing
	from    int  // the smallest answer with a length that came back compressed when serve asked at start, or -1 if none did
	seen    int  // the smallest answer seen compressed in passing, 0 if none: whether it had a length is not known
	least   int  // where the app's compressor starts by default, as its signs tell which it is, while no answer of this type says otherwise; 0 if not known
	chunked bool // an answer sent without a length came back compressed
	head    bool // a HEAD's answer says it is compressed too, as nginx's does and compression()'s does not
	// What the compressed answer's headers had that the plain one's had
	// not, and the other way round.
	noLength    bool     // no Content-Length: sent chunked, as nginx and Express's compression() send it
	vary        []string // its Vary
	weakens     bool     // a strong ETag came back weak, as nginx's gzip makes it
	dropsETag   bool     // the ETag was gone
	dropsRanges bool     // Accept-Ranges was gone
	// Asked for a part of a file, with gzip, the app sent the whole file
	// compressed, as nginx's gzip does. Caddy sends the part, plain.
	whole bool
	// The bytes of a gzip header that tell the compressor: zlib's on Unix
	// writes 3 for the system, Go's own 255; and the time, which most
	// leave at zero and Caddy's compressor fills with a mark of its own.
	os    byte
	level int
	stamp time.Time
}

// squeezeWait is how long serve's questions about compression may take in
// all. An app that stalls on them must not hold the start: what is not
// learned by then stays plain, as it was before serve asked.
var squeezeWait = 15 * time.Second

// mediaTypeOf is a Content-Type without its parameters, in lower case.
func mediaTypeOf(contentType string) string {
	t, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		t, _, _ = strings.Cut(contentType, ";")
	}
	return strings.ToLower(strings.TrimSpace(t))
}

// LearnCompression asks the app for its base page, for a path it does not
// have and for robots.txt, each without compression and with gzip, and
// keeps for each media type from what size on the app compressed, and what
// that did to the answer's headers. A trap of that type and size is then
// compressed the same way for a client that takes gzip: left plain where
// the app's own answers come compressed, it stands out to any tool that
// compares the two.
//
// Where an answer compressed, it asks more of the same path: a HEAD; a
// part of it, if it takes ranges; and once, the same with a Via header,
// which nginx's gzip takes for a proxy's request and leaves plain. Last it
// asks the base page for its first byte, plain, and again with its ETag,
// to see what a part of a file and the not-modified answer have.
//
// Then it asks the base page as Chrome and as Firefox ask, to see whether
// the app gives a browser Brotli or Zstandard. Go's standard library
// writes neither: a trap goes out in that coding with its data stored,
// not compressed (stored.go).
func (p *Parity) LearnCompression(ctx context.Context, upstream *url.URL, c *http.Client) {
	ctx, cancel := context.WithTimeout(ctx, squeezeWait)
	defer cancel()
	defer func() { p.squeezeCut = ctx.Err() != nil }()
	type sample struct {
		res  *http.Response
		body []byte
	}
	ask := func(method, path string, headers ...string) *sample {
		u := *upstream
		u.Path = strings.TrimSuffix(u.Path, "/") + path
		req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
		if err != nil {
			return nil
		}
		for i := 0; i+1 < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1]) // Accept-Encoding is always set, so that Go's client hands the body back as sent
		}
		res, err := c.Do(req)
		if err != nil {
			return nil
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
		if err != nil || len(body) > 1<<20 {
			return nil
		}
		return &sample{res, body}
	}
	var base *sample
	var stamps [][4]byte
	plainVary, plainBare := false, false
	plainTo := map[string]int{} // the largest answer of each type, with a length, left plain for a client that takes gzip
	for i, path := range []string{"/", "/" + randomName(24), "/robots.txt"} {
		plain := ask(http.MethodGet, path, "Accept-Encoding", "identity")
		if i == 0 {
			base = plain
		}
		if plain == nil || plain.res.StatusCode >= 500 || coded(plain.res.Header) || len(plain.body) == 0 {
			continue
		}
		packed := ask(http.MethodGet, path, "Accept-Encoding", "gzip")
		if packed != nil && packed.res.StatusCode == plain.res.StatusCode && !coded(packed.res.Header) && len(packed.body) > 0 {
			// Left plain for a client that takes gzip: says whether the app
			// names Accept-Encoding in the Vary of an answer it does not compress.
			if namesEncoding(packed.res.Header) {
				plainVary = true
			} else {
				plainBare = true
			}
			// Of a file: Apache leaves its own error pages plain whatever
			// their size.
			if kind := mediaTypeOf(packed.res.Header.Get("Content-Type")); packed.res.ContentLength >= 0 && packed.res.StatusCode == http.StatusOK {
				plainTo[kind] = max(plainTo[kind], len(packed.body))
			}
		}
		if packed == nil || packed.res.StatusCode != plain.res.StatusCode || !strings.EqualFold(packed.res.Header.Get("Content-Encoding"), "gzip") || len(packed.body) < 10 {
			continue
		}
		kind := mediaTypeOf(plain.res.Header.Get("Content-Type"))
		if kind == "" {
			continue
		}
		if p.squeeze == nil {
			p.squeeze = map[string]*squeezed{}
		}
		was, is := plain.res.Header, packed.res.Header
		z := p.squeeze[kind]
		if z == nil {
			// What every compressed answer shows is taken from the first
			// of its type: the base page's before the not-found answer's.
			z = &squeezed{asked: true, from: -1, noLength: packed.res.ContentLength < 0, vary: is.Values("Vary"), os: packed.body[9], level: gzipLevel(packed.body[8])}
			if head := ask(http.MethodHead, path, "Accept-Encoding", "gzip"); head != nil {
				z.head = coded(head.res.Header)
			}
			p.squeeze[kind] = z
		}
		if plain.res.ContentLength < 0 {
			z.chunked = true // compressed whatever its size: it says nothing of where the app starts
		} else if z.from < 0 || len(plain.body) < z.from {
			z.from = len(plain.body)
		}
		// What compressing does to an ETag only an answer with one shows,
		// and what it does to ranges only a file that takes them: a
		// not-found page of the same type has neither, and says nothing.
		if tag := was.Get("Etag"); tag != "" {
			z.weakens = !strings.HasPrefix(tag, "W/") && is.Get("Etag") == "W/"+tag
			z.dropsETag = is.Get("Etag") == ""
			// Caddy's encode and Apache's mod_deflate write -gzip at the end,
			// in the quotes. Caddy answers a request for gzip that names the
			// ETag so as if it named the file's; Apache sends the file.
			if packedTag := is.Get("Etag"); p.tagSuffix == "" && strings.HasSuffix(tag, `"`) && strings.HasSuffix(packedTag, `"`) && strings.HasPrefix(packedTag, tag[:len(tag)-1]) {
				if s := packedTag[len(tag)-1 : len(packedTag)-1]; reTagSuffix.MatchString(s) {
					p.tagSuffix = s
					if same := ask(http.MethodGet, path, "Accept-Encoding", "gzip", "If-None-Match", packedTag); same != nil {
						p.suffixMatches = same.res.StatusCode == http.StatusNotModified
					}
				}
			}
		}
		if was.Get("Accept-Ranges") != "" {
			z.dropsRanges = is.Get("Accept-Ranges") == ""
			if part := ask(http.MethodGet, path, "Accept-Encoding", "gzip", "Range", "bytes=0-0"); part != nil {
				z.whole = part.res.StatusCode == plain.res.StatusCode && coded(part.res.Header)
			}
		}
		if len(stamps) == 0 {
			if via := ask(http.MethodGet, path, "Accept-Encoding", "gzip", "Via", "1.1 "+randomName(8)); via != nil && via.res.StatusCode == plain.res.StatusCode {
				p.plainVia = !coded(via.res.Header)
			}
		}
		if packed.body[3] == 0 { // no name, comment or extra field, which Go's writer would not copy
			stamps = append(stamps, [4]byte(packed.body[4:8]))
		}
	}
	// nginx with gzip_vary names Accept-Encoding in the Vary of an answer
	// of a type and size it compresses, asked for compressed or not, and of
	// no other. Caddy's encode and Express's compression() name it on
	// small answers too.
	for _, z := range p.squeeze {
		if slices.ContainsFunc(z.vary, func(v string) bool { return namesEncoding(http.Header{"Vary": {v}}) }) {
			p.varySized = plainBare && !plainVary
		}
	}
	// Where the compressor starts by default, where its signs tell which
	// it is: a trap between that and the smallest answer asked that came
	// compressed would otherwise go out plain. Not where an answer of the
	// type smaller than that came compressed, or one as large went out
	// plain: the app's is set otherwise.
	if d, _ := p.knownStart(); d > 0 {
		for kind, z := range p.squeeze {
			if (z.from < 0 || z.from >= d) && plainTo[kind] < d {
				z.least = d
			}
		}
	}
	// The time in the gzip header is copied where every answer had the
	// same: a mark of the compressor's, and no clock's or file's time.
	if len(stamps) > 0 && !slices.ContainsFunc(stamps, func(s [4]byte) bool { return s != stamps[0] }) {
		if at := binary.LittleEndian.Uint32(stamps[0][:]); at != 0 {
			for _, z := range p.squeeze {
				z.stamp = time.Unix(int64(at), 0)
			}
		}
	}
	// A browser's offer: Chrome names zstd, Firefox and Safari br.
	// Express's compression() 1.8 answers both with br, Caddy's bare
	// encode Chrome's with zstd, nginx's gzip both with gzip.
	if base != nil && p.squeeze[mediaTypeOf(base.res.Header.Get("Content-Type"))] != nil {
		for _, offer := range []string{"gzip, deflate, br, zstd", "gzip, deflate, br"} {
			got := ask(http.MethodGet, "/", "Accept-Encoding", offer)
			if got == nil || got.res.StatusCode != base.res.StatusCode {
				continue
			}
			coding := strings.ToLower(got.res.Header.Get("Content-Encoding"))
			if coding != "br" && coding != "zstd" {
				continue
			}
			if p.picks == nil {
				p.picks, p.tagSuffixes = map[string]bool{}, map[string]string{}
			}
			p.picks[coding] = true
			tag, packedTag := base.res.Header.Get("Etag"), got.res.Header.Get("Etag")
			switch {
			case strings.HasSuffix(tag, `"`) && strings.HasSuffix(packedTag, `"`) && strings.HasPrefix(packedTag, tag[:len(tag)-1]):
				if s := packedTag[len(tag)-1 : len(packedTag)-1]; reTagSuffix.MatchString(s) {
					p.tagSuffixes[coding] = s
				}
			case tag == "" && packedTag == "" && p.tagSuffix == "-gzip":
				// The base page has no ETag, the app's files do: what
				// it writes for gzip it writes for this coding too.
				p.tagSuffixes[coding] = "-" + coding
			}
			// The header of its stream, which a stored one copies.
			if coding == "br" {
				p.brWindow = brotliWindow(got.body)
			} else {
				p.zstdLike = readZstdFrame(got.body)
			}
		}
	}
	// A part of a file: nginx's 206 has no Accept-Ranges, which Caddy's,
	// Go's file server's and serve-static's keep.
	if base != nil && base.res.StatusCode == http.StatusOK && base.res.Header.Get("Accept-Ranges") != "" {
		if part := ask(http.MethodGet, "/", "Accept-Encoding", "identity", "Range", "bytes=0-0"); part != nil && part.res.StatusCode == http.StatusPartialContent {
			p.barePart = part.res.Header.Get("Accept-Ranges") == ""
		}
	}
	// The app's not-modified answer, for what it does to the headers that
	// are on its every other answer. nginx with gzip_vary and Express's
	// compression() write Vary: Accept-Encoding on every answer that has
	// a body and on no 304; with cors() beside it the 304 keeps Vary:
	// Origin. A trap's 304 with the whole Vary would be the one that
	// differs.
	if base == nil || base.res.Header.Get("Etag") == "" {
		return
	}
	same := ask(http.MethodGet, "/", "Accept-Encoding", "identity", "If-None-Match", base.res.Header.Get("Etag"))
	if same == nil || same.res.StatusCode != http.StatusNotModified {
		return
	}
	for k, v := range p.Ambient {
		if got := same.res.Header.Values(k); !slices.Equal(got, v) {
			if p.unchanged == nil {
				p.unchanged = map[string][]string{}
			}
			p.unchanged[k] = slices.Clone(got)
		}
	}
}

// lean is a writer whose not-modified answer has, of the headers on every
// answer, what the app's own not-modified answer has, and whose part of a
// file says that it takes ranges only where the app's part does.
type lean struct {
	http.ResponseWriter
	as       map[string][]string
	barePart bool
}

func (l lean) WriteHeader(code int) {
	if code == http.StatusPartialContent && l.barePart {
		l.Header().Del("Accept-Ranges")
	}
	if code == http.StatusNotModified {
		h := l.Header()
		for k, v := range l.as {
			if _, set := h[k]; !set {
				continue // not on this answer at all: nothing to make of it
			}
			h.Del(k)
			if len(v) > 0 {
				h[k] = slices.Clone(v)
			}
		}
	}
	l.ResponseWriter.WriteHeader(code)
}

// Unwrap gives a ResponseController the connection's own writer.
func (l lean) Unwrap() http.ResponseWriter { return l.ResponseWriter }

// lean gives an answer written here the 304 and the 206 of the app's own.
func (p *Parity) lean(w http.ResponseWriter) http.ResponseWriter {
	if p == nil || len(p.unchanged) == 0 && !p.barePart {
		return w
	}
	return lean{w, p.unchanged, p.barePart}
}

// BrowserCodings names the codings besides gzip the app gave a browser
// that offered them, as br and zstd.
func (p *Parity) BrowserCodings() []string {
	if p == nil {
		return nil
	}
	var codings []string
	for c := range p.picks {
		codings = append(codings, c)
	}
	slices.Sort(codings)
	return codings
}

// Compresses says for which media types the app was seen to compress its
// answers, for serve's line at start.
func (p *Parity) Compresses() []string {
	if p == nil {
		return nil
	}
	p.squeezeMu.RLock()
	defer p.squeezeMu.RUnlock()
	var kinds []string
	for k := range p.squeeze {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	return kinds
}

// CompressionCut says that the app took too long over serve's questions
// about compression, so that some went unasked.
func (p *Parity) CompressionCut() bool { return p != nil && p.squeezeCut }

// coded says an answer came compressed.
func coded(h http.Header) bool {
	e := h.Get("Content-Encoding")
	return e != "" && !strings.EqualFold(e, "identity")
}

// takesGzip says whether a request asks for gzip as nginx reads it, the
// strictest reader of the servers serve was compared with: gzip named in
// the first Accept-Encoding line, with no weight or with one above zero
// written as HTTP writes it. A request that another server would also
// compress, as one with gzip on a second line, or with x-gzip, gets its
// trap plain: what every trap was before serve learned compression.
func takesGzip(r *http.Request) bool {
	lines := r.Header.Values("Accept-Encoding")
	if len(lines) == 0 {
		return false
	}
	for _, part := range strings.Split(lines[0], ",") {
		name, params, weighted := strings.Cut(part, ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		if !weighted {
			return true
		}
		params = strings.TrimLeft(params, " ")
		return len(params) > 2 && (params[0] == 'q' || params[0] == 'Q') && params[1] == '=' && aboveZero(strings.TrimRight(params[2:], " "))
	}
	return false
}

// aboveZero says whether a weight is one HTTP allows, 0 to 1 with at most
// three decimals, and not zero.
func aboveZero(v string) bool {
	if v == "" || len(v) > 5 || v[0] != '0' && v[0] != '1' || len(v) > 1 && v[1] != '.' {
		return false
	}
	decimals := ""
	if len(v) > 2 {
		decimals = v[2:]
	}
	if strings.Trim(decimals, "0123456789") != "" {
		return false
	}
	return (v[0] == '1') == (strings.Trim(decimals, "0") == "")
}

// squeezer holds one of serve's own answers until it is whole, and sends
// it compressed if the app would have compressed one like it.
type squeezer struct {
	http.ResponseWriter
	p       *Parity
	r       *http.Request
	status  int
	body    bytes.Buffer
	flushed bool      // the headers were sent before the body, to have it go out chunked
	size    int       // of the body a HEAD's answer does not write, where no Content-Length says it
	coding  string    // gzip, br or zstd: what the app would send this client
	as      *squeezed // how the app compressed this very answer, where that is known: its ETag has the ending already
}

// sized tells the size of an answer's body before it is written, for a
// HEAD that writes none and has no Content-Length to say it: an answer
// sent chunked.
func sized(w http.ResponseWriter, n int) {
	if s, ok := w.(*squeezer); ok {
		s.size = n
	}
}

// squeezing gives an answer written here the compression of the app's own.
// Write the answer to the writer it returns, and call sent when it is
// whole. Where the app compresses nothing, or the client takes no gzip,
// that writer is w itself, and nothing is held back.
func (p *Parity) squeezing(w http.ResponseWriter, r *http.Request) (http.ResponseWriter, func()) {
	coding := p.coding(r)
	if coding == "" || p.plainVia && r.Header.Get("Via") != "" {
		return w, func() {}
	}
	p.squeezeMu.RLock()
	none := len(p.squeeze) == 0
	p.squeezeMu.RUnlock()
	if none {
		return w, func() {}
	}
	s := &squeezer{ResponseWriter: w, p: p, r: r, coding: coding}
	return s, s.send
}

// coding is how the app would compress its answer to r. Where it gave a
// browser zstd or br, it is Caddy or compression(): the one of those and
// gzip that r weighs most, zstd before br before gzip where they weigh the
// same. Else gzip where r takes it as nginx reads it. "" for none.
func (p *Parity) coding(r *http.Request) string {
	if p == nil {
		return ""
	}
	if len(p.picks) > 0 {
		lines := r.Header.Values("Accept-Encoding")
		if p.picks["zstd"] && len(lines) > 1 {
			lines = lines[:1] // Caddy reads the first line, where Node joins them
		}
		best, most := "", 0.0
		for _, c := range []string{"zstd", "br", "gzip"} {
			if q := weight(lines, c); (c == "gzip" || p.picks[c]) && q > most {
				best, most = c, q
			}
		}
		return best // as the app reads the offer, which is not nginx
	}
	if takesGzip(r) {
		return "gzip"
	}
	return ""
}

// weight is the weight lines of Accept-Encoding give a coding: 1 where it
// is named with none, 0 where it is not named or its weight is not one
// HTTP allows.
func weight(lines []string, coding string) float64 {
	for _, line := range lines {
		for _, part := range strings.Split(line, ",") {
			name, params, weighted := strings.Cut(part, ";")
			if !strings.EqualFold(strings.TrimSpace(name), coding) {
				continue
			}
			if !weighted {
				return 1
			}
			params = strings.TrimSpace(params)
			if len(params) < 3 || params[0] != 'q' && params[0] != 'Q' || params[1] != '=' {
				return 0
			}
			v := strings.TrimSpace(params[2:])
			if !aboveZero(v) {
				return 0
			}
			q, _ := strconv.ParseFloat(v, 64)
			return q
		}
	}
	return 0
}

func (s *squeezer) WriteHeader(status int) {
	if s.status == 0 {
		s.status = status
	}
}

func (s *squeezer) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.body.Write(b)
}

// Flush is asked for by an answer that must go out chunked however short:
// it is done when the answer is sent.
func (s *squeezer) Flush() { s.flushed = true }

// Unwrap gives a ResponseController the connection's own deadlines.
func (s *squeezer) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// fits says how the app would compress an answer with the headers set so
// far, of this status and size, or nil if it would not. lengthSet says the
// answer has a Content-Length: one without is sent chunked, which the app
// compresses whatever its size, if it was seen to.
func (s *squeezer) fits(status, size int, lengthSet bool) *squeezed {
	h := s.ResponseWriter.Header()
	s.p.squeezeMu.RLock()
	defer s.p.squeezeMu.RUnlock()
	z := s.p.squeeze[mediaTypeOf(h.Get("Content-Type"))]
	// nginx compresses answers of these three statuses and no other; a
	// trap or a not-found answer has no other that would carry a body
	// worth compressing.
	if !packs(z, status, size, lengthSet) || coded(h) {
		return nil
	}
	if s.r.Method == http.MethodHead && !z.head {
		return nil // the app's answer to a HEAD is the plain one's
	}
	now := *z // as it is known now: the app's answers go on teaching
	return &now
}

// packs says whether the app compresses an answer of this status and size
// of a type it was seen to compress as z says. Hold squeezeMu to call it.
func packs(z *squeezed, status, size int, lengthSet bool) bool {
	// nginx compresses answers of these three statuses and no other; a
	// trap or a not-found answer has no other that would carry a body
	// worth compressing.
	if z == nil || size <= 0 || status != http.StatusOK && status != http.StatusForbidden && status != http.StatusNotFound {
		return false
	}
	return z.from >= 0 && size >= z.from || z.seen > 0 && size >= z.seen || z.least > 0 && size >= z.least && status == http.StatusOK || !lengthSet && z.chunked
}

// knownStart is where the app's compressor starts by default, as its signs
// tell which one it is, and its name; 0 where they tell none. Each was
// measured, compressing a file of each size with what it does by default:
// Caddy's encode from 513 bytes, Apache's mod_deflate from 69, Express's
// compression() from 1024, as Go's gzhttp and Traefik's compress do too.
// Not nginx's gzip: its 20 is often set otherwise, gzip_min_length 256 or
// 1000, and its not-found page, of 150 bytes or so, shows most of it. It
// is taken for answers of 200 alone: Apache leaves its own error pages
// plain whatever their size. Hold squeezeMu, or call it before serving.
func (p *Parity) knownStart() (int, string) {
	z := p.asked()
	switch {
	case z == nil:
		return 0, ""
	case p.tagSuffix == "-gzip" && p.suffixMatches:
		return 513, "Caddy's encode"
	case p.tagSuffix == "-gzip":
		return 69, "Apache's mod_deflate"
	case !z.head && z.noLength && !z.weakens && !z.dropsETag && p.tagSuffix == "":
		return 1024, "Express's compression()"
	}
	return 0, ""
}

// CompressesFrom is where the app is taken to start compressing by its
// compressor's default, and which compressor it is taken for: 0 where
// that is not known, or an answer at start said otherwise.
func (p *Parity) CompressesFrom() (int, string) {
	if p == nil {
		return 0, ""
	}
	p.squeezeMu.RLock()
	defer p.squeezeMu.RUnlock()
	for _, z := range p.squeeze {
		if z.least > 0 {
			return p.knownStart()
		}
	}
	return 0, ""
}

// sizedVary takes Accept-Encoding out of the Vary of an answer that the
// app would not compress, where it names it on those it would alone, as
// nginx's gzip_vary does: a small file has none. lengthSet says the answer
// goes out with a Content-Length.
func (p *Parity) sizedVary(h http.Header, status, size int, lengthSet bool) {
	if p == nil || !namesEncoding(h) {
		return
	}
	p.squeezeMu.RLock()
	z := p.squeeze[mediaTypeOf(h.Get("Content-Type"))]
	keep := !p.varySized || packs(z, status, size, lengthSet)
	p.squeezeMu.RUnlock()
	if keep {
		return
	}
	var kept []string
	for _, v := range h.Values("Vary") {
		var names []string
		for _, n := range strings.Split(v, ",") {
			if n = strings.TrimSpace(n); n != "" && !strings.EqualFold(n, "Accept-Encoding") {
				names = append(names, n)
			}
		}
		if len(names) > 0 {
			kept = append(kept, strings.Join(names, ", "))
		}
	}
	h.Del("Vary")
	if len(kept) > 0 {
		h["Vary"] = kept
	}
}

// reTagSuffix is what a compressor may write at the end of an ETag: a dash
// and a short name.
var reTagSuffix = regexp.MustCompile(`^-[a-z0-9]{1,12}$`)

// unsuffixed is the request with the ETags its If-None-Match names
// written as the file's, where the app answers so: a request for gzip that
// names the ETag of a compressed answer gets the 304 of the file, as
// Caddy's encode sends it. Elsewhere it is the request.
func (p *Parity) unsuffixed(r *http.Request) *http.Request {
	if p == nil || !p.suffixMatches {
		return r
	}
	suffix := p.tagSuffix
	if c := p.coding(r); c == "" {
		return r
	} else if c != "gzip" {
		suffix = p.tagSuffixes[c]
	}
	if suffix == "" {
		return r
	}
	inm := r.Header.Values("If-None-Match")
	if len(inm) == 0 {
		return r
	}
	var tags []string
	changed := false
	for _, line := range inm {
		for _, tag := range strings.Split(line, ",") {
			tag = strings.TrimSpace(tag)
			if at := len(tag) - len(suffix) - 1; strings.HasSuffix(tag, suffix+`"`) && at > 0 {
				tag, changed = tag[:at]+`"`, true
			}
			tags = append(tags, tag)
		}
	}
	if !changed {
		return r
	}
	r = r.Clone(r.Context())
	r.Header.Set("If-None-Match", strings.Join(tags, ", "))
	return r
}

// namesEncoding says whether an answer's Vary names Accept-Encoding.
func namesEncoding(h http.Header) bool {
	for _, v := range h.Values("Vary") {
		for _, n := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(n), "Accept-Encoding") {
				return true
			}
		}
	}
	return false
}

// whole is the request without the part it asks for, where the file will
// go out compressed and the app was seen to answer such a request with the
// whole file, compressed, as nginx's gzip does. Where it was not, the part
// goes out plain, as Caddy sends it.
func whole(w http.ResponseWriter, r *http.Request, size int) *http.Request {
	s, held := w.(*squeezer)
	if !held || r.Header.Get("Range") == "" {
		return r
	}
	if z := s.fits(http.StatusOK, size, true); z == nil || !z.whole {
		return r
	}
	r = r.Clone(r.Context())
	r.Header.Del("Range")
	r.Header.Del("If-Range")
	return r
}

// send writes the answer that was held: as it was written, or compressed
// as the app compresses an answer of its type, status and size.
func (s *squeezer) send() {
	w, h := s.ResponseWriter, s.ResponseWriter.Header()
	if s.status == 0 {
		return // nothing was written: the server answers as it would have
	}
	// A HEAD answer has no body to measure: its Content-Length says what
	// the GET's would be.
	size, lengthSet := max(s.body.Len(), s.size), false
	if n, err := strconv.Atoi(h.Get("Content-Length")); err == nil {
		size, lengthSet = n, true
	}
	z := s.as
	if z == nil {
		z = s.fits(s.status, size, lengthSet)
	}
	if z == nil {
		w.WriteHeader(s.status)
		if s.flushed {
			http.NewResponseController(w).Flush()
		}
		if s.body.Len() > 0 {
			w.Write(s.body.Bytes())
		}
		return
	}
	var packed bytes.Buffer
	suffix := s.p.tagSuffix
	switch s.coding {
	case "br":
		packed.Write(storedBrotli(s.body.Bytes(), s.p.brWindow))
		suffix = s.p.tagSuffixes["br"]
	case "zstd":
		packed.Write(storedZstd(s.body.Bytes(), s.p.zstdLike))
		suffix = s.p.tagSuffixes["zstd"]
	default:
		zw, _ := gzip.NewWriterLevel(&packed, z.level)
		zw.OS, zw.ModTime = z.os, z.stamp
		zw.Write(s.body.Bytes())
		zw.Close()
	}
	h.Set("Content-Encoding", cmp.Or(s.coding, "gzip"))
	if len(z.vary) > 0 {
		h["Vary"] = z.vary
	}
	switch tag := h.Get("Etag"); {
	case s.as != nil:
	case z.dropsETag:
		h.Del("Etag")
	case z.weakens && tag != "" && !strings.HasPrefix(tag, "W/"):
		h.Set("Etag", "W/"+tag)
	case suffix != "" && strings.HasSuffix(tag, `"`) && len(tag) > 1 && !(s.p.suffixMatches && strings.HasPrefix(tag, "W/")): // Caddy's encode leaves a weak tag as it is, Apache's mod_deflate does not
		h.Set("Etag", tag[:len(tag)-1]+suffix+`"`)
	}
	if z.dropsRanges {
		h.Del("Accept-Ranges")
	}
	head := s.r.Method == http.MethodHead
	if z.noLength {
		h.Del("Content-Length")
	} else if !head || s.body.Len() > 0 {
		h.Set("Content-Length", strconv.Itoa(packed.Len()))
	} else {
		h.Del("Content-Length") // what the body would come to compressed is not known without it
	}
	w.WriteHeader(s.status)
	if z.noLength {
		http.NewResponseController(w).Flush() // the headers first, so that the body goes out chunked however short
	}
	if !head {
		w.Write(packed.Bytes())
	}
}
