package guard

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What a file server does with a Range that it will not answer with the
// part asked for is its own. nginx sends its error page for a range past
// the file's end and for one it cannot read, and the whole file for a unit
// it does not know. Go's file server, which Caddy uses, refuses both in a
// line of text. serve-static sends the whole file for a range it cannot
// read and for two parts. In a list, nginx and serve-static pass over a
// part that ends before it starts, and serve-static over one it cannot
// read, where Go refuses the list. A file trap is written by Go's file
// code, so at start serve asks the app's base page for a range of each
// kind, and a trap follows what the app did.

// The kinds of Range that file servers were seen to answer differently.
const (
	rangePast     = "past"     // no part of it is in the file
	rangeReversed = "reversed" // it ends before it starts
	rangeNothing  = "nothing"  // the last bytes, none of them
	rangeLong     = "long"     // the last bytes, more of them than the file has
	rangeUnread   = "unread"   // not to be read as a range of bytes
	rangeUnit     = "unit"     // of another unit than bytes
	rangeCase     = "case"     // of bytes, written in another case
	rangeParts    = "parts"    // more than one part
	rangeLoose    = "loose"    // read by Go's code, and not as a range is written: a list with nothing between two commas, a number with a sign
	rangeSpaced   = "spaced"   // with a space or a sign in it, which Apache reads as no Range at all

	rangeAmongUnread   = "unread among others"   // a list with a part that is not to be read
	rangeAmongReversed = "reversed among others" // a list with a part that ends before it starts
)

// ranged is what the app's file server did with a Range of one kind.
type ranged struct {
	status  int         // 200: the whole file; 206: the part, or the parts; 416: refused, with what follows
	header  http.Header // of the refusal
	body    []byte      // of the refusal
	chunked bool        // the refusal came in chunks, with no Content-Length: Apache's way
}

// rangeWait is how long serve's questions about ranges may take in all.
var rangeWait = 10 * time.Second

// LearnRanges asks the app's base page, if it is a file that takes ranges,
// for a range of each kind, and keeps what the app did with it. A kind it
// got another answer to than the three above, a trap answers as Go's file
// code does. Where the app gave no answer to one of the questions, or took
// too long over them, none of it is kept: a server known by half is one
// that no file server is.
func (p *Parity) LearnRanges(ctx context.Context, upstream *url.URL, c *http.Client) {
	ctx, cancel := context.WithTimeout(ctx, rangeWait)
	defer cancel()
	asked := false
	defer func() { p.rangesCut = asked && p.ranges == nil }()
	ask := func(rng string) (*http.Response, []byte) {
		u := *upstream
		u.Path = strings.TrimSuffix(u.Path, "/") + "/"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, nil
		}
		req.Header.Set("Accept-Encoding", "identity")
		if rng != "" {
			req.Header.Set("Range", rng)
		}
		res, err := c.Do(req)
		if err != nil {
			return nil, nil
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
		if err != nil || len(body) > 1<<20 {
			return nil, nil
		}
		return res, body
	}
	base, whole := ask("")
	if base == nil || base.StatusCode != http.StatusOK || base.Header.Get("Accept-Ranges") == "" || base.ContentLength != int64(len(whole)) || len(whole) < 3 {
		return
	}
	asked = true
	size := len(whole)
	n := strconv.Itoa
	seen := map[string]*ranged{}
	var form *partsForm
	for _, q := range []struct{ kind, rng string }{
		{rangePast, "bytes=" + n(size+10) + "-"},
		{rangeReversed, "bytes=1-0"},
		{rangeNothing, "bytes=-0"},
		{rangeLong, "bytes=-" + n(size+1)},
		{rangeUnread, "bytes=a-b"},
		{rangeUnit, "items=0-0"},
		{rangeCase, "BYTES=0-0"},
		{rangeParts, "bytes=0-0,2-2"},
		{rangeLoose, "bytes=0-0,"},
		{rangeAmongUnread, "bytes=0-0,a-b"},
		{rangeAmongReversed, "bytes=0-0,2-1"},
		{rangeSpaced, "bytes= 0-0"},
	} {
		res, body := ask(q.rng)
		if res == nil {
			return
		}
		switch res.StatusCode {
		case http.StatusOK:
			if len(body) == size {
				seen[q.kind] = &ranged{status: http.StatusOK}
			}
		case http.StatusPartialContent:
			// Two parts in one answer of two parts, and the one part of a
			// list where the other was passed over, or it is no way known here.
			among := q.kind == rangeAmongUnread || q.kind == rangeAmongReversed
			if q.kind == rangeParts && !strings.HasPrefix(res.Header.Get("Content-Type"), "multipart/byteranges") || among && res.Header.Get("Content-Range") != "bytes 0-0/"+n(size) {
				continue
			}
			seen[q.kind] = &ranged{status: http.StatusPartialContent}
			if q.kind == rangeParts {
				form = learnPartsForm(res.Header.Get("Content-Type"), body)
			}
		case http.StatusRequestedRangeNotSatisfiable:
			seen[q.kind] = &ranged{status: res.StatusCode, header: res.Header.Clone(), body: body, chunked: res.ContentLength < 0}
		}
	}
	// serve-static answers parts that touch or overlap as the one part they make.
	res, _ := ask("bytes=0-0,1-1")
	if res == nil {
		return
	}
	joins := res.StatusCode == http.StatusPartialContent && res.Header.Get("Content-Range") == "bytes 0-1/"+n(size)
	// nginx counts 256 bytes for each part beside its own, and sends the
	// whole file where that is 4096 more than the file: so many parts of
	// one byte each say whether the app counts so. Not asked of a large
	// file, where it would take a header of thousands of parts.
	costly := false
	if k := (size+partsSlack)/(partCost+1) + 1; k <= 64 && 2*k <= size {
		var list []string
		for i := range k {
			list = append(list, n(2*i)+"-"+n(2*i))
		}
		res, body := ask("bytes=" + strings.Join(list, ","))
		if res == nil {
			return
		}
		costly = res.StatusCode == http.StatusOK && len(body) == size && seen[rangeParts] != nil && seen[rangeParts].status == http.StatusPartialContent
	}
	// Go's code takes a list of more than 200 parts for no Range; nginx
	// and serve-static read it.
	res, _ = ask("bytes=" + strings.Repeat(n(size+10)+"-,", maxParts) + n(size+10) + "-")
	if res == nil {
		return
	}
	p.ranges, p.rangeBase, p.joinsParts, p.costlyParts, p.partsForm = seen, base.Header.Clone(), joins, costly, form
	p.readsLong = res.StatusCode == http.StatusRequestedRangeNotSatisfiable
}

// RangesCut says that the app gave no answer to one of serve's questions
// about ranges, or took too long over them: a file trap then answers a
// range as Go's file code does.
func (p *Parity) RangesCut() bool { return p != nil && p.rangesCut }

// refusal is the app's own refusal of a range past the file's end, for a
// Range that Go's code refuses; nil if it was not seen to refuse one.
func (p *Parity) refusal() *ranged {
	if did := p.ranges[rangePast]; did != nil && did.status == http.StatusRequestedRangeNotSatisfiable {
		return did
	}
	return nil
}

// What nginx counts for each part of a Range of more than one, and how far
// over the file's size the sum may go.
const (
	partCost   = 256
	partsSlack = 4096
)

// piece is one part of a Range: length bytes from start. long is for the
// last bytes where more were asked for than the file has.
type piece struct {
	start, length int64
	long          bool
}

// maxParts is how many parts of a Range Go's file code reads: one of more
// it takes for no Range at all, and sends the whole file. nginx and
// serve-static read a list of any length; a trap behind one of them reads
// mostParts, and takes a longer one as Go's code does.
// shortcut: Go's default; GODEBUG=httpservecontentmaxranges sets another.
const (
	maxParts  = 200
	mostParts = 1000
)

// rangeKinds reads a Range header as Go's file code does, for a file of
// size bytes, and says which of the kinds above it is, in the order in
// which they decide the answer; none for one that every file server
// answers with the part asked for, and for one of more than most parts.
// Its parts are those that lie in the file.
func rangeKinds(h string, size int64, most int) (kinds []string, parts []piece) {
	const b = "bytes="
	if !strings.HasPrefix(h, b) {
		if len(h) >= len(b) && strings.EqualFold(h[:len(b)], b) {
			return []string{rangeCase}, nil
		}
		return []string{rangeUnit}, nil
	}
	if strings.Count(h, ",") >= most {
		return nil, nil
	}
	past, loose, unread, reversed, single := false, false, false, false, ""
	fields := strings.Split(h[len(b):], ",")
	alone := len(fields) == 1
	for _, f := range fields {
		f = strings.Trim(f, " \t")
		if f == "" {
			loose = loose || !alone // a list of nothing at all is no Range to any of the three
			continue
		}
		loose = loose || strings.Contains(f, "+")
		start, end, ok := strings.Cut(f, "-")
		if !ok {
			unread = true
			continue
		}
		start, end = strings.Trim(start, " \t"), strings.Trim(end, " \t")
		if start == "" {
			// The last bytes of the file.
			i, err := strconv.ParseInt(end, 10, 64)
			if end == "" || end[0] == '-' || i < 0 || err != nil {
				unread = true
				continue
			}
			switch {
			case i == 0:
				single = rangeNothing
			case i > size:
				single = rangeLong
			}
			parts = append(parts, piece{size - min(i, size), min(i, size), i > size})
			continue
		}
		i, err := strconv.ParseInt(start, 10, 64)
		if err != nil || i < 0 {
			unread = true
			continue
		}
		if i >= size {
			past = true
			continue
		}
		last := size - 1
		if end != "" {
			j, err := strconv.ParseInt(end, 10, 64)
			if err != nil {
				unread = true
				continue
			}
			if i > j {
				reversed = true
				continue
			}
			last = min(j, last)
		}
		parts = append(parts, piece{start: i, length: last - i + 1})
	}
	switch {
	case unread && alone:
		return []string{rangeUnread}, nil
	case reversed && alone:
		return []string{rangeReversed}, nil
	}
	if loose {
		kinds = append(kinds, rangeLoose)
	}
	if unread {
		kinds = append(kinds, rangeAmongUnread)
	}
	if reversed {
		kinds = append(kinds, rangeAmongReversed)
	}
	switch {
	case len(parts) == 0 && past:
		kinds = append(kinds, rangePast)
	case len(parts) == 1 && single != "":
		// Alone, or beside parts past the end, which every server passes
		// over: the last bytes, none or more than the file has, decide.
		kinds = append(kinds, single)
	case len(parts) > 1:
		kinds = append(kinds, rangeParts)
	}
	return kinds, parts
}

// rangeKind is the first of a Range's kinds, the one that decides first,
// or "" if it is of none.
func rangeKind(h string, size int64) (kind string, parts []piece) {
	kinds, parts := rangeKinds(h, size, maxParts)
	if len(kinds) == 0 {
		return "", parts
	}
	return kinds[0], parts
}

// written is a Range of the parts.
func written(parts []piece) string {
	list := make([]string, len(parts))
	for i, s := range parts {
		list[i] = strconv.FormatInt(s.start, 10) + "-" + strconv.FormatInt(s.start+s.length-1, 10)
		switch {
		case s.length == 0:
			list[i] = "-0" // the last no bytes: the one part of none
		case s.long:
			list[i] = "-" + strconv.FormatInt(s.length+1, 10)
		}
	}
	return "bytes=" + strings.Join(list, ",")
}

// joined is the one part that parts make where each touches or overlaps
// another, as serve-static joins them; ok is false where they make more.
func joined(parts []piece) (one piece, ok bool) {
	sorted := slices.Clone(parts)
	slices.SortFunc(sorted, func(a, b piece) int { return int(a.start - b.start) })
	one = sorted[0]
	for _, s := range sorted[1:] {
		if s.start > one.start+one.length {
			return piece{}, false
		}
		one.length = max(one.length, s.start+s.length-one.start)
	}
	return one, true
}

// ranging is the request as Go's file code must be asked for the answer
// that the app's file server gives to its Range, for a file of size bytes;
// and, where that answer is a refusal, the app's own, to write in place of
// Go's.
func (p *Parity) ranging(r *http.Request, size int) (*http.Request, *ranged) {
	h := r.Header.Get("Range")
	if p == nil || p.ranges == nil || h == "" || size == 0 {
		return r, nil
	}
	set := func(v string) {
		r = r.Clone(r.Context())
		if v == "" {
			r.Header.Del("Range")
		} else {
			r.Header.Set("Range", v)
		}
	}
	none := "bytes=" + strconv.Itoa(size) + "-" // which Go's code refuses
	most := maxParts
	if p.readsLong {
		most = mostParts
	}
	kinds, parts := rangeKinds(h, int64(size), most)
	if did := p.ranges[rangeSpaced]; did != nil && did.status == http.StatusOK && len(h) > len("bytes=") && strings.EqualFold(h[:len("bytes=")], "bytes=") && strings.ContainsAny(h[len("bytes="):], " \t+") {
		set("") // Apache reads a space or a sign as no Range: the whole file
		return r, nil
	}
	if did := p.ranges[rangeCase]; len(kinds) == 1 && kinds[0] == rangeCase && did != nil && did.status == http.StatusPartialContent {
		h = "bytes=" + h[len("bytes="):] // read whatever its case, as nginx reads it
		set(h)
		kinds, parts = rangeKinds(h, int64(size), most)
	}
	// asked is the request for Go's code, where no kind decided otherwise.
	// A list longer than Go's code reads, which the app reads, is written
	// for it as the parts that lie in the file: none is a refusal, and more
	// of them than Go's code reads come as the whole file, as nginx sends
	// so many parts of a small file and serve-static any two.
	asked := func() (*http.Request, *ranged) {
		if n := strings.Count(r.Header.Get("Range"), ","); n >= maxParts && n < most {
			switch {
			case len(parts) == 0:
				set(none)
			case len(parts) <= maxParts:
				set(written(parts))
			default:
				set("")
			}
		}
		return r, p.refusal() // if Go's code refuses it, then as the app refuses
	}
	for _, kind := range kinds {
		did := p.ranges[kind]
		if kind == rangeParts {
			// The last no bytes, among other parts, to a server that sends
			// the whole file for them alone, as Apache does: the whole file.
			if did := p.ranges[rangeNothing]; did != nil && did.status == http.StatusOK && slices.ContainsFunc(parts, func(s piece) bool { return s.length == 0 }) {
				set("")
				return r, nil
			}
			// The last no bytes, among other parts: nothing to a server that
			// refuses it alone, and a part of no bytes to Go's code. So with
			// more of the last bytes than the file has, which to Go's code
			// is the whole file.
			refuses := func(kind string) bool {
				did := p.ranges[kind]
				return did != nil && did.status == http.StatusRequestedRangeNotSatisfiable
			}
			nothing := func(s piece) bool {
				return s.length == 0 && refuses(rangeNothing) || s.long && refuses(rangeLong)
			}
			if i := slices.IndexFunc(parts, nothing); i >= 0 {
				kind := rangeNothing
				if parts[i].long {
					kind = rangeLong
				}
				parts = slices.DeleteFunc(parts, nothing)
				if len(parts) == 0 {
					set(none)
					return r, p.ranges[kind]
				}
				set(written(parts))
			}
			if p.joinsParts {
				// More of the last bytes than the file has are the whole
				// file to Go's code, written so or as from its start.
				if one, ok := joined(parts); ok {
					set(written([]piece{one}))
					return r, nil
				}
			}
			if len(parts) < 2 {
				return asked()
			}
			// More than the file comes whole, from each of the three: Go's
			// code sends it so.
			var sum int64
			for _, s := range parts {
				sum += s.length
			}
			if p.costlyParts && sum+int64(len(parts))*partCost > int64(size)+partsSlack {
				set("")
				return r, nil
			}
		}
		status := 0
		if did != nil {
			status = did.status
		}
		switch {
		case status == http.StatusOK:
			set("")
			return r, nil
		case status == http.StatusRequestedRangeNotSatisfiable:
			set(none)
			return r, did
		case kind != rangeAmongUnread && kind != rangeAmongReversed:
			// Answered as asked, or not seen: the next kind decides, and
			// Go's code after the last.
		case status != http.StatusPartialContent:
			return asked() // not seen: Go's code refuses the list
		case len(parts) == 0:
			set(none)
			return r, p.refusal()
		default:
			// The app passes over such a part and answers the others, where
			// Go's code refuses the list: it is asked for the others.
			set(written(parts))
			return p.ranging(r, size)
		}
	}
	return asked()
}

// refuse makes of a file trap's headers those of the app's refusal of a
// range, for a trap of size bytes. Of what the trap has, only what the
// app's refusal has too stays, with the trap's own value: its ETag and
// date, a request's id. What the refusal has otherwise than the app's
// file comes from the refusal, but not what belongs to the one answer
// that was asked at start: a cookie, an age, a request's id.
func (p *Parity) refuse(h http.Header, did *ranged, size int) {
	for k := range h {
		if _, kept := did.header[k]; !kept {
			delete(h, k)
		}
	}
	for k, v := range did.header {
		_, own := h[k]
		_, varies := p.varying[k]
		switch {
		case k == "Content-Range":
			h.Set(k, "bytes */"+strconv.Itoa(size))
		case k == "Content-Type":
			h[k] = slices.Clone(v)
		case perAnswer[k] || varies:
			// The trap's own, if it has one.
		case !own || !slices.Equal(p.rangeBase[k], v):
			h[k] = slices.Clone(v)
		}
	}
	if did.chunked {
		h.Del("Content-Length")
	} else {
		h.Set("Content-Length", strconv.Itoa(len(did.body)))
	}
}
