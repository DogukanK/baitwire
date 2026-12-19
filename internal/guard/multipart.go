package guard

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
)

// An answer of several parts of a file is written differently by each
// file server. Go's code, which Caddy and Go's file server use too, writes
// the first boundary at once, a boundary of 60 hex digits, and
// Content-Range before Content-Type. nginx writes a blank line first, a
// boundary of 20 digits that counts up with each such answer, and
// Content-Type first. Apache writes a blank line first, a boundary of 16
// hex digits that stays the same for a server process, and "Content-type"
// and "Content-range" so spelled. A trap's answer of several parts is
// written as the app's was, where its form is one of those.

// partsForm is the form of the app's own answer of several parts.
type partsForm struct {
	lead     string   // what comes before the first boundary
	tail     string   // what comes after the last one
	names    []string // the part headers' names, as spelled, in their order
	count    *atomic.Uint64
	width    int    // a boundary that counts, nginx's: its digits
	boundary string // a boundary that stays, Apache's
}

var (
	reCountBoundary = regexp.MustCompile(`^[0-9]{10,30}$`)
	reHexBoundary   = regexp.MustCompile(`^[0-9a-f]{8,32}$`)
)

// learnPartsForm reads the form of the app's answer of two parts, with
// the Content-Type it had. nil where it is Go's own, or none known here.
func learnPartsForm(contentType string, body []byte) *partsForm {
	_, params, err := mime.ParseMediaType(contentType)
	b := params["boundary"]
	if err != nil || b == "" {
		return nil
	}
	f := &partsForm{}
	switch {
	case reCountBoundary.MatchString(b):
		n, err := strconv.ParseUint(b, 10, 64)
		if err != nil {
			return nil
		}
		f.count, f.width = &atomic.Uint64{}, len(b)
		f.count.Store(n)
	case reHexBoundary.MatchString(b):
		f.boundary = b
	default:
		return nil // Go's, or another of no form known here
	}
	// lead --B\r\n headers \r\n\r\n data \r\n--B\r\n ... \r\n--B-- tail
	first := bytes.Index(body, []byte("--"+b+"\r\n"))
	end := bytes.LastIndex(body, []byte("\r\n--"+b+"--"))
	if first < 0 || end < first {
		return nil
	}
	f.lead, f.tail = string(body[:first]), string(body[end+len("\r\n--"+b+"--"):])
	if strings.Trim(f.lead, "\r\n") != "" || strings.Trim(f.tail, "\r\n") != "" {
		return nil
	}
	head := body[first+len("--"+b+"\r\n"):]
	stop := bytes.Index(head, []byte("\r\n\r\n"))
	if stop < 0 {
		return nil
	}
	for _, line := range strings.Split(string(head[:stop]), "\r\n") {
		name, _, ok := strings.Cut(line, ": ")
		if !ok {
			return nil
		}
		f.names = append(f.names, name)
	}
	if len(f.names) != 2 || !strings.EqualFold(f.names[0], "Content-Type") && !strings.EqualFold(f.names[0], "Content-Range") ||
		strings.EqualFold(f.names[0], f.names[1]) || !strings.EqualFold(f.names[1], "Content-Type") && !strings.EqualFold(f.names[1], "Content-Range") {
		return nil
	}
	// The form must give back the app's own body: else it is not this one.
	parts, err := readParts(b, body)
	if err != nil || len(parts) != 2 || !bytes.Equal(f.write(b, parts), body) {
		return nil
	}
	return f
}

// filePart is one part of an answer of several: its headers and its bytes.
type filePart struct {
	header textproto.MIMEHeader
	data   []byte
}

// readParts reads an answer of several parts with boundary b.
func readParts(b string, body []byte) ([]filePart, error) {
	r := multipart.NewReader(bytes.NewReader(body), b)
	var parts []filePart
	for {
		p, err := r.NextRawPart()
		if err == io.EOF {
			return parts, nil
		}
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(p)
		if err != nil {
			return nil, err
		}
		parts = append(parts, filePart{header: p.Header, data: data})
	}
}

// next is the boundary for the next answer of several parts.
func (f *partsForm) next() string {
	if f.count != nil {
		return fmt.Sprintf("%0*d", f.width, f.count.Add(1))
	}
	return f.boundary
}

// write is an answer of parts in this form, with boundary b.
func (f *partsForm) write(b string, parts []filePart) []byte {
	var out bytes.Buffer
	out.WriteString(f.lead)
	for i, p := range parts {
		if i > 0 {
			out.WriteString("\r\n")
		}
		out.WriteString("--" + b + "\r\n")
		for _, name := range f.names {
			out.WriteString(name + ": " + p.header.Get(name) + "\r\n")
		}
		out.WriteString("\r\n")
		out.Write(p.data)
	}
	out.WriteString("\r\n--" + b + "--" + f.tail)
	return out.Bytes()
}

// partsWriter holds back an answer of several parts that Go's code
// writes, to write it in the app's form when it is whole. For a HEAD, Go's
// code is asked as for a GET, and the server drops the body.
type partsWriter struct {
	http.ResponseWriter
	form   *partsForm
	held   bool
	status int
	body   bytes.Buffer
}

func (w *partsWriter) WriteHeader(code int) {
	if w.status != 0 {
		return
	}
	w.status = code
	if code == http.StatusPartialContent && strings.HasPrefix(w.Header().Get("Content-Type"), "multipart/byteranges") {
		w.held = true
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *partsWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.held {
		return w.body.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

func (w *partsWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// done writes what was held back, in the app's form.
func (w *partsWriter) done() {
	if !w.held {
		return
	}
	h := w.Header()
	_, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	parts, err2 := readParts(params["boundary"], w.body.Bytes())
	body := w.body.Bytes()
	if err == nil && err2 == nil && len(parts) > 1 {
		b := w.form.next()
		body = w.form.write(b, parts)
		h.Set("Content-Type", "multipart/byteranges; boundary="+b)
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.ResponseWriter.WriteHeader(w.status)
	w.ResponseWriter.Write(body)
}

// asGET is r as a GET, for a HEAD whose answer of several parts must be
// written to be measured. The answer to it has the GET's headers, which
// Go's code gives a HEAD too, and its body goes nowhere.
func asGET(r *http.Request) *http.Request {
	g := r.Clone(r.Context())
	g.Method = http.MethodGet
	return g
}
