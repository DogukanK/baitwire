package guard

import (
	"net/http"
	"strings"
)

// Next.js writes headers on the pages it renders, its not-found page and
// the home page among them, that none of its other answers carry: not a
// file of public/, a redirect, nor a route handler's JSON. So what those
// two pages share is not what every answer of the app has, and a trap that
// wore it would be the one file with an X-Powered-By. Measured against
// Next.js 15.5 and 16.5 under next start.

// nextPage tells the headers of a page Next.js rendered. An app that turns
// X-Powered-By off, or renders each page anew, has one of the others.
func nextPage(h http.Header) bool {
	if h.Get("X-Powered-By") == "Next.js" || strings.Contains(strings.ToLower(h.Get("Vary")), "next-router-state-tree") {
		return true
	}
	for k := range h {
		if strings.HasPrefix(k, "X-Nextjs-") {
			return true
		}
	}
	return false
}

// DropPageHeaders takes from h, the headers of a page, those that Next.js
// puts on its pages alone, and returns it. Those of any other app stay.
func DropPageHeaders(h http.Header) http.Header {
	if !nextPage(h) {
		return h
	}
	dropPage(h)
	return h
}

func dropPage(h http.Header) {
	if h.Get("X-Powered-By") == "Next.js" {
		h.Del("X-Powered-By")
	}
	for k := range h {
		if strings.HasPrefix(k, "X-Nextjs-") {
			h.Del(k)
		}
	}
	// One the app sets on every answer in its next.config stays.
	if c := h.Get("Cache-Control"); strings.HasPrefix(c, "s-maxage=") || strings.HasPrefix(c, "private, no-cache, no-store") {
		h.Del("Cache-Control")
	}
	h.Del("Vary")
}

// nextTrap takes from a trap's headers what only a page of a Next.js app
// has, its form of ETag too; a file's is the plan's to give.
func (p *Parity) nextTrap(h http.Header) {
	dropPage(h)
	if !reMtimeETag.MatchString(h.Get("Etag")) {
		h.Del("Etag")
	}
}

// nextRoute gives the locked endpoint, which stands for a route handler,
// the Vary that one has: the one on the pages of the App Router.
func (p *Parity) nextRoute(h http.Header) {
	if p == nil || h.Get("Vary") != "" {
		return
	}
	if vary := p.rootHeader["Vary"]; strings.Contains(strings.ToLower(strings.Join(vary, ",")), "next-router-state-tree") {
		h["Vary"] = vary
	}
}
