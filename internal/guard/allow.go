package guard

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strings"
	"unicode"
)

// Allowed is one entry of an allow file: a client that goes straight to
// the app, and the operator's word on what it is.
type Allowed struct {
	Prefix netip.Prefix `json:"-"`
	Client string       `json:"client"` // the address, or the range as a CIDR
	Note   string       `json:"note,omitempty"`
}

const (
	maxAllowFile = 1 << 20 // bytes of an allow file
	maxAllowed   = 4096    // its entries: each request is held against every one
)

// AllowState is what the admin listener says of the allow list.
type AllowState struct {
	File     string    `json:"file,omitempty"`     // Config.AllowFile
	Entries  []Allowed `json:"entries"`            // the file's, as last read
	Flag     []string  `json:"flag,omitempty"`     // Config.Allow
	Released []string  `json:"released,omitempty"` // clients above normal that the file read just now covers
	Error    string    `json:"error,omitempty"`    // why the file was not taken: the list is as before
}

// ParseAllow reads an allow file: a client a line, an address or a CIDR
// range, and after it whatever the operator notes of it. A line that
// starts with # is a comment.
//
//	203.0.113.7    the uptime check, added 2026-12-18
//	10.20.0.0/16   the office
//
// A line it cannot read is an error that names it, and nothing of the file
// is taken: half a list would let alerts through that the other half was
// written to stop, and nobody would know which. A range of every address
// is such a line: it would turn the traps off for all, in a file where a
// slip of the hand can write it.
func ParseAllow(raw []byte) ([]Allowed, error) { return allowList.parse(raw) }

// list is a kind of file with a client a line.
type list struct {
	size, entries int    // the most it may hold, in bytes and in entries
	all           string // what to do in place of naming every client in it
}

var (
	allowList   = list{maxAllowFile, maxAllowed, "to serve without traps, run serve without --plan"}
	observeList = list{maxObserveFile, maxObserved, "to block nobody, run serve with --policy observe"}
)

func (l list) parse(raw []byte) ([]Allowed, error) {
	if len(raw) > l.size {
		return nil, fmt.Errorf("it is over %d bytes", l.size)
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")) // the mark some editors put first
	var out []Allowed
	n := 0
	// A line ends as any editor ends it: \n, \r\n or \r alone.
	for line := range strings.Lines(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(strings.ToValidUTF8(string(raw), "?"))) {
		n++
		text := strings.TrimSpace(line)
		if text == "" || text[0] == '#' {
			continue
		}
		at := strings.IndexFunc(text, unicode.IsSpace)
		if at < 0 {
			at = len(text)
		}
		p, err := ParseClient(text[:at])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("line %d: %s is every client; %s", n, p, l.all)
		}
		if len(out) == l.entries {
			return nil, fmt.Errorf("line %d: more than %d entries; name a range in place of its addresses", n, l.entries)
		}
		out = append(out, Allowed{Prefix: p, Client: clientName(p), Note: strings.TrimSpace(text[at:])})
	}
	return out, nil
}

// ParseClient reads an address or a CIDR range, as an allow file names a
// client. An IPv4 address written as IPv6 (::ffff:10.0.0.1) is the IPv4
// one, which is how requests name such a client.
func ParseClient(s string) (netip.Prefix, error) {
	not := func() (netip.Prefix, error) {
		if len(s) > 60 {
			s = s[:60] + "…"
		}
		return netip.Prefix{}, fmt.Errorf("%q is neither an address nor a CIDR range", s)
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		if a := p.Addr(); a.Is4In6() {
			if p.Bits() < 96 { // more than IPv4, and no IPv4 client would match it: say the range plainly
				return not()
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return not()
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// clientName writes a prefix as an operator would: one address without its /32.
func clientName(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// ReloadAllow reads Config.AllowFile again. A file that is not there is an
// empty list when there was none before: the first entry makes it. A file
// that cannot be read, or that is gone while the list has entries, leaves
// the list as it was and is an error: an editor that saves by removing the
// file must not empty the list for the moment between. A client above
// normal that the new list covers whole is released, with its line in the
// alert log, since from now on nothing it does changes its level: its
// names are in Released.
func (g *Guard) ReloadAllow() (AllowState, error) {
	g.reload.Lock()
	defer g.reload.Unlock()
	entries, there, err := readList(g.AllowFile, allowList)
	if had := g.allowFile.Load(); err == nil && !there && had != nil && len(*had) > 0 {
		err = fmt.Errorf("%s is not there any more; to let nobody through, leave it empty", g.AllowFile)
	}
	if err != nil {
		s := g.allowState()
		s.Error = err.Error()
		return s, err
	}
	g.allowFile.Store(&entries)
	s := g.allowState()
	if len(entries) > 0 {
		for _, c := range g.Clients() {
			if covers(entries, c.Addr) && g.Release(c.Addr) {
				s.Released = append(s.Released, c.Addr)
			}
		}
	}
	return s, nil
}

// ReadAllowFile reads an allow file. One that is not there is empty.
func ReadAllowFile(file string) ([]Allowed, error) {
	entries, _, err := readList(file, allowList)
	return entries, err
}

func readList(file string, l list) (entries []Allowed, there bool, err error) {
	// Asked before it is opened: a pipe at that name would be waited on for ever.
	info, err := os.Stat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	} else if err != nil {
		return nil, false, err
	} else if !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("%s is not a file", file)
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, true, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, int64(l.size)+1))
	if err != nil {
		return nil, true, err
	}
	if entries, err = l.parse(raw); err != nil {
		return nil, true, fmt.Errorf("%s: %w", file, err)
	}
	return entries, true, nil
}

// covers reports whether an entry takes in a client whole, as the tracker
// names it: an address, or the prefix of an IPv6 client.
func covers(entries []Allowed, client string) bool {
	p, err := ParseClient(client)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(entries, func(e Allowed) bool {
		return e.Prefix.Bits() <= p.Bits() && e.Prefix.Contains(p.Addr())
	})
}

// allowState is the list in force.
func (g *Guard) allowState() AllowState {
	s := AllowState{File: g.AllowFile, Entries: []Allowed{}}
	if file := g.allowFile.Load(); file != nil && len(*file) > 0 {
		s.Entries = *file
	}
	for _, p := range g.Allow {
		s.Flag = append(s.Flag, clientName(p))
	}
	return s
}
