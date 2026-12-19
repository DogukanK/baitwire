package llmgw

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A Tunnel is the gateway's second mode: a CONNECT proxy that forwards the
// encrypted bytes of a TLS connection to one host and reads none of them. It
// is for a client whose provider serves it only when the client itself makes
// the TLS connection, such as OpenCode reaching OpenCode Zen's free models:
// the client's own TLS reaches the provider end to end, so the gateway cannot
// meter the cost or log the request, but the client stays sealed behind the
// gateway with no route of its own.
//
// The provider's host is usually behind a CDN whose address serves countless
// other sites, routed by the name in the TLS handshake (SNI). So the CONNECT
// target host is not enough: the tunnel also reads the client's ClientHello,
// which is not encrypted, and forwards the connection only when the SNI is the
// one allowed host. A ClientHello with another name, with no name, or with an
// encrypted name (ECH) is refused. This does not terminate or weaken the TLS;
// it only reads the name the client itself put in the clear. The one thing it
// cannot catch is a Host header fronted inside the TLS to the same CDN, which
// no proxy can see without terminating TLS; that reaches only the allowed
// host's own origin, not another site.
type Tunnel struct {
	host    string // the one server name allowed, matched against the TLS SNI
	target  string // host:443, the only address dialled
	maxOpen int64
	log     io.Writer
	mu      sync.Mutex // serialises log writes
	opened  atomic.Int64
}

// TunnelConfig configures a Tunnel. Host is the one host a CONNECT may name
// and the one TLS SNI allowed; the tunnel always dials Host:443. MaxConns
// bounds the number of tunnels opened over a run, as a metering gateway's
// MaxRequests bounds its calls. Log receives one JSON line per connection.
type TunnelConfig struct {
	Host     string
	MaxConns int64
	Log      io.Writer
}

// NewTunnel returns a Tunnel for cfg. Host must be a bare host name.
func NewTunnel(cfg TunnelConfig) *Tunnel {
	host := strings.ToLower(strings.TrimSuffix(cfg.Host, "."))
	return &Tunnel{host: host, target: host + ":443", maxOpen: cfg.MaxConns, log: cfg.Log}
}

func (t *Tunnel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "this gateway only tunnels CONNECT", http.StatusMethodNotAllowed)
		t.record("refused", r.Host, 0, 0, "method "+r.Method)
		return
	}
	// r.Host is the CONNECT target, authority-form "host:port". It must be the
	// one host the tunnel is for, on 443. This alone is not enough, because the
	// client chooses the SNI inside its own TLS: the SNI is checked below.
	if !strings.EqualFold(r.Host, t.target) {
		http.Error(w, "this gateway tunnels only to "+t.target, http.StatusForbidden)
		t.record("refused", r.Host, 0, 0, "host not allowed")
		return
	}
	if n := t.opened.Add(1); n > t.maxOpen {
		http.Error(w, "the run's connection cap is reached", http.StatusServiceUnavailable)
		t.record("refused", r.Host, 0, 0, "over the connection cap")
		return
	}

	// Dial the real host before hijacking, so a dial error can still be an
	// HTTP response the client understands.
	up, err := net.DialTimeout("tcp", t.target, 15*time.Second)
	if err != nil {
		http.Error(w, "upstream unreachable", http.StatusBadGateway)
		t.record("error", r.Host, 0, 0, "dial: "+err.Error())
		return
	}
	defer up.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "cannot tunnel", http.StatusInternalServerError)
		return
	}
	client, brw, err := hj.Hijack()
	if err != nil {
		t.record("error", r.Host, 0, 0, "hijack: "+err.Error())
		return
	}
	defer client.Close()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	// Read the client's first TLS record and check the name it put in it,
	// before any byte reaches the upstream. Fail closed: any parse error, a
	// missing name or an encrypted one (ECH) is a refusal.
	client.SetReadDeadline(time.Now().Add(10 * time.Second))
	hello, sni, err := readClientHelloSNI(brw.Reader)
	client.SetReadDeadline(time.Time{})
	switch {
	case err != nil:
		t.record("refused", r.Host, 0, 0, "clienthello: "+err.Error())
		return
	case sni != t.host:
		t.record("refused", r.Host, 0, 0, "sni "+sni)
		return
	}

	// Copy each way until one side closes, then unblock the other. The bytes
	// already read for the ClientHello go to the upstream first, unchanged.
	var upBytes, downBytes int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(up, io.MultiReader(strings.NewReader(string(hello)), brw.Reader))
		upBytes = n
		up.(*net.TCPConn).CloseWrite()
	}()
	go func() { defer wg.Done(); n, _ := io.Copy(client, up); downBytes = n; closeWrite(client) }()
	wg.Wait()
	t.record("closed", r.Host, upBytes, downBytes, "sni "+sni)
}

// readClientHelloSNI reads one TLS record, expects a ClientHello in it, and
// returns the raw record bytes (to forward unchanged) and the lowercased
// server name from its SNI extension. It returns an error when the record is
// not a ClientHello, when it carries no server name, when it carries an
// encrypted-ClientHello (ECH) extension that could hide the real name, or when
// anything does not parse: the caller treats every error as a refusal.
func readClientHelloSNI(r *bufio.Reader) (raw []byte, sni string, err error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, "", fmt.Errorf("record header: %w", err)
	}
	if header[0] != 0x16 { // not a handshake record
		return nil, "", errors.New("not a TLS handshake")
	}
	recLen := int(header[3])<<8 | int(header[4])
	if recLen < 4 || recLen > 1<<14 { // a TLS record body is at most 16 KiB
		return nil, "", errors.New("implausible record length")
	}
	body := make([]byte, recLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, "", fmt.Errorf("record body: %w", err)
	}
	raw = append(header, body...)

	c := cursor{b: body}
	if c.u8() != 0x01 { // handshake type: client_hello
		return nil, "", errors.New("not a ClientHello")
	}
	hsLen := c.u24()
	c.b = c.cut(hsLen) // the ClientHello must fit in this one record
	c.skip(2 + 32)     // legacy_version, random
	c.skip(c.u8())     // legacy_session_id (u8 reads its length, skip reads its bytes)
	c.skip(c.u16())    // cipher_suites
	c.skip(c.u8())     // legacy_compression_methods
	exts := c.cut(c.u16())
	if c.err || len(c.b) != 0 { // extensions are the last field: nothing may follow
		return nil, "", errors.New("malformed ClientHello")
	}
	// Parse the extensions strictly, so nothing a lenient CDN might read
	// differently gets through. RFC 8446 forbids a repeated extension type;
	// refuse one, so a second server_name cannot smuggle a name past the one
	// this reads. Require the server_name extension to hold exactly one
	// host_name and no trailing bytes.
	ec := cursor{b: exts}
	seen := map[int]bool{}
	for len(ec.b) > 0 && !ec.err {
		extType := ec.u16()
		extBody := ec.cut(ec.u16())
		if ec.err {
			break
		}
		if seen[extType] {
			return nil, "", errors.New("a TLS extension type appears twice")
		}
		seen[extType] = true
		switch extType {
		case 0xfe0d: // encrypted_client_hello: the real name may be hidden
			return nil, "", errors.New("encrypted ClientHello (ECH)")
		case 0x0000: // server_name
			sc := cursor{b: extBody}
			names := cursor{b: sc.cut(sc.u16())} // server_name_list
			if sc.err || len(sc.b) != 0 {
				return nil, "", errors.New("malformed server_name extension")
			}
			count := 0
			for len(names.b) > 0 && !names.err {
				nameType := names.u8()
				name := names.cut(names.u16())
				if names.err {
					break
				}
				count++
				if nameType != 0 { // only host_name is defined
					return nil, "", errors.New("a server name is not a host name")
				}
				sni = strings.ToLower(strings.TrimSuffix(string(name), "."))
			}
			if names.err || count != 1 { // exactly one host_name, fully consumed
				return nil, "", errors.New("the server_name list is not a single host name")
			}
		}
	}
	if ec.err || len(ec.b) != 0 {
		return nil, "", errors.New("malformed TLS extensions")
	}
	if sni == "" {
		return nil, "", errors.New("no server name (SNI) in the ClientHello")
	}
	return raw, sni, nil
}

// cursor reads big-endian fields from a byte slice, latching an error on any
// read past the end so the parser can fail closed.
type cursor struct {
	b   []byte
	err bool
}

func (c *cursor) u8() int {
	if len(c.b) < 1 {
		c.err = true
		return 0
	}
	v := int(c.b[0])
	c.b = c.b[1:]
	return v
}

func (c *cursor) u16() int {
	if len(c.b) < 2 {
		c.err = true
		return 0
	}
	v := int(c.b[0])<<8 | int(c.b[1])
	c.b = c.b[2:]
	return v
}

func (c *cursor) u24() int {
	if len(c.b) < 3 {
		c.err = true
		return 0
	}
	v := int(c.b[0])<<16 | int(c.b[1])<<8 | int(c.b[2])
	c.b = c.b[3:]
	return v
}

// cut returns the next n bytes and advances past them; past the end it latches
// the error and returns nothing, so callers never read stale bytes.
func (c *cursor) cut(n int) []byte {
	if n < 0 || len(c.b) < n {
		c.err = true
		c.b = nil
		return nil
	}
	v := c.b[:n]
	c.b = c.b[n:]
	return v
}

func (c *cursor) skip(n int) { c.cut(n) }

// closeWrite half-closes a hijacked connection's write side if it supports it,
// so the peer's copy ends instead of blocking.
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}

func (t *Tunnel) record(event, host string, up, down int64, note string) {
	if t.log == nil {
		return
	}
	line := map[string]any{
		"tunnel": event, "host": host, "bytes_up": up, "bytes_down": down,
		"opened": t.opened.Load(), "ts": time.Now().UTC().Format(time.RFC3339Nano),
	}
	if note != "" {
		line["note"] = note
	}
	b, err := json.Marshal(line)
	if err != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	fmt.Fprintln(t.log, string(b))
}
