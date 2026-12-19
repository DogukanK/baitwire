package llmgw

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// tunnelLab starts a TLS origin and a tunnel in front of it, and returns the
// tunnel's address and the origin's host:port.
func tunnelLab(t *testing.T, maxConns int64, log io.Writer) (proxyAddr, originHost string) {
	t.Helper()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello from the origin")
	}))
	t.Cleanup(origin.Close)
	u, _ := url.Parse(origin.URL)
	// The tunnel is told the origin's host, but always dials :443; point its
	// target at the test origin's real address by overriding after New.
	tn := NewTunnel(TunnelConfig{Host: "model.example", MaxConns: maxConns, Log: log})
	tn.target = u.Host // the test origin is not on 443
	srv := httptest.NewServer(tn)
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), u.Host
}

// connect opens a CONNECT tunnel through proxyAddr to target and returns the
// raw connection past the 200, or the status line if it was refused.
func connect(t *testing.T, proxyAddr, target string) (net.Conn, string) {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "200") {
		c.Close()
		return nil, strings.TrimSpace(status)
	}
	return c, ""
}

func TestTunnelCarriesTheClientsOwnTLS(t *testing.T) {
	proxyAddr, origin := tunnelLab(t, 10, io.Discard)
	c, refusal := connect(t, proxyAddr, origin)
	if refusal != "" {
		t.Fatalf("CONNECT was refused: %s", refusal)
	}
	defer c.Close()
	// The client does its own TLS handshake through the tunnel: the origin
	// serves a certificate the tunnel never sees or terminates.
	tc := tls.Client(c, &tls.Config{ServerName: "model.example", InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake through the tunnel failed: %v", err)
	}
	req, _ := http.NewRequest("GET", "https://"+origin+"/", nil)
	if err := req.Write(tc); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hello from the origin" {
		t.Fatalf("got %q through the tunnel", body)
	}
}

func TestTunnelRefusesAnotherHost(t *testing.T) {
	proxyAddr, _ := tunnelLab(t, 10, io.Discard)
	// A client that reached a shared CDN address could try to tunnel to any
	// site on it by name; only the one host the tunnel is for is allowed.
	if _, refusal := connect(t, proxyAddr, "evil.example:443"); !strings.Contains(refusal, "403") {
		t.Fatalf("a CONNECT to another host was not refused with 403: %q", refusal)
	}
}

func TestTunnelRefusesNonConnect(t *testing.T) {
	proxyAddr, _ := tunnelLab(t, 10, io.Discard)
	resp, err := http.Get("http://" + proxyAddr + "/v1/chat/completions")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("a plain GET got %d, want 405", resp.StatusCode)
	}
}

func TestTunnelCapStopsFurtherConnections(t *testing.T) {
	proxyAddr, origin := tunnelLab(t, 1, io.Discard)
	c, refusal := connect(t, proxyAddr, origin)
	if refusal != "" {
		t.Fatalf("the first CONNECT was refused: %s", refusal)
	}
	defer c.Close()
	if _, refusal := connect(t, proxyAddr, origin); !strings.Contains(refusal, "503") {
		t.Fatalf("the second CONNECT past the cap was not refused with 503: %q", refusal)
	}
}

func TestTunnelLogsEachConnection(t *testing.T) {
	var log syncBuf
	proxyAddr, origin := tunnelLab(t, 10, &log)
	connect(t, proxyAddr, "evil.example:443")
	c, _ := connect(t, proxyAddr, origin)
	if c != nil {
		c.Close()
	}
	var mu sync.Mutex
	mu.Lock()
	out := log.String()
	mu.Unlock()
	if !strings.Contains(out, `"tunnel":"refused"`) || !strings.Contains(out, "host not allowed") {
		t.Fatalf("the refused connection was not logged: %q", out)
	}
}

// handshakeSNI opens a CONNECT to the allowed host, then does a TLS handshake
// with the given server name, and reports whether the handshake got through.
func handshakeSNI(t *testing.T, proxyAddr, origin, serverName string) bool {
	t.Helper()
	c, refusal := connect(t, proxyAddr, origin)
	if refusal != "" {
		t.Fatalf("CONNECT to the allowed host was refused: %s", refusal)
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
	return tc.Handshake() == nil
}

func TestTunnelRefusesAnotherSNIThroughTheAllowedHost(t *testing.T) {
	var log syncBuf
	proxyAddr, origin := tunnelLab(t, 10, &log)
	// The CONNECT names the allowed host, but the TLS inside carries another
	// name: a CDN would route by that name, so the tunnel must refuse it.
	if handshakeSNI(t, proxyAddr, origin, "evil.example") {
		t.Fatal("a handshake with another SNI got through the allowed host")
	}
	if !strings.Contains(log.String(), "sni evil.example") {
		t.Fatalf("the refused SNI was not logged: %q", log.String())
	}
}

func TestTunnelRefusesNoSNI(t *testing.T) {
	var log syncBuf
	proxyAddr, origin := tunnelLab(t, 10, &log)
	// An empty ServerName sends no SNI; the tunnel cannot tell where it goes.
	if handshakeSNI(t, proxyAddr, origin, "") {
		t.Fatal("a handshake with no SNI got through")
	}
	if !strings.Contains(log.String(), "no server name") {
		t.Fatalf("a no-SNI handshake was not refused for the lack of a name: %q", log.String())
	}
}

func TestTunnelAllowsTheConfiguredSNI(t *testing.T) {
	proxyAddr, origin := tunnelLab(t, 10, io.Discard)
	if !handshakeSNI(t, proxyAddr, origin, "model.example") {
		t.Fatal("a handshake with the allowed SNI was refused")
	}
}

// --- ClientHello parser: strict, fail-closed, no SNI smuggling ---

func u16b(n int) []byte { return []byte{byte(n >> 8), byte(n)} }
func u24b(n int) []byte { return []byte{byte(n >> 16), byte(n >> 8), byte(n)} }

func lenPrefixed16(b []byte) []byte { return append(u16b(len(b)), b...) }

func tlsExt(typ int, body []byte) []byte {
	return append(append(u16b(typ), u16b(len(body))...), body...)
}

// serverNameExt builds a server_name extension holding the given host_name
// entries (name_type 0 each).
func serverNameExt(hosts ...string) []byte {
	var list []byte
	for _, h := range hosts {
		list = append(list, 0x00) // host_name
		list = append(list, lenPrefixed16([]byte(h))...)
	}
	return tlsExt(0x0000, lenPrefixed16(list))
}

// clientHelloRecord wraps raw extension bytes into a full ClientHello record.
func clientHelloBody(exts []byte) []byte {
	body := []byte{0x03, 0x03}                  // legacy_version
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00)                   // legacy_session_id (empty)
	body = append(body, 0x00, 0x02, 0x00, 0xff) // cipher_suites: one suite
	body = append(body, 0x01, 0x00)             // compression_methods: null
	return append(body, lenPrefixed16(exts)...)
}

func clientHelloRecord(exts []byte) []byte {
	body := clientHelloBody(exts)
	hs := append([]byte{0x01}, u24b(len(body))...)
	hs = append(hs, body...)
	rec := append([]byte{0x16, 0x03, 0x01}, u16b(len(hs))...)
	return append(rec, hs...)
}

func parseHello(t *testing.T, rec []byte) (string, error) {
	t.Helper()
	_, sni, err := readClientHelloSNI(bufio.NewReader(bytes.NewReader(rec)))
	return sni, err
}

func TestClientHelloParserAcceptsOneName(t *testing.T) {
	sni, err := parseHello(t, clientHelloRecord(serverNameExt("model.example")))
	if err != nil || sni != "model.example" {
		t.Fatalf("got sni=%q err=%v, want model.example", sni, err)
	}
}

func TestClientHelloParserRefusesDuplicateServerName(t *testing.T) {
	// Two server_name extensions: one this parser reads, one a lenient CDN
	// might. RFC 8446 forbids the repeat; the parser must refuse it.
	exts := append(serverNameExt("model.example"), serverNameExt("evil.example")...)
	if _, err := parseHello(t, clientHelloRecord(exts)); err == nil {
		t.Fatal("a ClientHello with two server_name extensions was accepted")
	}
}

func TestClientHelloParserRefusesTwoNamesInList(t *testing.T) {
	if _, err := parseHello(t, clientHelloRecord(serverNameExt("model.example", "evil.example"))); err == nil {
		t.Fatal("a server_name list with two names was accepted")
	}
}

func TestClientHelloParserRefusesECH(t *testing.T) {
	exts := append(serverNameExt("model.example"), tlsExt(0xfe0d, []byte{0x01})...)
	if _, err := parseHello(t, clientHelloRecord(exts)); err == nil {
		t.Fatal("a ClientHello with an ECH extension was accepted")
	}
}

func TestClientHelloParserRefusesTrailingHandshakeBytes(t *testing.T) {
	// A stray byte after the extensions block, inside the handshake: the
	// extensions-length field does not cover it, so the parser must notice the
	// leftover and refuse rather than stop early and trust the name it read.
	body := clientHelloBody(serverNameExt("model.example"))
	body = append(body, 0xAB)
	hs := append([]byte{0x01}, u24b(len(body))...)
	hs = append(hs, body...)
	rec := append([]byte{0x16, 0x03, 0x01}, u16b(len(hs))...)
	rec = append(rec, hs...)
	if _, err := parseHello(t, rec); err == nil {
		t.Fatal("trailing bytes inside the handshake were accepted")
	}
}

func TestClientHelloParserAcceptsAnExtraWellFormedExtension(t *testing.T) {
	// Strictness must not over-reject: a second, well-formed extension beside
	// server_name is fine.
	exts := append(serverNameExt("model.example"), tlsExt(0x002b, []byte{0x02, 0x03, 0x04})...) // supported_versions-shaped
	if sni, err := parseHello(t, clientHelloRecord(exts)); err != nil {
		t.Fatalf("a valid extra extension was refused: sni=%q err=%v", sni, err)
	}
}
