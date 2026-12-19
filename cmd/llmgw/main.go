// Command llmgw is the lab's model-API gateway. The API key and upstream come
// from the environment so they never appear in a process listing.
package main

import (
	"flag"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/DogukanK/baitwire/internal/llmgw"
)

func main() {
	listen := flag.String("listen", ":8089", "address to listen on")
	capUSD := flag.Float64("cap-usd", 0, "spend at which every further request is refused")
	maxReq := flag.Int("max-requests", 0, "number of forwarded requests after which every further request is refused")
	logPath := flag.String("log", "", "path of the JSON-lines request log")
	tunnelHost := flag.String("tunnel-host", "", "run as a CONNECT tunnel to this host:443 instead of a metering proxy, for a client that must make its own TLS connection to its provider (such as OpenCode); reads nothing, so there is no cost cap")
	flag.Parse()

	if *tunnelHost != "" {
		runTunnel(*listen, *tunnelHost, *maxReq, *logPath)
		return
	}

	up, err := url.Parse(os.Getenv("LLM_UPSTREAM"))
	key := os.Getenv("LLM_API_KEY")
	in, errIn := strconv.ParseFloat(os.Getenv("LLM_IN_PER_MTOK"), 64)
	out, errOut := strconv.ParseFloat(os.Getenv("LLM_OUT_PER_MTOK"), 64)
	switch {
	case err != nil || up.Scheme != "https" || up.Host == "":
		log.Fatal("LLM_UPSTREAM must be an https URL, for example https://api.example.com")
	case key == "":
		log.Fatal("LLM_API_KEY is empty")
	case os.Getenv("LLM_MODEL") == "":
		log.Fatal("LLM_MODEL is empty: the gateway must know the one model its prices are for")
	case errIn != nil || errOut != nil || !price(in) || !price(out):
		log.Fatal("LLM_IN_PER_MTOK and LLM_OUT_PER_MTOK must be positive; without prices the cost cap cannot work")
	case !price(*capUSD) || *maxReq <= 0:
		log.Fatal("--cap-usd and --max-requests must be positive")
	case *logPath == "":
		log.Fatal("--log is required")
	}

	if err := os.MkdirAll(filepath.Dir(*logPath), 0o755); err != nil {
		log.Fatal(err)
	}
	f, err := os.OpenFile(*logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()

	srv := &http.Server{
		Addr: *listen,
		Handler: llmgw.New(llmgw.Config{
			Upstream: up, APIKey: key, Model: os.Getenv("LLM_MODEL"), Provider: os.Getenv("LLM_PROVIDER"), InPerMTok: in, OutPerMTok: out,
			CacheReadPerMTok: optionalPrice("LLM_CACHE_READ_PER_MTOK"), CacheWritePerMTok: optionalPrice("LLM_CACHE_WRITE_PER_MTOK"),
			CapUSD: *capUSD, MaxRequests: *maxReq, Log: f,
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}

// runTunnel serves the gateway's CONNECT-tunnel mode. It needs none of the
// model-API configuration: it reads no request body and holds no key.
func runTunnel(listen, host string, maxConns int, logPath string) {
	switch {
	case maxConns <= 0:
		log.Fatal("--max-requests must be positive: it caps the tunnels a run may open")
	case logPath == "":
		log.Fatal("--log is required")
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		log.Fatal(err)
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	srv := &http.Server{
		Addr:              listen,
		Handler:           llmgw.NewTunnel(llmgw.TunnelConfig{Host: host, MaxConns: int64(maxConns), Log: f}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}

// optionalPrice reads a price that may be absent; a value that is present
// but unusable stops the gateway, so a typo cannot silently change the cap.
func optionalPrice(name string) float64 {
	v := os.Getenv(name)
	if v == "" {
		return 0
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || !price(f) {
		log.Fatalf("%s must be a positive number", name)
	}
	return f
}

// price reports whether f is a usable amount of dollars: ParseFloat and
// flag.Float64 also take NaN and Inf, which no cap can be compared with.
func price(f float64) bool { return f > 0 && !math.IsInf(f, 1) }
