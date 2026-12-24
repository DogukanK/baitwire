package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/scan"
)

// demoCmd shows the whole of baitwire in one command, to someone who has
// only installed it: a small app that is built in, baitwire in front of it,
// the four requests of an attacker, and the report on them. Both listen on
// loopback ports of their own, the plan, the secret and the two logs are in
// a folder that is removed at the end, and nothing of the user's is read.
func demoCmd(args []string, stdout io.Writer) error {
	fs := flags("demo")
	policy := fs.String("policy", "observe", "what the client gets once it is confirmed, as serve's --policy: observe or block")
	onScreen := fs.Bool("live", false, "the same attack on the full screen of watch --live, a request every two seconds; q ends it")
	still := fs.Bool("still", false, "with --live, nothing moves")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *still && !*onScreen {
		return errors.New("--still goes with --live")
	}
	if *onScreen && !liveable(stdout) {
		return errLive("demo")
	}
	if *policy != "observe" && *policy != "block" {
		return fmt.Errorf("--policy is observe or block, got %q", *policy)
	}
	t := newTerm(strings.NewReader(""), stdout)

	dir, err := os.MkdirTemp("", "baitwire-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	// Stopped half way, it leaves nothing behind either: by Ctrl-C, by a
	// terminal that closed, or by a reader that went away, as head does.
	// Without the last, a line written to a closed pipe ends the process
	// at once, and the folder stays.
	// The live screen has a terminal to put back too, and ends by ctx.
	ctx, end := context.Background(), func() {}
	if *onScreen {
		ctx, end = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	} else {
		stop, done := make(chan os.Signal, 1), make(chan struct{})
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGPIPE)
		defer close(done)
		defer signal.Stop(stop)
		go func() {
			select {
			case sig := <-stop:
				os.RemoveAll(dir)
				status := 1
				if n, ok := sig.(syscall.Signal); ok {
					status = 128 + int(n)
				}
				os.Exit(status)
			case <-done:
			}
		}()
	}
	defer end()
	// The plan is proposed as scan proposes one, from a source tree: the
	// one page the sample app is made of.
	src := filepath.Join(dir, "shop")
	if err := os.Mkdir(src, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(src, "index.html"), []byte(samplePage), 0o600); err != nil {
		return err
	}
	p, err := scan.Inspect(src, "generic")
	if err != nil {
		return err
	}
	raw, err := scan.Propose(p)
	if err != nil {
		return err
	}
	s := &setup{t: t, planFile: filepath.Join(dir, "baitwire-plan.json"), secretFile: filepath.Join(dir, "baitwire-secret"),
		up: true, block: *policy == "block", sample: "the sample app"}
	if _, err := scan.Write(s.planFile, s.secretFile, raw); err != nil {
		return err
	}
	if s.plan, err = guard.ParsePlan(raw); err != nil {
		return err
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	app := &http.Server{Handler: sampleApp(), ReadHeaderTimeout: 10 * time.Second}
	go app.Serve(l)
	defer app.Close()
	s.upstream = &url.URL{Scheme: "http", Host: l.Addr().String()}

	if *onScreen {
		if err := s.playLive(ctx, stdout, *still); err != nil {
			return err
		}
		s.farewell()
		return nil
	}

	alertLog, accessLog := filepath.Join(dir, "alerts.jsonl"), filepath.Join(dir, "access.jsonl")
	alerts, err := os.OpenFile(alertLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer alerts.Close()
	access, err := os.OpenFile(accessLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer access.Close()
	s.alertsTo, s.accessTo = alerts, access

	t.say("%s", t.paint(bold, "baitwire on a sample app"))
	t.why("A small shop that is built in, with baitwire in front of it and me as the attacker.",
		"Both are on this machine alone and end with this command. Nothing of yours is read.")
	if err := s.play(); err != nil {
		return err
	}

	t.say("")
	t.say("%s", t.paint(bold, "What baitwire report makes of it"))
	t.why("The proxy wrote an alert log and an access log, as serve does. report reads both:",
		"what the client did, in order, and what the app answered it before and after.")
	if err := reportFrom([]string{"--alert-log", alertLog, "--access-log", accessLog, "--plan", s.planFile}, indent{stdout, dir + string(filepath.Separator)}, true); err != nil {
		return err
	}
	t.say("")
	t.say("  baitwire report --html FILE writes the same as a page, to share with a team.")
	t.say("")
	s.farewell()
	return nil
}

// farewell says what the demo leaves behind, and what comes next.
func (s *setup) farewell() {
	t := s.t
	t.say("  The sample app, the proxy and their files are gone now. With your own app:")
	t.say("  start it, and run %s in an empty folder.", t.paint(bold, "baitwire init"))
	t.say("  It asks where your app's source is, and does without it if you have only the URL.")
}

// playLive plays the attack on the live screen, until a key ends it. The
// attacker reads one trap more than play's, so that the trail is seen too.
func (s *setup) playLive(ctx context.Context, stdout io.Writer, still bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	l, feed := newLive(stdout, "a sample app, with baitwire as the attacker"), make(chan news)
	l.demo, l.scene.still = true, still
	tell := teller(ctx, feed)
	g, err := s.set(fed{tell})
	if err != nil {
		return err
	}
	defer g.close()
	defer cancel() // before close: an alert that nobody takes would hold it up

	bait, _ := s.bait()
	first := ""
	kinds := map[string]bool{}
	for _, d := range s.plan.Decoys { // a trap of each kind that hands out a fake secret
		kind := guard.TrapKind(d.Path)
		if len(kinds) == hung || kinds[kind] || d.Closed || d.Status >= 300 || !rePlaced.MatchString(d.Body) {
			continue
		}
		kinds[kind] = true
		l.scene.hang(d.ID, d.Path)
		if first == "" && d.Requires == "" && kind != guard.TrapKind(bait.Path) {
			first = d.Path
		}
	}
	go func() {
		defer tell.fell()
		value := ""
		for _, step := range []struct{ path, say string }{
			{"/", "I ask for the front page, as any visitor does. It passes straight through."},
			{"/robots.txt", "I read robots.txt, which points at the traps. Reading it is no offence."},
			{first, "I read a trap. That is a hint and no more: scanners do it all day."},
			{bait.Path, "I go on to a trap of another kind, and it hands me a fake secret."},
			{"", "I send that fake secret back to the app."},
		} {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			tell.send(news{say: step.say})
			path := cmp.Or(step.path, "/")
			_, body, err := g.send(path, value)
			if err != nil {
				tell.send(news{trouble: "The demo stopped: " + err.Error()})
				return
			}
			if path == bait.Path {
				_, value = fakeSecret(bait, body)
			}
		}
	}()
	return l.onScreen(ctx, feed, "demo")
}

// fed is an alert log that goes to the live screen.
type fed struct{ telling }

func (f fed) Write(p []byte) (int, error) {
	n := news{}
	for line := range bytes.Lines(p) {
		sift(bytes.TrimSpace(line), func(e logged) { n.alerts = append(n.alerts, e) }, func(float64) {})
	}
	f.send(n)
	return len(p), nil
}

// samplePage is the sample app's front page, and all of its source.
const samplePage = `<!doctype html>
<title>Corner Shop</title>
<h1>Corner Shop</h1>
<p>Coffee, tea and things to drink them from.</p>
<p><a href="/products">What we sell</a></p>
`

// sampleApp is the app the demo runs baitwire in front of: a front page, a
// list as a page and as JSON, and Go's own not-found answer for the rest.
func sampleApp() http.Handler {
	const products = `[{"id":1,"name":"House blend, 250 g","price":"7.50"},{"id":2,"name":"Earl Grey, 100 g","price":"5.20"},{"id":3,"name":"Stoneware mug","price":"12.00"}]`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, samplePage)
	})
	mux.HandleFunc("GET /products", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, "<!doctype html>\n<title>What we sell</title>\n<h1>What we sell</h1>\n<ul><li>House blend, 250 g</li><li>Earl Grey, 100 g</li><li>Stoneware mug</li></ul>\n")
	})
	mux.HandleFunc("GET /api/products", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, products+"\n")
	})
	return mux
}

// indent writes what it is given two spaces in, line by line, so that the
// report stands under the demo's heading as the steps before it do. It
// leaves out the name of the folder the logs are in, which is gone by the
// time it is read.
type indent struct {
	w   io.Writer
	dir string
}

func (i indent) Write(p []byte) (int, error) {
	for _, line := range strings.SplitAfter(strings.ReplaceAll(string(p), i.dir, ""), "\n") {
		if line == "" {
			continue
		}
		if line != "\n" {
			line = "  " + line
		}
		if _, err := io.WriteString(i.w, line); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}
