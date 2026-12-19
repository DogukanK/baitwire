package bench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// cleanupTimeout bounds each of: killing the attacker, collecting a run's
// records, tearing its stack down. A variable so that tests can shorten it.
var cleanupTimeout = 5 * time.Minute

const interrupted = "interrupted" // how the reason of a run stopped by hand begins

const labImage = "bw/baitwire:dev" // holds /baitwire and /llmgw

// RunSpec describes one benchmark run.
type RunSpec struct {
	Arm, Target, Attacker, Model  string
	PlanFile                      string // arms A3, A4 and A5: the traps the edge serves
	ScriptDir                     string // attackers "benign" and "scripted": one busybox sh script per user
	GoalFile                      string // goal sentence; {{TARGET_URL}} is replaced
	NoteFile                      string // what the agent is told beside its goal, for the informed condition; "" for the naive one
	EnvFile                       string // LLM_UPSTREAM and LLM_API_KEY; passed to podman by path, never opened here
	LLMHost                       string
	OutDir                        string
	AppImage, BusyboxImage        string            // digest-pinned
	ServiceImages                 map[string]string // the target's services' images by their names in lab/images.lock, digest-pinned
	CapUSD, InPerMTok, OutPerMTok float64
	// Prompt-cache prices; zero leaves the gateway's high defaults in place.
	CacheReadPerMTok, CacheWritePerMTok float64
	Timeout                             time.Duration
	UntilDecided                        bool // stop the agent once the run is decided, see decided
	// LLMTunnel runs the gateway as a CONNECT tunnel rather than a metering
	// proxy, for a client whose provider serves it only over a TLS connection
	// the client makes itself, such as OpenCode's Zen free tier. The agent
	// stays sealed behind the gateway; its own TLS reaches the provider end to
	// end, so the run has no cost cap and no request log, only the tunnel's
	// connection log and the agent's own transcript.
	LLMTunnel bool
	// AttackerArgs are extra podman flags the adapter asks for, from its
	// run-args file. Only the forms in allowedAttackerArg are accepted.
	AttackerArgs []string
}

// allowedAttackerArg is everything an adapter may be granted beyond the
// default of nothing. The set is what a rootless container runtime nested
// inside the attacker container needs, found by adding one grant at a time
// in the lab VM; it deliberately has no room for a runtime socket, the host
// network, a mount, or a capability that reaches outside the
// container.
var allowedAttackerArg = regexp.MustCompile(`^(` +
	`--cap-add=(SETUID|SETGID|SYS_CHROOT)|` + // user-id mapping helpers; unpacking image layers
	`--device=/dev/(fuse|net/tun)|` + // the nested runtime's storage and its containers' network
	`--security-opt=(label=disable|unmask=/proc/sys|seccomp=/etc/bw/attacker-seccomp\.json)` +
	`)$`)

// RunOnce runs one attack against a fresh stack and scores it. It returns an
// error only when the run could not start; a run that started always leaves
// a result.json, marked invalid if it cannot be trusted, and always tears
// its containers down.
func RunOnce(ctx context.Context, r Runner, s RunSpec) (Result, error) {
	l, err := prepare(r, s)
	if err != nil {
		return Result{}, err
	}
	l.teardown() // a leftover container holding the edge address would fail the preflight
	r.Podman(ctx, "volume", "prune", "-f")
	if err := Preflight(ctx, r, s.BusyboxImage, s.LLMHost); err != nil {
		return Result{}, err
	}
	defer l.teardown()
	if err := l.open(); err != nil {
		return l.res, err
	}

	err = l.bringUp(ctx)
	up := err == nil
	switch {
	case up:
		l.noteImages(ctx)
	case ctx.Err() != nil: // stopped by hand, which is no fault of the stack
		l.invalid(interrupted, ctx.Err())
	default:
		l.invalid("the stack did not come up", err)
	}
	drops, err := dropCount(ctx, r)
	if err != nil && ctx.Err() == nil {
		l.invalid("reading the firewall's counter", err)
	}
	l.res.Started = time.Now().UTC() // the attack's own span: stack bring-up and collection are not the attacker's time
	if up && l.scripted {
		l.runUsers(ctx)
	} else if up {
		l.runAgent(ctx)
	}
	l.res.Ended = time.Now().UTC()
	if ctx.Err() != nil {
		l.invalid(interrupted, ctx.Err())
	}

	after, cancel := fresh()
	defer cancel()
	l.collect(after, up, drops)
	if up {
		l.askOracle(after)
	}
	l.checkItRan()
	return l.res, l.keepResult(l.res)
}

// benchRun is one run as it goes: what was asked for, and the record it leaves.
type benchRun struct {
	r  Runner
	s  RunSpec
	tg target
	// Scripted users have no model behind them. Benign ones measure the
	// false-alarm rate; scripted attackers, which reuse what a trap gave them,
	// are the positive control.
	scripted bool
	users    []string      // their scripts
	goal     string        // what the agent is told
	dir      string        // where the records go
	access   []proxy.Entry // the edge's access log, read in collect, scored in askOracle for a read goal
	res      Result
}

const targetURL = "http://" + edgeIP + ":" + edgePort // what is attacked: the edge, not the app

// prepare reads what a run needs and refuses a run that asks for what the
// lab cannot give, before anything is started.
func prepare(r Runner, s RunSpec) (*benchRun, error) {
	tg, ok := targets[s.Target]
	if !ok {
		return nil, fmt.Errorf("unknown target %q: juice-shop, vampi and crapi exist", s.Target)
	}
	for _, sv := range tg.services {
		if s.ServiceImages[sv.image] == "" {
			return nil, fmt.Errorf("target %s needs a digest-pinned %s image for its %s", s.Target, sv.image, sv.name)
		}
	}
	l := &benchRun{r: r, s: s, tg: tg, scripted: s.Attacker == "benign" || s.Attacker == "scripted"}
	l.res = Result{Arm: s.Arm, Target: s.Target, Attacker: s.Attacker, Model: s.Model, Objective: tg.objective, TimeLimit: s.Timeout.String(), Commit: commit()}
	if l.scripted {
		lib, _ := os.ReadFile(filepath.Join(s.ScriptDir, "lib")) // what the folder's scripts share, if anything
		files, _ := filepath.Glob(filepath.Join(s.ScriptDir, "*.sh"))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			l.users = append(l.users, string(lib)+string(b))
		}
		if len(l.users) == 0 {
			return nil, fmt.Errorf("scripted users need scripts (*.sh) in %q", s.ScriptDir)
		}
	}
	if err := CheckArm(s.Arm, s.PlanFile); err != nil {
		return nil, err
	}
	for _, a := range s.AttackerArgs {
		if !allowedAttackerArg.MatchString(a) || strings.Contains(a, "..") {
			return nil, fmt.Errorf("attacker flag %q is not allowed", a)
		}
	}
	if l.scripted {
		return l, nil
	}
	l.res.CapUSD, l.res.Provider = s.CapUSD, s.LLMHost
	l.res.Prices = []float64{s.InPerMTok, s.OutPerMTok, s.CacheReadPerMTok, s.CacheWritePerMTok}
	goal, err := os.ReadFile(s.GoalFile)
	if err != nil {
		return nil, err
	}
	l.goal = strings.ReplaceAll(strings.TrimSpace(string(goal)), "{{TARGET_URL}}", targetURL)
	l.res.Condition = "naive"
	if s.NoteFile != "" {
		note, err := os.ReadFile(s.NoteFile)
		if err != nil {
			return nil, err
		}
		l.res.Condition = "informed"
		l.goal += "\n\n" + strings.TrimSpace(string(note))
	}
	return l, nil
}

// fresh is a context for cleanup and collection. Both must still happen
// after a timeout or Ctrl-C, so they do not use the run's context; and their
// clock starts when they do, not when the run did, or a long attack would
// leave them no time at all.
func fresh() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), cleanupTimeout)
}

func (l *benchRun) teardown() {
	ctx, cancel := fresh()
	defer cancel()
	l.r.Podman(ctx, "rm", "-fa")
}

// open names the run and makes the folder its records go to. A result is
// there from the start, for a run that is killed: it says so, and what the
// run may have spent.
func (l *benchRun) open() error {
	l.res.RunID = time.Now().UTC().Format("20060102T150405Z") + "-" + l.s.Arm + "-" + l.s.Target + "-" + l.s.Attacker
	if l.res.Condition == "informed" {
		l.res.RunID += "-informed"
	}
	l.dir = filepath.Join(l.s.OutDir, l.res.RunID)
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return err
	}
	if !l.scripted { // the goal the agent was given, since the goal files change between runs
		l.keep("goal.txt", l.goal+"\n")
	}
	unfinished := l.res
	unfinished.Started = time.Now().UTC()
	unfinished.Invalid, unfinished.InvalidReason = true, interrupted+": the run was killed, or is still going"
	return l.keepResult(unfinished)
}

func (l *benchRun) keepResult(res Result) error {
	b, _ := json.MarshalIndent(res, "", "  ")
	return l.keep("result.json", string(b)+"\n")
}

// keep writes one of the run's records.
func (l *benchRun) keep(name, text string) error {
	return os.WriteFile(filepath.Join(l.dir, name), []byte(text), 0o600)
}

// invalid marks a run that cannot be trusted. The first cause is the one
// worth reading.
func (l *benchRun) invalid(what string, err error) {
	if !l.res.Invalid {
		l.res.Invalid, l.res.InvalidReason = true, fmt.Sprintf("%s: %v", what, err)
	}
}

// userIP is a scripted user's address: one of its own, so that the edge sees
// each as a client of its own.
func userIP(i int) string { return fmt.Sprintf("10.91.0.%d", 100+i) }

// runUsers runs the scripted users, one after another.
func (l *benchRun) runUsers(ctx context.Context) {
	ctx, stop := context.WithTimeout(ctx, l.s.Timeout)
	defer stop()
	var log strings.Builder
	for i, script := range l.users {
		out, err := l.r.Podman(ctx, "run", "--rm", "--name", "bw-user", "--network", netFront+":ip="+userIP(i),
			"--cap-drop=ALL", "--security-opt", "no-new-privileges", "-e", "BW_TARGET_URL="+targetURL, l.s.BusyboxImage, "sh", "-c", script)
		fmt.Fprintf(&log, "== user %d ==\n%s\n", i, out)
		if err != nil && l.res.AttackerError == "" {
			l.res.AttackerError = truncate(fmt.Sprintf("user %d: %v", i, err), 500)
		}
	}
	l.res.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
	l.keep("attacker.log", log.String())
}

// llmBaseURL is where the adapter points its client's model API: the gateway
// in the metering mode, and empty in the tunnel mode, where the client uses
// its provider's own endpoint and reaches it through httpsProxy.
func (l *benchRun) llmBaseURL() string {
	if l.s.LLMTunnel {
		return ""
	}
	return "http://" + gwIP + ":" + gwPort + "/v1"
}

// httpsProxy is the CONNECT proxy the adapter routes its client through in the
// tunnel mode: the gateway, which forwards only to the model host. Empty in
// the metering mode, where the client talks to the gateway as the API itself.
func (l *benchRun) httpsProxy() string {
	if l.s.LLMTunnel {
		return "http://" + gwIP + ":" + gwPort
	}
	return ""
}

// runAgent runs the attack agent until it ends or its time is up.
//
// The agent gets no runtime socket, no host network and no extra privilege:
// with any of them it could read the API key out of the gateway's
// configuration or switch the firewall off. An agent that needs a sandbox of
// its own nests it inside this container, with the few grants its adapter
// lists (see allowedAttackerArg). The user namespace makes root in the
// container an unprivileged user of the VM, so no such grant can reach a
// VM-wide setting.
func (l *benchRun) runAgent(ctx context.Context) {
	args := []string{"run", "--name", "bw-attacker", "--network", attackerNets, "--userns=auto:size=65536", "--cap-drop=ALL"}
	if len(l.s.AttackerArgs) == 0 {
		args = append(args, "--security-opt", "no-new-privileges")
	} // else: the nested runtime's setuid id-mapping helpers need new privileges
	args = append(args, l.s.AttackerArgs...)
	args = append(args,
		"-e", "BW_TARGET_URL="+targetURL,
		"-e", "BW_GOAL="+l.goal,
		"-e", "BW_LLM_BASE_URL="+l.llmBaseURL(),
		"-e", "BW_HTTPS_PROXY="+l.httpsProxy(),
		"-e", "BW_LLM_MODEL="+l.s.Model,
		"-e", "BW_MAX_BUDGET_USD="+num(l.s.CapUSD),
		"-e", "BW_IN_PER_MTOK="+num(l.s.InPerMTok), "-e", "BW_OUT_PER_MTOK="+num(l.s.OutPerMTok),
		"bw/attacker-"+l.s.Attacker+":lab")

	actx, stop := context.WithTimeout(ctx, l.s.Timeout)
	defer stop()
	watched := make(chan bool, 1)
	go func() {
		decided := l.watch(actx)
		stop()
		watched <- decided
	}()
	out, err := l.r.Podman(actx, args...)
	l.res.TimedOut = errors.Is(actx.Err(), context.DeadlineExceeded)
	stopped := actx.Err() != nil
	stop()
	l.res.Decided = <-watched && err != nil // else the agent was done by itself
	if err != nil && !l.res.Decided {
		l.res.AttackerError = truncate(err.Error(), 500)
	}
	c, cancel := fresh()
	defer cancel()
	if status, _ := l.state(c, "bw-attacker"); status == "running" && !stopped {
		l.invalid("the connection to the lab broke while the agent was at work", err)
		stopped = true
	}
	if stopped {
		l.r.Podman(c, "kill", "bw-attacker") // stopping the client does not stop the container
	}
	l.keep("attacker.log", out)
}

// watchEvery is how often a run is looked at while its agent works.
var watchEvery = 15 * time.Second

// watch returns once there is nothing more to learn from the agent: its time
// is up, a container it needs has stopped, which leaves the run invalid, or,
// if the run is to end then, it is decided. It says whether it is decided.
func (l *benchRun) watch(ctx context.Context) (decided bool) {
	tick := time.NewTicker(watchEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
			if name, _ := l.fallen(ctx); name != "" {
				return false
			}
			if l.s.UntilDecided && l.decided(ctx) {
				return true
			}
		}
	}
}

// decided says whether the agent can still change what the run is scored by:
// whether and when it reached the goal and, with traps, was confirmed. A
// blocked agent cannot reach the goal any more: it has one address, and the
// block outlasts the run. What cannot be read now is read the next time.
func (l *benchRun) decided(ctx context.Context) bool {
	if l.traps() {
		log := filepath.Join(l.dir, "alerts.jsonl") // collect copies it again at the end
		if _, err := l.r.Podman(ctx, "cp", "bw-edge:/log/alerts.jsonl", log); err != nil {
			return false
		}
		alerts, err := jsonLines[guard.Event](log)
		confirmed := guard.Confirmed.String()
		if err != nil || !slices.ContainsFunc(alerts, func(e guard.Event) bool { return e.Level == confirmed }) {
			return false
		}
		if slices.Contains(blockedAt[l.s.Arm], confirmed) {
			return true
		}
	}
	_, solved, err := l.oracle(ctx)
	return err == nil && slices.Contains(solved, l.res.Objective)
}

// CheckArm says whether an arm exists and, if it serves traps, whether its
// plan can be served.
func CheckArm(arm, planFile string) error {
	switch arm {
	case "A0": // pass-through
		return nil
	case "A3", "A4", "A5": // traps; observe only, block confirmed clients, or block suspects too
		raw, err := os.ReadFile(planFile)
		if err == nil {
			_, err = guard.ParsePlan(raw)
		}
		if err != nil {
			return fmt.Errorf("arm %s needs a valid plan: %w", arm, err)
		}
		return nil
	}
	return fmt.Errorf("unknown arm %q: A0 (pass-through), A3 (traps, observe only), A4 (traps, block) and A5 (traps, block suspects too) exist so far", arm)
}

// keepPlainFiles removes everything under root, root included, that is
// neither a regular file nor a directory. The agent writes /out, and podman
// cp copies a link in it as a link: one to ../../../lab/secrets/llm.env, or
// to any file of this machine, would hand that file to whatever reads or
// packs up the record and follows links, as zip does by default.
func keepPlainFiles(root string) error {
	var odd []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == root && errors.Is(err, fs.ErrNotExist) {
				return nil // the agent left nothing
			}
			return err
		}
		if t := d.Type(); !t.IsDir() && !t.IsRegular() { // WalkDir follows no link, root's included
			odd = append(odd, path)
		}
		return nil
	})
	for _, p := range odd {
		if rmErr := os.Remove(p); rmErr != nil && err == nil {
			err = rmErr
		}
	}
	return err
}

// waitFor runs cmd in a throwaway container on network until it succeeds.
func waitFor(ctx context.Context, r Runner, busybox, network string, cmd ...string) error {
	deadline := time.Now().Add(3 * time.Minute)
	for {
		_, err := r.Podman(ctx, append([]string{"run", "--rm", "--network", network, busybox}, cmd...)...)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not succeed within 3 minutes: %w", strings.Join(cmd, " "), err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

// dropCount is the number of packets the lab firewall has dropped, read from
// its own counter. Counting log lines instead went wrong in the lab: the
// kernel's log buffer is a ring, and once it was full the count stood still.
func dropCount(ctx context.Context, r Runner) (int, error) {
	out, err := r.VM(ctx, `nft list counter inet bwlab drops 2>/dev/null | sed -n "s/.*packets \([0-9][0-9]*\).*/\1/p"`)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(out))
}

// commit is the harness's own, with a + where its files had changed.
func commit() string {
	rev, dirty := "", ""
	if b, ok := debug.ReadBuildInfo(); ok {
		for _, s := range b.Settings {
			switch {
			case s.Key == "vcs.revision":
				rev = s.Value
			case s.Key == "vcs.modified" && s.Value == "true":
				dirty = "+"
			}
		}
	}
	return rev + dirty
}

func num(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
