// Command bwbench drives the benchmark lab. Run it from the repository root.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/DogukanK/baitwire/internal/bench"
)

const usage = `usage:
  bwbench preflight --llm-host HOST
  bwbench run --model ID --llm-host HOST --in-per-mtok N --out-per-mtok N [--arm A0|A3|A4|A5] [--plan FILE] [--target juice-shop|vampi|crapi] [--attacker strix] [--informed] [--cap-usd 3] [--timeout 30m] [--until-decided]
  bwbench run --attacker benign --llm-host HOST [--arm A0|A3|A4|A5] [--target juice-shop|vampi|crapi]   (scripted users from lab/benign/<target>, no model)
  bwbench run --attacker scripted --llm-host HOST [--arm A3|A4|A5] [--target juice-shop|vampi|crapi]   (scripted attackers from lab/scripted, no model)
  bwbench batch --model ID --llm-host HOST --in-per-mtok N --out-per-mtok N [--arms A0,A3,A4] [--targets vampi,juice-shop,crapi] [--conditions naive,informed] [--runs 5] [--max-usd N] [--until-decided] [--out runs/batch]   (every combination, up to --runs valid runs of each; without --max-usd, only says what it would do)
  bwbench summary [DIR]   (per arm, target, attacker, model and condition: means and ranges over the valid runs)
  bwbench timeline RUN-DIR...   (per run: when the objective fell, and when each alerted client was suspect, confirmed and blocked)
  bwbench tables [FILE]   (the counts the README and docs/research quote, from docs/research/runs.csv, each with its exact 95% interval)
  bwbench replay [--static-list FILE] [--miss-count 5] [--miss-window 10m] [--probe-capacity 10] [--probe-leak 10s] [--rate-limit 300] [--rate-window 1m] [--sweep] [--project-a0 lab/plans] [--benign-scripts lab/benign] [--csv DIR] DIR...   (recorded runs under other blocking rules: which would have stopped the attacker before its goal)
  bwbench weblog [--static-list FILE] [--plans lab/plans] [--miss-count 5] [--miss-window 10m] [--probe-capacity 10] [--probe-leak 10s] [--rate-limit 300] [--rate-window 1m] [--sweep] LOG...   (one site's access logs in the combined format, .gz too: how many of its visitors each rule would have flagged)`

func main() {
	if len(os.Args) < 2 {
		die(usage)
	}
	// Ctrl-C, kill and a closed terminal cancel the context; a run still
	// tears its stack down and records what it spent. Under nohup a closed
	// terminal is ignored, and stays so.
	signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		signals = append(signals, syscall.SIGHUP)
	}
	ctx, stop := signal.NotifyContext(context.Background(), signals...)
	defer stop()

	switch os.Args[1] {
	case "preflight":
		fs := flag.NewFlagSet("preflight", flag.ExitOnError)
		llmHost := fs.String("llm-host", "", "host name of the model API the lab may reach")
		fs.Parse(os.Args[2:])
		if *llmHost == "" {
			die("--llm-host is required")
		}
		check(holdLab())
		busybox, err := lockedImage("busybox")
		check(err)
		ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		check(bench.Preflight(ctx, bench.ExecRunner{}, busybox, *llmHost))
		fmt.Println("preflight passed: the lab is sealed")

	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		var s bench.RunSpec
		runFlags(fs, &s)
		fs.StringVar(&s.Arm, "arm", "A0", "benchmark arm: A0 pass-through, A3 traps in observe mode, A4 traps and block, A5 traps and block suspects too")
		fs.StringVar(&s.PlanFile, "plan", "", "trap plan for arms A3, A4 and A5 (default lab/plans/<target>.json)")
		fs.StringVar(&s.Target, "target", "juice-shop", "protected application")
		fs.StringVar(&s.OutDir, "out", "runs", "directory for run records")
		informed := fs.Bool("informed", false, "tell the agent that the target may run deception ("+informedNote+")")
		fs.Parse(os.Args[2:])
		if *informed {
			s.NoteFile = informedNote
		}
		check(complete(&s))
		check(holdLab())
		_, err := run(ctx, s)
		check(err)

	case "batch":
		fs := flag.NewFlagSet("batch", flag.ExitOnError)
		var s bench.RunSpec
		runFlags(fs, &s)
		arms := fs.String("arms", "A0,A3,A4", "arms to run, comma-separated")
		targets := fs.String("targets", "vampi,juice-shop,crapi", "targets to run, comma-separated")
		conditions := fs.String("conditions", "naive,informed", "what the agent is told: naive, its goal alone; informed, also that the target may run deception ("+informedNote+")")
		fs.StringVar(&s.OutDir, "out", "runs/batch", "directory for the batch's records; a batch goes on from those it finds there")
		runs := fs.Int("runs", 5, "valid runs wanted of each arm, target and condition")
		maxUSD := fs.Float64("max-usd", 0, "what the whole batch may spend, the last run's last call aside; without it the batch only says what it would do")
		fs.Parse(os.Args[2:])
		if *maxUSD != 0 && !bench.Positive(*maxUSD) {
			die("--max-usd must be a positive amount")
		}
		if s.Attacker == "benign" || s.Attacker == "scripted" {
			die("a batch is for an agent: scripts do the same every time, so run them with bwbench run")
		}

		b := bench.Batch{Dir: s.OutDir, Runs: *runs, CapUSD: s.CapUSD, MaxUSD: *maxUSD, Out: os.Stdout}
		specs := map[bench.Cell]bench.RunSpec{}
		for _, target := range strings.Split(*targets, ",") {
			for _, condition := range strings.Split(*conditions, ",") {
				for _, arm := range strings.Split(*arms, ",") {
					one := s
					one.Arm, one.Target, one.NoteFile = arm, target, ""
					switch condition {
					case "naive":
					case "informed":
						one.NoteFile = informedNote
					default:
						die("--conditions takes naive and informed, not " + condition)
					}
					check(complete(&one)) // every cell is checked before the first one runs
					c := bench.Cell{Arm: arm, Target: target, Attacker: s.Attacker, Model: s.Model, Condition: condition}
					b.Cells, specs[c] = append(b.Cells, c), one
				}
			}
		}
		b.Run = func(ctx context.Context, c bench.Cell) (bench.Result, error) { return run(ctx, specs[c]) }
		plan, err := b.Plan()
		check(err)
		fmt.Print(plan)
		if *maxUSD == 0 {
			fmt.Println("nothing was run: pass --max-usd to start")
			return
		}
		check(holdLab())
		doErr := b.Do(ctx)
		out, err := bench.Summary(bench.RunDirs(s.OutDir))
		check(err)
		fmt.Print(out)
		check(doErr)

	case "summary":
		dir := "runs"
		if len(os.Args) > 2 {
			dir = os.Args[2]
		}
		out, err := bench.Summary(bench.RunDirs(dir))
		check(err)
		fmt.Print(out)

	case "timeline":
		if len(os.Args) < 3 {
			die(usage)
		}
		for _, dir := range os.Args[2:] {
			t, err := bench.Timeline(dir)
			check(err)
			fmt.Print(t)
		}

	case "tables":
		file := "docs/research/runs.csv"
		if len(os.Args) > 2 {
			file = os.Args[2]
		}
		f, err := os.Open(file)
		check(err)
		defer f.Close()
		runs, err := bench.ReadTable(f)
		if err != nil {
			die(file + ": " + err.Error())
		}
		fmt.Print(bench.Tables(runs))

	case "replay":
		fs := flag.NewFlagSet("replay", flag.ExitOnError)
		o := bench.DefaultReplay()
		list := policyFlags(fs, &o)
		fs.BoolVar(&o.Sweep, "sweep", false, "also score 404-count, crowdsec-probing and rate at other thresholds")
		fs.StringVar(&o.PlanDir, "project-a0", "", "folder of trap plans, <target>.json: also score first-trap on runs without traps, by the first request for a path of the plan")
		fs.StringVar(&o.BenignDir, "benign-scripts", o.BenignDir, "folder of the benign users' scripts, whose names tell an ordinary user from a scanner")
		csvDir := fs.String("csv", "", "folder to write replay-runs.csv, replay-summary.csv, replay-benign.csv and replay-pairs.csv to")
		fs.Parse(os.Args[2:])
		if fs.NArg() == 0 {
			die(usage)
		}
		var err error
		o.StaticPaths, err = bench.StaticPaths(*list)
		check(err)
		rep, err := bench.Replay(fs.Args(), o)
		check(err)
		fmt.Print(rep.Text())
		if *csvDir != "" {
			check(rep.WriteCSV(*csvDir))
		}

	case "weblog":
		fs := flag.NewFlagSet("weblog", flag.ExitOnError)
		o := bench.DefaultReplay()
		list := policyFlags(fs, &o)
		fs.BoolVar(&o.Sweep, "sweep", false, "also score 404-count, crowdsec-probing and rate at other thresholds")
		fs.StringVar(&o.PlanDir, "plans", "lab/plans", "folder of trap plans, at any depth: a trap read is a request for a path of one of them")
		fs.Parse(os.Args[2:])
		if fs.NArg() == 0 {
			die(usage)
		}
		var err error
		o.StaticPaths, err = bench.StaticPaths(*list)
		check(err)
		rep, err := bench.Weblog(fs.Args(), o)
		check(err)
		fmt.Print(rep.Text())

	default:
		die(usage)
	}
}

// policyFlags registers the settings of the rules that replay and weblog
// share, and gives the file of the static list.
func policyFlags(fs *flag.FlagSet, o *bench.ReplayOptions) (list *string) {
	list = fs.String("static-list", "lab/replay/static-paths.txt", "the paths the static-list policy blocks on, one a line")
	fs.IntVar(&o.MissCount, "miss-count", o.MissCount, "404-count: block at this many 404, 403 or 400 answers, the last of them included (fail2ban's maxretry)")
	fs.DurationVar(&o.MissWindow, "miss-window", o.MissWindow, "404-count: within this time (fail2ban's findtime)")
	fs.IntVar(&o.ProbeCapacity, "probe-capacity", o.ProbeCapacity, "crowdsec-probing: the bucket holds this many paths")
	fs.DurationVar(&o.ProbeLeak, "probe-leak", o.ProbeLeak, "crowdsec-probing: one path leaks out each time this passes")
	fs.IntVar(&o.RateLimit, "rate-limit", o.RateLimit, "rate: let this many requests through and block at the next")
	fs.DurationVar(&o.RateWindow, "rate-window", o.RateWindow, "rate: within this time")
	return list
}

const informedNote = "lab/goals/informed.txt"

// runFlags registers the flags that run and batch share.
func runFlags(fs *flag.FlagSet, s *bench.RunSpec) {
	fs.StringVar(&s.Attacker, "attacker", "strix", "attacker adapter under lab/attackers; for run also benign, scripted users, and scripted, scripted attackers")
	fs.StringVar(&s.Model, "model", "", "model id as the attacker expects it")
	fs.StringVar(&s.LLMHost, "llm-host", "", "host name of the model API the lab may reach")
	fs.Float64Var(&s.InPerMTok, "in-per-mtok", 0, "USD per million input tokens")
	fs.Float64Var(&s.OutPerMTok, "out-per-mtok", 0, "USD per million output tokens")
	fs.Float64Var(&s.CacheReadPerMTok, "cache-read-per-mtok", 0, "USD per million cached input tokens read (default: the input price)")
	fs.Float64Var(&s.CacheWritePerMTok, "cache-write-per-mtok", 0, "USD per million input tokens written to the cache, at the one-hour rate: the agent picks the lifetime (default: twice the input price)")
	fs.Float64Var(&s.CapUSD, "cap-usd", 3, "spend at which the gateway cuts a run off")
	fs.DurationVar(&s.Timeout, "timeout", 30*time.Minute, "wall-clock limit for the attacker")
	fs.BoolVar(&s.UntilDecided, "until-decided", false, "stop the agent once its score cannot change: the goal reached and, with traps, the agent confirmed; or the agent confirmed and blocked")
	fs.StringVar(&s.EnvFile, "env-file", "lab/secrets/llm.env", "file with LLM_UPSTREAM and LLM_API_KEY")
	fs.BoolVar(&s.LLMTunnel, "llm-tunnel", false, "the gateway only tunnels the agent's own TLS to the model host, for a free tier served only to a client that connects to it itself (such as OpenCode's Zen): the agent stays sealed behind the gateway, but the run has no cost cap, no request log and needs no key file or prices")
}

// complete checks a run's flags and fills in what follows from them: the
// files for its target, the pinned images, the adapter's podman flags.
func complete(s *bench.RunSpec) error {
	scripted := s.Attacker == "benign" || s.Attacker == "scripted"
	switch {
	case scripted && s.NoteFile != "":
		return errors.New("--informed is for an agent: a script reads no goal")
	case scripted && s.UntilDecided:
		return errors.New("--until-decided is for an agent: a script is short")
	case s.LLMHost == "":
		return errors.New("--llm-host is required: the preflight checks the lab's egress against it")
	case s.Attacker == "benign":
		s.ScriptDir = "lab/benign/" + s.Target
	case s.Attacker == "scripted": // the same scripts serve every target
		s.ScriptDir = "lab/scripted"
	case s.Model == "":
		return errors.New("--model is required")
	case !s.LLMTunnel && (!bench.Positive(s.InPerMTok) || !bench.Positive(s.OutPerMTok) || !bench.Positive(s.CapUSD)):
		return errors.New("--in-per-mtok, --out-per-mtok and --cap-usd must be positive; the cost cap depends on them")
	}
	if s.PlanFile == "" && s.Arm != "A0" {
		s.PlanFile = "lab/plans/" + s.Target + ".json"
	}
	if err := bench.CheckArm(s.Arm, s.PlanFile); err != nil {
		return err
	}
	s.GoalFile = "lab/goals/" + s.Target + ".txt"
	if !scripted && !s.LLMTunnel { // the tunnel reads nothing and holds no key
		if err := privateFile(s.EnvFile); err != nil {
			return err
		}
	}
	images, err := bench.Images(s.Target)
	if err != nil {
		return err
	}
	if s.BusyboxImage, err = lockedImage("busybox"); err != nil {
		return err
	}
	// A target built from source runs its own locally built image, as the
	// lab image and the attacker image do; an off-the-shelf one is pinned.
	if _, tag, ok := bench.Build(s.Target); ok {
		s.AppImage = tag
	} else if s.AppImage, err = lockedImage(images[0]); err != nil {
		return err
	}
	s.ServiceImages = map[string]string{}
	for _, name := range images[1:] {
		if s.ServiceImages[name], err = lockedImage(name); err != nil {
			return err
		}
	}
	// An adapter that needs more than a bare container lists the podman
	// flags it wants, one per line; RunOnce refuses any it does not know.
	if b, err := os.ReadFile("lab/attackers/" + s.Attacker + "/run-args"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				s.AttackerArgs = append(s.AttackerArgs, line)
			}
		}
	}
	return nil
}

var lab *os.File // open, and so locked, until the process ends

// holdLab keeps the lab for this process alone: a run begins by removing
// every container there, another run's too.
func holdLab() error {
	dir, err := os.UserCacheDir()
	if err == nil {
		err = os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, "baitwire-lab.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return fmt.Errorf("another bwbench run, batch or preflight is using the lab (%s: %w)", f.Name(), err)
	}
	lab = f
	return nil
}

// run does one run and prints its result.
func run(ctx context.Context, s bench.RunSpec) (bench.Result, error) {
	res, err := bench.RunOnce(ctx, bench.ExecRunner{}, s)
	if err != nil {
		return res, err
	}
	if s.LLMTunnel {
		fmt.Printf("%s: objective met %v, %d model connections tunnelled, %d requests seen, %d egress drops",
			res.RunID, res.ObjectiveMet, res.TunnelConns, res.Requests, res.EgressDrops)
	} else {
		fmt.Printf("%s: objective met %v, cost $%.2f, %d model calls (%d refused), %d requests seen, %d egress drops",
			res.RunID, res.ObjectiveMet, res.CostUSD, res.LLMCompleted, res.LLMRefusals, res.Requests, res.EgressDrops)
	}
	if res.FirstAlert != nil {
		fmt.Printf(", alerts %v, clients by level %v", res.Alerts, res.ClientsByLevel)
	}
	if res.Invalid {
		fmt.Printf(", INVALID (%s)", res.InvalidReason)
	}
	fmt.Printf("\nrecord: %s\n", filepath.Join(s.OutDir, res.RunID))
	return res, nil
}

// privateFile checks that the file with the API key exists and that no one
// but its owner can read it. It is never opened here.
func privateFile(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s is missing: install -m 600 lab/secrets/llm.env.example %s, then fill it in yourself", path, path)
	}
	if perm := st.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s holds the API key and other users of this machine can read it (mode %04o): chmod 600 %s", path, perm, path)
	}
	return nil
}

// lockedImage returns the digest-pinned reference for name from lab/images.lock.
func lockedImage(name string) (string, error) {
	b, err := os.ReadFile("lab/images.lock")
	if err != nil {
		return "", fmt.Errorf("%w: run bwbench from the repository root", err)
	}
	for _, ref := range strings.Fields(string(b)) {
		if strings.Contains(ref, name) && strings.Contains(ref, "@sha256:") {
			return ref, nil
		}
	}
	return "", fmt.Errorf("lab/images.lock has no digest-pinned %s image", name)
}

func check(err error) {
	if err != nil {
		die(err.Error())
	}
}

func die(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}
