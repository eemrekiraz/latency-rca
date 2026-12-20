// Command latency-rca explains why individual requests on a Linux server were
// slow: CPU run-queue wait (noisy neighbours), TCP retransmits / slow
// downstreams, disk I/O, or the application itself.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/eemrekiraz/latency-rca/internal/analyze"
	"github.com/eemrekiraz/latency-rca/internal/cgroup"
	"github.com/eemrekiraz/latency-rca/internal/probe"
	"github.com/eemrekiraz/latency-rca/internal/render"
	"golang.org/x/term"
)

var version = "dev"

type config struct {
	ports       []uint16
	slow        time.Duration
	jsonOut     bool
	all         bool
	duration    time.Duration
	minPart     time.Duration
	color       bool
	summaryPath string
	quiet       bool
	debug       bool
	ignoreComm  map[string]bool
}

func main() {
	cfg, err := parseFlags(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "latency-rca:", err)
		os.Exit(2)
	}
	if err := run(cfg); err != nil {
		fmt.Fprintln(os.Stderr, "latency-rca:", err)
		os.Exit(1)
	}
}

func parseFlags(args []string) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("latency-rca", flag.ContinueOnError)
	ports := fs.String("port", "", "server TCP port(s) to watch, comma separated (required), e.g. 8080,443")
	fs.DurationVar(&cfg.slow, "slow", 0, "report requests slower than this (0 = auto: 3x baseline median, min 20ms)")
	fs.BoolVar(&cfg.jsonOut, "json", false, "print one JSON object per request instead of the tree")
	fs.BoolVar(&cfg.all, "all", false, "print every request, not only slow ones")
	fs.DurationVar(&cfg.duration, "duration", 0, "stop after this long (0 = until Ctrl-C)")
	fs.DurationVar(&cfg.minPart, "min-part", time.Millisecond, "hide timeline parts shorter than this")
	noColor := fs.Bool("no-color", false, "disable colours")
	fs.StringVar(&cfg.summaryPath, "summary-json", "", "write an end-of-run summary (causes, culprits, overhead) to this file")
	fs.BoolVar(&cfg.quiet, "quiet", false, "do not print per-request output (use with --summary-json)")
	fs.BoolVar(&cfg.debug, "debug", false, "print the top CPU / disk cgroups every 5s to stderr")
	ignore := fs.String("ignore-comm", "docker-proxy", "comma separated process names to ignore (port-forwarding proxies)")
	showVersion := fs.Bool("version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), `latency-rca %s - per-request latency root cause with eBPF

Usage: sudo latency-rca --port 8080 [flags]

Every request served on the given port(s) is split into CPU run-queue wait,
network, disk I/O, application code and other waits. Slow requests get a
verdict naming the cause: a noisy-neighbour container, TCP retransmits to a
peer, disk contention, or the application itself.

Flags:
`, version)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if *showVersion {
		fmt.Println("latency-rca", version)
		os.Exit(0)
	}
	if *ports == "" {
		fs.Usage()
		return cfg, errors.New("--port is required")
	}
	for _, p := range strings.Split(*ports, ",") {
		n, err := strconv.ParseUint(strings.TrimSpace(p), 10, 16)
		if err != nil || n == 0 {
			return cfg, fmt.Errorf("bad port %q", p)
		}
		cfg.ports = append(cfg.ports, uint16(n))
	}
	if len(cfg.ports) > probe.MaxPorts {
		return cfg, fmt.Errorf("at most %d ports", probe.MaxPorts)
	}
	cfg.ignoreComm = map[string]bool{}
	for _, c := range strings.Split(*ignore, ",") {
		if c = strings.TrimSpace(c); c != "" {
			cfg.ignoreComm[c] = true
		}
	}
	cfg.color = !*noColor && !cfg.jsonOut && term.IsTerminal(int(os.Stdout.Fd()))
	return cfg, nil
}

type summary struct {
	Version       string             `json:"version"`
	Ports         []uint16           `json:"ports"`
	Started       time.Time          `json:"started"`
	Seconds       float64            `json:"seconds"`
	Requests      int                `json:"requests"`
	Slow          int                `json:"slow"`
	Causes        map[string]int     `json:"causes"`
	Culprits      map[string]int     `json:"culprits"`
	TopCause      string             `json:"top_cause"`
	TopCulprit    string             `json:"top_culprit"`
	P50Ms         float64            `json:"p50_ms"`
	P99Ms         float64            `json:"p99_ms"`
	MeanParts     map[string]float64 `json:"mean_slow_parts_ms"`
	KernelEvents  uint64             `json:"kernel_events"`
	KernelDrops   uint64             `json:"kernel_drops"`
	RetransTotal  uint64             `json:"retransmits_seen"`
	BPFRuntimeNs  int64              `json:"bpf_runtime_ns"`
	BPFRunCount   uint64             `json:"bpf_run_count"`
	UserCPUNs     int64              `json:"tool_user_cpu_ns"`
	SysCPUNs      int64              `json:"tool_sys_cpu_ns"`
	NCPU          int                `json:"ncpu"`
	OverheadPct   float64            `json:"overhead_pct_of_machine"`
	BPFStatsKnown bool               `json:"bpf_stats_enabled"`
}

func run(cfg config) error {
	if os.Geteuid() != 0 {
		return errors.New("must run as root (or with CAP_BPF+CAP_PERFMON)")
	}
	p, err := probe.Load(probe.Options{Ports: cfg.ports})
	if err != nil {
		return err
	}
	defer p.Close()

	ncpu := runtime.NumCPU()
	win := analyze.NewWindow(ncpu, 60*time.Second)
	names := cgroup.NewResolver()
	eng := analyze.NewEngine(names, win, cfg.slow)
	eng.DiagnoseAll = cfg.all

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if cfg.duration > 0 {
		var c2 context.CancelFunc
		ctx, c2 = context.WithTimeout(ctx, cfg.duration)
		defer c2()
	}

	snapErrs := 0
	snap := func() {
		c, err := p.Counters()
		if err != nil {
			// a partial snapshot would look like a usage spike next time
			if snapErrs++; snapErrs <= 3 {
				fmt.Fprintln(os.Stderr, "latency-rca: reading cgroup counters:", err)
			}
			return
		}
		win.Add(analyze.Snapshot{At: time.Now(), CPU: c.CPU, IOBytes: c.IOBytes, IOOps: c.IOOps})
	}
	snap()
	go func() {
		n := 0
		var lastDrops uint64
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				snap()
				if _, drops, _ := p.Stats(); drops > lastDrops {
					fmt.Fprintf(os.Stderr, "latency-rca: WARNING: %d request events dropped (ring buffer full)\n", drops-lastDrops)
					lastDrops = drops
				}
				if cfg.debug {
					n++
					if n%10 == 0 {
						debugWindow(win, names)
					}
				}
			}
		}
	}()
	go func() {
		<-ctx.Done()
		p.Close()
	}()

	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	if !cfg.quiet && !cfg.jsonOut {
		fmt.Fprintf(os.Stderr, "latency-rca %s: watching port(s) %v on %d CPUs. Ctrl-C to stop.\n", version, cfg.ports, ncpu)
	}

	started := time.Now()
	var startRU syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &startRU)
	sum := summary{Version: version, Ports: cfg.ports, Started: started, Causes: map[string]int{},
		Culprits: map[string]int{}, MeanParts: map[string]float64{}, NCPU: ncpu}
	var totals hist
	readErrs := 0
	partSum := map[analyze.Component]time.Duration{}

	for {
		r, err := p.Read()
		if err == nil {
			readErrs = 0
		}
		if err != nil {
			if errors.Is(err, probe.ErrClosed) {
				break
			}
			// back off so a persistent error cannot spin a CPU or flood stderr
			if readErrs++; readErrs <= 5 {
				fmt.Fprintln(os.Stderr, "read:", err)
			}
			time.Sleep(time.Duration(min(readErrs, 100)) * 10 * time.Millisecond)
			continue
		}
		if cfg.ignoreComm[r.Comm] {
			continue
		}
		if cfg.debug && sum.Requests == 0 {
			fmt.Fprintf(os.Stderr, "[debug] first request ended %s, now %s (lag %s)\n",
				r.End.Format(time.RFC3339Nano), time.Now().Format(time.RFC3339Nano), time.Since(r.End))
		}
		d, slow := eng.Observe(r)
		sum.Requests++
		totals.add(r.Total())
		if slow {
			sum.Slow++
			sum.Causes[string(d.Cause)]++
			if d.Culprit != "" {
				sum.Culprits[string(d.Cause)+" | "+d.Culprit]++
			}
			for _, pt := range d.Parts {
				partSum[pt.Component] += pt.Duration
			}
		}
		if cfg.quiet || !(slow || cfg.all) {
			continue
		}
		if cfg.jsonOut {
			_ = render.JSON(out, d, slow)
		} else {
			render.Tree(out, d, render.Options{Color: cfg.color, MinPart: cfg.minPart})
			fmt.Fprintln(out)
		}
		out.Flush()
	}

	sum.Seconds = time.Since(started).Seconds()
	sum.KernelEvents, sum.KernelDrops, sum.RetransTotal = p.Stats()
	rt, rc := p.ProgramRuntime()
	sum.BPFRuntimeNs, sum.BPFRunCount = int64(rt), rc
	sum.BPFStatsKnown = rc > 0
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	sum.UserCPUNs = tvNs(ru.Utime) - tvNs(startRU.Utime)
	sum.SysCPUNs = tvNs(ru.Stime) - tvNs(startRU.Stime)
	capNs := sum.Seconds * 1e9 * float64(ncpu)
	if capNs > 0 {
		sum.OverheadPct = 100 * float64(sum.BPFRuntimeNs+sum.UserCPUNs+sum.SysCPUNs) / capNs
	}
	sum.P50Ms = float64(totals.quantile(0.50)) / 1e6
	sum.P99Ms = float64(totals.quantile(0.99)) / 1e6
	if sum.Slow > 0 {
		for c, v := range partSum {
			sum.MeanParts[string(c)] = float64(v) / float64(sum.Slow) / 1e6
		}
	}
	sum.TopCause = argmax(sum.Causes)
	sum.TopCulprit = argmax(sum.Culprits)

	if cfg.summaryPath != "" {
		b, _ := json.MarshalIndent(sum, "", "  ")
		// we run as root: never follow a symlink planted at the summary path
		f, err := os.OpenFile(cfg.summaryPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o644)
		if err != nil {
			return err
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if !cfg.jsonOut {
		printSummary(os.Stderr, sum)
	}
	return nil
}

func printSummary(w *os.File, s summary) {
	fmt.Fprintf(w, "\n%d requests, %d slow, p50 %.1f ms, p99 %.1f ms in %.0fs\n", s.Requests, s.Slow, s.P50Ms, s.P99Ms, s.Seconds)
	if s.Slow > 0 {
		fmt.Fprintln(w, "slow requests by root cause:")
		for _, k := range sortedKeys(s.Causes) {
			fmt.Fprintf(w, "  %-10s %d\n", k, s.Causes[k])
		}
		if s.TopCulprit != "" {
			fmt.Fprintf(w, "top culprit: %s (%d requests)\n", render.Clean(s.TopCulprit), s.Culprits[s.TopCulprit])
		}
	}
	if s.KernelDrops > 0 {
		fmt.Fprintf(w, "WARNING: %d request events dropped (ring buffer full); verdicts may miss requests\n", s.KernelDrops)
	}
	fmt.Fprintf(w, "tool overhead: %.2f%% of machine CPU", s.OverheadPct)
	if !s.BPFStatsKnown {
		fmt.Fprint(w, " (user space only; set sysctl kernel.bpf_stats_enabled=1 to include kernel side)")
	}
	fmt.Fprintln(w)
}

func sortedKeys(m map[string]int) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return m[ks[i]] > m[ks[j]] || (m[ks[i]] == m[ks[j]] && ks[i] < ks[j]) })
	return ks
}

func argmax(m map[string]int) string {
	ks := sortedKeys(m)
	if len(ks) == 0 {
		return ""
	}
	return ks[0]
}

func tvNs(t syscall.Timeval) int64 { return t.Sec*1e9 + int64(t.Usec)*1e3 }

func debugWindow(w *analyze.Window, names *cgroup.Resolver) {
	now := time.Now()
	us, el := w.Span(now.Add(-5*time.Second), now, 5*time.Second)
	sort.Slice(us, func(i, j int) bool { return us[i].CPUPct > us[j].CPUPct })
	var b strings.Builder
	fmt.Fprintf(&b, "[debug] last %.1fs, %d cgroups:", el.Seconds(), len(us))
	for i, u := range us {
		if i == 5 {
			break
		}
		fmt.Fprintf(&b, " %s=%.1f%%cpu/%dKiB", render.Clean(names.Lookup(u.CgroupID).Name), u.CPUPct, u.IOBytes>>10)
	}
	fmt.Fprintln(os.Stderr, b.String())
}
