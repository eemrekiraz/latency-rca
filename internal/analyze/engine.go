// Package analyze turns per-request kernel timings into a root-cause verdict.
package analyze

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/eemrekiraz/latency-rca/internal/cgroup"
	"github.com/eemrekiraz/latency-rca/internal/probe"
)

// Component is one place a request can spend its time.
type Component string

const (
	CPUQueue Component = "cpu-queue"
	Network  Component = "network"
	Disk     Component = "disk"
	App      Component = "app"
	Other    Component = "other"
)

// Components in display order.
var Components = []Component{CPUQueue, Network, Disk, App, Other}

// Part is one line of the per-request timeline.
type Part struct {
	Component Component     `json:"component"`
	Duration  time.Duration `json:"duration_ns"`
	Note      string        `json:"note,omitempty"`
	Root      bool          `json:"root_cause,omitempty"`
}

// Diagnosis is the verdict for one request.
type Diagnosis struct {
	Request  probe.Request `json:"-"`
	Service  cgroup.Info   `json:"-"`
	Cause    Component     `json:"cause"`
	Excess   time.Duration `json:"excess_ns"`
	Culprit  string        `json:"culprit,omitempty"`
	Kind     string        `json:"culprit_kind,omitempty"` // container, address, self
	CPUPct   float64       `json:"culprit_cpu_pct,omitempty"`
	Summary  string        `json:"summary"`
	Parts    []Part        `json:"parts"`
	Baseline bool          `json:"baseline_ready"`
	// RootPart is the timeline line marked as root cause. It differs from
	// Cause when e.g. the service queues behind its own threads: the time is
	// CPU queueing, but the cause is the application.
	RootPart Component `json:"root_part"`
}

// Namer resolves cgroup IDs; cgroup.Resolver implements it.
type Namer interface {
	Lookup(id uint64) cgroup.Info
}

// Engine keeps per-service baselines and produces diagnoses.
type Engine struct {
	Names  Namer
	Window *Window
	// Requests at least this slow are diagnosed. 0 means "auto": 3x the
	// baseline median total, but never below 20ms.
	Slow time.Duration
	// How many recent normal requests form the baseline.
	BaselineSize int
	// MinBaseline is how many samples we need before trusting the baseline.
	MinBaseline int

	// Now returns the current time; the usage window ends here. Requests are
	// diagnosed within milliseconds of finishing, so "the last N seconds up to
	// now" covers the request without relying on kernel/user clock mapping.
	Now func() time.Time
	// DiagnoseAll also builds verdicts for fast requests (for --all output).
	DiagnoseAll bool
	// Resets counts baseline rebuilds after long all-slow periods.
	Resets int

	mu   sync.Mutex
	base map[uint16]*ring
}

// span returns per-cgroup usage over max(2s, request duration) ending now.
func (e *Engine) span(r probe.Request) ([]Usage, time.Duration) {
	if e.Window == nil {
		return nil, 0
	}
	now := time.Now()
	if e.Now != nil {
		now = e.Now()
	}
	d := r.Total()
	if d < 2*time.Second {
		d = 2 * time.Second
	}
	return e.Window.Span(now.Add(-d), now, d)
}

// A baseline is rebuilt after this many consecutive slow requests spanning at
// least ResetAfter.
var (
	ResetAfterRequests = 1000
	ResetAfter         = 5 * time.Minute
)

// NewEngine returns an engine with sane defaults.
func NewEngine(n Namer, w *Window, slow time.Duration) *Engine {
	return &Engine{Names: n, Window: w, Slow: slow, BaselineSize: 512, MinBaseline: 30,
		base: map[uint16]*ring{}}
}

type sample [6]time.Duration // CPUQueue, Network, Disk, App, Other, Total

type ring struct {
	buf   []sample
	next  int
	full  bool
	dirty int    // samples added since the cached medians were computed
	med   sample // cached medians
	hasM  bool

	slowStreak      int       // consecutive slow requests
	slowStreakSince time.Time // when the streak started
}

func (r *ring) add(s sample) {
	r.dirty++
	if !r.full && len(r.buf) < cap(r.buf) {
		r.buf = append(r.buf, s)
		return
	}
	r.full = true
	r.buf[r.next] = s
	r.next = (r.next + 1) % len(r.buf)
}

// medians are recomputed at most every 16 new samples (or while the ring is
// still small); sorting on every request dominated the tool's CPU use.
func (r *ring) medians() sample {
	if r.hasM && (r.dirty < 16 || len(r.buf) >= 256 && r.dirty < 32) {
		return r.med
	}
	r.med = r.computeMedians()
	r.hasM = true
	r.dirty = 0
	return r.med
}

func (r *ring) computeMedians() sample {
	var m sample
	if len(r.buf) == 0 {
		return m
	}
	col := make([]time.Duration, len(r.buf))
	for c := range m {
		for i, s := range r.buf {
			col[i] = s[c]
		}
		slices.Sort(col)
		m[c] = col[len(col)/2]
	}
	return m
}

func toSample(r probe.Request) sample {
	return sample{r.RunQueue, r.Network, r.DiskIO, r.OnCPU, r.Other, r.Total()}
}

// Threshold reports the slow threshold currently in force for a port.
func (e *Engine) Threshold(port uint16) time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.thresholdLocked(port)
}

func (e *Engine) thresholdLocked(port uint16) time.Duration {
	if e.Slow > 0 {
		return e.Slow
	}
	b := e.base[port]
	if b == nil || len(b.buf) < e.MinBaseline {
		return 100 * time.Millisecond
	}
	t := 3 * b.medians()[5]
	if t < 20*time.Millisecond {
		t = 20 * time.Millisecond
	}
	return t
}

// Observe feeds one request. It returns a diagnosis and whether the request
// was slow. Fast requests update the baseline.
func (e *Engine) Observe(r probe.Request) (Diagnosis, bool) {
	e.mu.Lock()
	b := e.base[r.Port]
	if b == nil {
		b = &ring{buf: make([]sample, 0, e.BaselineSize)}
		e.base[r.Port] = b
	}
	thr := e.thresholdLocked(r.Port)
	slow := r.Total() >= thr
	var med sample
	ready := len(b.buf) >= e.MinBaseline
	if ready {
		med = b.medians()
	}
	if !slow {
		b.add(toSample(r))
		b.slowStreak = 0
	} else {
		if b.slowStreak == 0 {
			b.slowStreakSince = r.End
		}
		b.slowStreak++
		// Everything has been "slow" for minutes: the service changed (deploy,
		// new load level). Start a new baseline instead of flagging forever.
		if b.slowStreak >= ResetAfterRequests && r.End.Sub(b.slowStreakSince) >= ResetAfter {
			*b = ring{buf: make([]sample, 0, e.BaselineSize)}
			e.Resets++
		}
	}
	e.mu.Unlock()
	if !slow && !e.DiagnoseAll {
		return Diagnosis{Request: r, Baseline: ready}, false
	}
	return e.Diagnose(r, med, ready), slow
}

// Diagnose picks the component with the largest excess over its baseline
// median and names the culprit.
func (e *Engine) Diagnose(r probe.Request, med sample, ready bool) Diagnosis {
	d := Diagnosis{Request: r, Baseline: ready}
	if e.Names != nil {
		d.Service = e.Names.Lookup(r.CgroupID)
	}
	cur := toSample(r)
	best, bestEx := App, time.Duration(-1<<62)
	for i, c := range Components {
		ex := cur[i] - med[i]
		// Prefer an environmental cause over "app" when they are close:
		// app time is what the developer already sees in their profiler.
		if c == App {
			ex = ex * 9 / 10
		}
		if ex > bestEx {
			best, bestEx = c, ex
		}
	}
	d.Cause, d.Excess = best, bestEx
	if d.Excess < 0 {
		d.Excess = 0
	}
	d.RootPart = d.Cause
	e.explain(&d)

	for i, c := range Components {
		p := Part{Component: c, Duration: cur[i], Root: c == d.RootPart}
		p.Note = e.note(&d, c)
		d.Parts = append(d.Parts, p)
	}
	sort.SliceStable(d.Parts, func(i, j int) bool { return d.Parts[i].Duration > d.Parts[j].Duration })
	return d
}

func (e *Engine) name(id uint64) cgroup.Info {
	if e.Names == nil {
		return cgroup.Info{ID: id, Name: fmt.Sprintf("cgroup#%d", id)}
	}
	return e.Names.Lookup(id)
}

func (e *Engine) explain(d *Diagnosis) {
	r := d.Request
	switch d.Cause {
	case CPUQueue:
		// The heaviest other cgroup that held the CPU while we waited. It wins
		// over "ourselves" when it caused at least a quarter of the wait.
		top, topWait := uint64(0), time.Duration(0)
		for _, b := range r.Blame {
			if b.CgroupID == r.CgroupID || b.CgroupID == 0 {
				continue
			}
			if b.Wait > topWait {
				top, topWait = b.CgroupID, b.Wait
			}
		}
		if topWait > 0 && topWait*4 >= r.RunQueue {
			inf := e.name(top)
			d.Culprit, d.Kind = inf.Name, "container"
			if inf.Kind != "container" && inf.Kind != "pod" {
				d.Kind = inf.Kind
			}
			pct := e.cpuPct(r, top)
			d.CPUPct = pct
			what := "noisy neighbour"
			if inf.Kind == "host" {
				what = "kernel/host threads (softirq, I/O completion, kworkers)"
			}
			d.Summary = fmt.Sprintf("%s: %q held the CPU for %s of the %s queue wait (%.0f%% of machine CPU)",
				what, inf.Name, ms(topWait), ms(r.RunQueue), pct)
			return
		}
		// Blame is ourselves or idle: look at the machine.
		if u := e.topCPU(r, r.CgroupID); u.CgroupID != 0 && u.CPUPct >= 20 {
			inf := e.name(u.CgroupID)
			d.Culprit, d.Kind, d.CPUPct = inf.Name, "container", u.CPUPct
			d.Summary = fmt.Sprintf("CPU contention: %q is using %.0f%% of machine CPU", inf.Name, u.CPUPct)
			return
		}
		var self, idle time.Duration
		for _, b := range r.Blame {
			switch b.CgroupID {
			case r.CgroupID:
				self += b.Wait
			case 0:
				idle += b.Wait
			}
		}
		if self >= idle {
			// The service queues behind its own threads/processes: the
			// application is saturating the CPUs it is allowed to use.
			d.Cause = App
			d.Culprit, d.Kind = d.Service.Name, "self"
			d.Summary = fmt.Sprintf("the service saturates its own CPUs: its threads queued behind each other for %s (more CPU work than CPUs)", ms(self))
			return
		}
		d.Culprit, d.Kind = "cpu wakeup", "host"
		d.Summary = "slow wakeups: the CPU was idle but the thread still waited (on VMs usually hypervisor steal/vCPU wakeup latency)"
	case Network:
		if r.Retransmits > 0 {
			peer := r.RetransPeer
			if !peer.IsValid() {
				peer = r.NetPeer
			}
			d.Culprit, d.Kind = addr(peer), "address"
			d.Summary = fmt.Sprintf("packet loss: %d TCP retransmit(s) to %s", r.Retransmits, addr(peer))
			return
		}
		d.Culprit, d.Kind = addr(r.NetPeer), "address"
		d.Summary = fmt.Sprintf("slow downstream: waited %s on %s", ms(r.Network), addr(r.NetPeer))
	case Disk:
		if u := e.topIO(r, r.CgroupID); u.CgroupID != 0 {
			inf := e.name(u.CgroupID)
			d.Culprit, d.Kind = inf.Name, "container"
			d.Summary = fmt.Sprintf("disk contention: %q is submitting %s/s of I/O (%d bios/s) to shared storage",
				inf.Name, bytesHuman(u.IOBytes), u.IOOps)
			return
		}
		d.Culprit, d.Kind = d.Service.Name, "self"
		d.Summary = fmt.Sprintf("slow disk I/O (%s blocked in I/O)", ms(r.DiskIO))
	case Other:
		d.Culprit, d.Kind = d.Service.Name, "self"
		d.Summary = "blocked off-CPU outside disk/network (locks, sleeps, futex)"
	default:
		d.Culprit, d.Kind = d.Service.Name, "self"
		d.Summary = "application code (on-CPU time) is the largest contributor"
	}
}

func (e *Engine) note(d *Diagnosis, c Component) string {
	r := d.Request
	switch c {
	case CPUQueue:
		if c == d.Cause && d.Kind == "container" {
			return fmt.Sprintf("%q used %.0f%% CPU", d.Culprit, e.cpuPct(r, e.cgByName(r)))
		}
		return ""
	case Network:
		s := ""
		if r.Retransmits > 0 {
			s = fmt.Sprintf("%d TCP retransmit(s)", r.Retransmits)
		}
		if r.NetPeer.IsValid() && r.Network > 0 {
			if s != "" {
				s += ", "
			}
			s += "peer " + addr(r.NetPeer)
		}
		return s
	case Disk:
		if c == d.Cause && d.Kind == "container" {
			return fmt.Sprintf("%q saturating the disk", d.Culprit)
		}
	case App:
		return "on-CPU"
	}
	return ""
}

// cgByName returns the top-blamed cgroup (helper for notes).
func (e *Engine) cgByName(r probe.Request) uint64 {
	top, w := uint64(0), time.Duration(0)
	for _, b := range r.Blame {
		if b.Wait > w && b.CgroupID != r.CgroupID {
			top, w = b.CgroupID, b.Wait
		}
	}
	if top == 0 {
		return e.topCPU(r, r.CgroupID).CgroupID
	}
	return top
}

func (e *Engine) cpuPct(r probe.Request, cg uint64) float64 {
	if e.Window == nil {
		return 0
	}
	us, _ := e.span(r)
	for _, u := range us {
		if u.CgroupID == cg {
			return u.CPUPct
		}
	}
	return 0
}

func (e *Engine) topCPU(r probe.Request, exclude uint64) Usage {
	if e.Window == nil {
		return Usage{}
	}
	us, _ := e.span(r)
	var best Usage
	for _, u := range us {
		if u.CgroupID == exclude || e.isHost(u.CgroupID) {
			continue
		}
		if u.CPUPct > best.CPUPct {
			best = u
		}
	}
	return best
}

// topIO returns the heaviest other disk user, if it is a real contender
// (at least 1 MiB/s over the window).
func (e *Engine) topIO(r probe.Request, exclude uint64) Usage {
	if e.Window == nil {
		return Usage{}
	}
	us, el := e.span(r)
	var best Usage
	for _, u := range us {
		if u.CgroupID == exclude {
			continue
		}
		if u.IOBytes > best.IOBytes {
			best = u
		}
	}
	if el <= 0 {
		return Usage{}
	}
	perSec := float64(best.IOBytes) / el.Seconds()
	if perSec < 1<<20 {
		return Usage{}
	}
	best.IOBytes = uint64(perSec)
	best.IOOps = uint64(float64(best.IOOps) / el.Seconds())
	return best
}

func (e *Engine) isHost(id uint64) bool {
	if e.Names == nil {
		return false
	}
	return e.Names.Lookup(id).Kind == "host"
}

func addr(a netip.AddrPort) string {
	if !a.IsValid() {
		return "unknown peer"
	}
	return a.String()
}

func ms(d time.Duration) string {
	switch {
	case d >= 10*time.Millisecond:
		return fmt.Sprintf("%d ms", d.Milliseconds())
	case d >= time.Millisecond:
		return fmt.Sprintf("%.1f ms", float64(d)/1e6)
	default:
		return fmt.Sprintf("%d µs", d.Microseconds())
	}
}

// Ms formats a duration the way the CLI does.
func Ms(d time.Duration) string { return ms(d) }

func bytesHuman(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%d B", b)
}
