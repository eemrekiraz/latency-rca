package analyze

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/eemrekiraz/latency-rca/internal/cgroup"
	"github.com/eemrekiraz/latency-rca/internal/probe"
)

type fakeNames map[uint64]cgroup.Info

func (f fakeNames) Lookup(id uint64) cgroup.Info {
	if i, ok := f[id]; ok {
		return i
	}
	return cgroup.Info{ID: id, Kind: "unknown", Name: "?"}
}

const (
	cgSelf  = 100
	cgNoisy = 200
	cgHost  = 1
)

var names = fakeNames{
	cgSelf:  {ID: cgSelf, Kind: "container", Name: "orders"},
	cgNoisy: {ID: cgNoisy, Kind: "container", Name: "noisy"},
	cgHost:  {ID: cgHost, Kind: "host", Name: "host"},
}

var t0 = time.Unix(1_700_000_000, 0)

func req(runq, net, disk, app, other time.Duration) probe.Request {
	total := runq + net + disk + app + other
	return probe.Request{Start: t0, End: t0.Add(total), Port: 8080, CgroupID: cgSelf, Comm: "python3",
		RunQueue: runq, Network: net, DiskIO: disk, OnCPU: app, Other: other}
}

func window(cpuNoisy time.Duration, ioNoisy uint64) *Window {
	w := NewWindow(4, time.Minute)
	w.Add(Snapshot{At: t0.Add(-2 * time.Second), CPU: map[uint64]time.Duration{}, IOBytes: map[uint64]uint64{}, IOOps: map[uint64]uint64{}})
	w.Add(Snapshot{At: t0.Add(2 * time.Second),
		CPU:     map[uint64]time.Duration{cgNoisy: cpuNoisy, cgSelf: 100 * time.Millisecond},
		IOBytes: map[uint64]uint64{cgNoisy: ioNoisy, cgSelf: 1 << 20},
		IOOps:   map[uint64]uint64{cgNoisy: ioNoisy / 4096, cgSelf: 256}})
	return w
}

func init() { nowFn = func() time.Time { return t0.Add(2 * time.Second) } }

var nowFn func() time.Time

func NewTestEngine(n Namer, w *Window, slow time.Duration) *Engine {
	e := NewEngine(n, w, slow)
	e.Now = nowFn
	return e
}

func warm(e *Engine) {
	for i := 0; i < 50; i++ {
		e.Observe(req(200*time.Microsecond, 2*time.Millisecond, 1*time.Millisecond, 5*time.Millisecond, 0))
	}
}

func TestNoisyNeighbourCPU(t *testing.T) {
	e := NewTestEngine(names, window(12*time.Second, 0), 0)
	warm(e)
	r := req(150*time.Millisecond, 3*time.Millisecond, time.Millisecond, 6*time.Millisecond, 0)
	r.Blame = []probe.Blame{{CgroupID: cgNoisy, Wait: 140 * time.Millisecond}, {CgroupID: cgSelf, Wait: 10 * time.Millisecond}}
	d, slow := e.Observe(r)
	if !slow {
		t.Fatal("expected slow")
	}
	if d.Cause != CPUQueue || d.Culprit != "noisy" {
		t.Fatalf("got %s/%s: %s", d.Cause, d.Culprit, d.Summary)
	}
	if !strings.Contains(d.Summary, "75%") { // 12s of CPU over 4s on 4 CPUs
		t.Fatalf("summary should carry CPU share: %s", d.Summary)
	}
	if !d.Parts[0].Root || d.Parts[0].Component != CPUQueue {
		t.Fatalf("root part should be first: %+v", d.Parts)
	}
}

func TestSelfContention(t *testing.T) {
	e := NewTestEngine(names, window(0, 0), 0)
	warm(e)
	r := req(120*time.Millisecond, 2*time.Millisecond, time.Millisecond, 6*time.Millisecond, 0)
	r.Blame = []probe.Blame{{CgroupID: cgSelf, Wait: 120 * time.Millisecond}}
	d, _ := e.Observe(r)
	if d.Cause != App || d.Kind != "self" || d.RootPart != CPUQueue {
		t.Fatalf("got %s/%s/%s", d.Cause, d.Kind, d.RootPart)
	}
}

func TestRetransmits(t *testing.T) {
	e := NewTestEngine(names, window(0, 0), 0)
	warm(e)
	r := req(0, 210*time.Millisecond, time.Millisecond, 5*time.Millisecond, 0)
	r.Retransmits = 2
	r.RetransPeer = netip.MustParseAddrPort("10.0.3.14:9000")
	r.NetPeer = r.RetransPeer
	d, _ := e.Observe(r)
	if d.Cause != Network || d.Culprit != "10.0.3.14:9000" || !strings.Contains(d.Summary, "2 TCP retransmit") {
		t.Fatalf("got %s/%s: %s", d.Cause, d.Culprit, d.Summary)
	}
}

func TestSlowDownstream(t *testing.T) {
	e := NewTestEngine(names, window(0, 0), 0)
	warm(e)
	r := req(0, 90*time.Millisecond, time.Millisecond, 5*time.Millisecond, 0)
	r.NetPeer = netip.MustParseAddrPort("172.18.0.3:9000")
	d, _ := e.Observe(r)
	if d.Cause != Network || !strings.HasPrefix(d.Summary, "slow downstream") {
		t.Fatalf("got %s: %s", d.Cause, d.Summary)
	}
}

func TestDiskNeighbour(t *testing.T) {
	e := NewTestEngine(names, window(0, 400<<20), 0)
	warm(e)
	d, _ := e.Observe(req(0, 2*time.Millisecond, 80*time.Millisecond, 5*time.Millisecond, 0))
	if d.Cause != Disk || d.Culprit != "noisy" {
		t.Fatalf("got %s/%s: %s", d.Cause, d.Culprit, d.Summary)
	}
}

func TestAppCode(t *testing.T) {
	e := NewTestEngine(names, window(0, 0), 0)
	warm(e)
	d, _ := e.Observe(req(time.Millisecond, 2*time.Millisecond, time.Millisecond, 200*time.Millisecond, 0))
	if d.Cause != App {
		t.Fatalf("got %s", d.Cause)
	}
}

func TestBaselineSubtraction(t *testing.T) {
	// A service whose normal requests spend 50ms in the network: a request
	// with 60ms network and 40ms extra disk is a disk problem.
	e := NewTestEngine(names, window(0, 0), 80*time.Millisecond)
	for i := 0; i < 50; i++ {
		e.Observe(req(0, 50*time.Millisecond, time.Millisecond, 5*time.Millisecond, 0))
	}
	d, slow := e.Observe(req(0, 60*time.Millisecond, 41*time.Millisecond, 5*time.Millisecond, 0))
	if !slow || d.Cause != Disk {
		t.Fatalf("slow=%v cause=%s", slow, d.Cause)
	}
}

func TestAutoThreshold(t *testing.T) {
	e := NewTestEngine(names, nil, 0)
	if got := e.Threshold(8080); got != 100*time.Millisecond {
		t.Fatalf("cold threshold %v", got)
	}
	warm(e) // total ~8.2ms -> 3x = 24.6ms
	if got := e.Threshold(8080); got < 20*time.Millisecond || got > 30*time.Millisecond {
		t.Fatalf("warm threshold %v", got)
	}
}

func TestIdleWakeup(t *testing.T) {
	e := NewTestEngine(names, window(0, 0), 0)
	warm(e)
	r := req(90*time.Millisecond, 2*time.Millisecond, time.Millisecond, 6*time.Millisecond, 0)
	r.Blame = []probe.Blame{{CgroupID: 0, Wait: 80 * time.Millisecond}, {CgroupID: cgSelf, Wait: 10 * time.Millisecond}}
	d, _ := e.Observe(r)
	if d.Cause != CPUQueue || d.Culprit != "cpu wakeup" {
		t.Fatalf("got %s/%s", d.Cause, d.Culprit)
	}
}

func TestFastRequestsSkipDiagnosis(t *testing.T) {
	e := NewTestEngine(names, window(0, 0), 0)
	warm(e)
	d, slow := e.Observe(req(0, 2*time.Millisecond, time.Millisecond, 5*time.Millisecond, 0))
	if slow || len(d.Parts) != 0 {
		t.Fatalf("fast request should not be diagnosed: %+v", d)
	}
	e.DiagnoseAll = true
	d, _ = e.Observe(req(0, 2*time.Millisecond, time.Millisecond, 5*time.Millisecond, 0))
	if len(d.Parts) == 0 {
		t.Fatal("DiagnoseAll should diagnose")
	}
}

func TestBaselineResetsAfterLongSlowPeriod(t *testing.T) {
	e := NewTestEngine(names, nil, 0)
	warm(e)
	r := req(0, 200*time.Millisecond, time.Millisecond, 5*time.Millisecond, 0)
	for i := 0; i < ResetAfterRequests; i++ {
		r.Start = t0.Add(time.Duration(i) * 400 * time.Millisecond)
		r.End = r.Start.Add(206 * time.Millisecond)
		e.Observe(r)
	}
	if e.Resets != 1 {
		t.Fatalf("resets = %d", e.Resets)
	}
}
