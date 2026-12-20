package analyze

import (
	"sort"
	"sync"
	"time"
)

// Snapshot is a point-in-time copy of cumulative per-cgroup counters.
type Snapshot struct {
	At      time.Time
	CPU     map[uint64]time.Duration
	IOBytes map[uint64]uint64
	IOOps   map[uint64]uint64
}

// Window keeps recent snapshots so we can ask "who used the CPU / disk
// between t0 and t1".
type Window struct {
	mu    sync.Mutex
	snaps []Snapshot
	keep  time.Duration
	NCPU  int
}

// NewWindow keeps `keep` worth of history.
func NewWindow(ncpu int, keep time.Duration) *Window {
	if ncpu < 1 {
		ncpu = 1
	}
	return &Window{NCPU: ncpu, keep: keep}
}

// Add appends a snapshot (must be in time order).
func (w *Window) Add(s Snapshot) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.snaps = append(w.snaps, s)
	cut := 0
	for cut < len(w.snaps)-2 && s.At.Sub(w.snaps[cut].At) > w.keep {
		cut++
	}
	w.snaps = w.snaps[cut:]
}

// Usage is one cgroup's share of a resource over an interval.
type Usage struct {
	CgroupID uint64
	CPUPct   float64 // percent of total machine CPU (0..100)
	IOBytes  uint64
	IOOps    uint64
}

// Span returns per-cgroup usage between the snapshot at or before t0 and the
// first snapshot at or after t1. At least minSpan of history is used so very
// short requests still get a stable answer.
func (w *Window) Span(t0, t1 time.Time, minSpan time.Duration) ([]Usage, time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.snaps) < 2 {
		return nil, 0
	}
	if t1.Sub(t0) < minSpan {
		t0 = t1.Add(-minSpan)
	}
	a := 0
	for i := range w.snaps {
		if !w.snaps[i].At.After(t0) {
			a = i
		}
	}
	b := len(w.snaps) - 1
	for i := len(w.snaps) - 1; i >= 0; i-- {
		if !w.snaps[i].At.Before(t1) {
			b = i
		}
	}
	if b <= a {
		if a > 0 {
			a = b - 1
		} else {
			b = a + 1
		}
	}
	if b >= len(w.snaps) || a < 0 {
		return nil, 0
	}
	sa, sb := w.snaps[a], w.snaps[b]
	el := sb.At.Sub(sa.At)
	if el <= 0 {
		return nil, 0
	}
	ids := map[uint64]bool{}
	for k := range sb.CPU {
		ids[k] = true
	}
	for k := range sb.IOBytes {
		ids[k] = true
	}
	out := make([]Usage, 0, len(ids))
	capNs := float64(el) * float64(w.NCPU)
	for id := range ids {
		u := Usage{CgroupID: id}
		if d := sb.CPU[id] - sa.CPU[id]; d > 0 {
			u.CPUPct = 100 * float64(d) / capNs
		}
		if sb.IOBytes[id] > sa.IOBytes[id] {
			u.IOBytes = sb.IOBytes[id] - sa.IOBytes[id]
		}
		if sb.IOOps[id] > sa.IOOps[id] {
			u.IOOps = sb.IOOps[id] - sa.IOOps[id]
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CgroupID < out[j].CgroupID })
	return out, el
}
