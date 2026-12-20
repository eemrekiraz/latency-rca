package main

import (
	"math"
	"time"
)

// hist is a fixed-size log histogram (5% wide buckets from 1µs to about a day) so
// percentiles over an unbounded run use constant memory.
type hist struct {
	counts [520]uint64
	n      uint64
}

const histBase = 1.05

func (h *hist) add(d time.Duration) {
	us := float64(d) / 1e3
	i := 0
	if us > 1 {
		i = int(math.Log(us) / math.Log(histBase))
	}
	if i >= len(h.counts) {
		i = len(h.counts) - 1
	}
	h.counts[i]++
	h.n++
}

// quantile returns the upper edge of the bucket holding the nearest-rank q
// quantile (q in 0..1), or 0 when empty.
func (h *hist) quantile(q float64) time.Duration {
	if h.n == 0 {
		return 0
	}
	rank := uint64(math.Ceil(q * float64(h.n)))
	if rank < 1 {
		rank = 1
	}
	var seen uint64
	for i, c := range h.counts {
		seen += c
		if seen >= rank {
			return time.Duration(math.Pow(histBase, float64(i+1)) * 1e3)
		}
	}
	return 0
}
