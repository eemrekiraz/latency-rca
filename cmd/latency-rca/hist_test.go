package main

import (
	"testing"
	"time"
)

func TestHistQuantiles(t *testing.T) {
	var h hist
	for i := 1; i <= 100; i++ {
		h.add(time.Duration(i) * time.Millisecond)
	}
	check := func(q float64, want time.Duration) {
		got := h.quantile(q)
		if got < want || float64(got) > float64(want)*1.06 {
			t.Errorf("q%.2f = %v, want ~%v", q, got, want)
		}
	}
	check(0.5, 50*time.Millisecond)
	check(0.99, 99*time.Millisecond) // nearest rank, not the max
	check(1, 100*time.Millisecond)
	var empty hist
	if empty.quantile(0.5) != 0 {
		t.Error("empty histogram")
	}
}

func TestParsePorts(t *testing.T) {
	cfg, err := parseFlags([]string{"--port", "8080, 443"})
	if err != nil || len(cfg.ports) != 2 || cfg.ports[1] != 443 {
		t.Fatalf("%v %+v", err, cfg.ports)
	}
	if _, err := parseFlags([]string{"--port", "0"}); err == nil {
		t.Fatal("port 0 accepted")
	}
}
