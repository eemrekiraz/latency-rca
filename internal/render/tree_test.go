package render

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/eemrekiraz/latency-rca/internal/analyze"
	"github.com/eemrekiraz/latency-rca/internal/cgroup"
	"github.com/eemrekiraz/latency-rca/internal/probe"
)

func sample() analyze.Diagnosis {
	t0 := time.Date(2026, 12, 20, 21, 0, 0, 0, time.UTC)
	r := probe.Request{Start: t0, End: t0.Add(240 * time.Millisecond), PID: 42, Comm: "python3", Port: 8080,
		Client: netip.MustParseAddrPort("10.0.0.9:51000")}
	return analyze.Diagnosis{Request: r, Service: cgroup.Info{Name: "orders"}, Cause: analyze.CPUQueue,
		Summary: `noisy neighbour: "report-worker" held the CPU`,
		Parts: []analyze.Part{
			{Component: analyze.CPUQueue, Duration: 150 * time.Millisecond, Root: true},
			{Component: analyze.Network, Duration: 60 * time.Millisecond, Note: "2 TCP retransmit(s)"},
			{Component: analyze.Disk, Duration: 20 * time.Millisecond},
			{Component: analyze.App, Duration: 10 * time.Millisecond},
			{Component: analyze.Other, Duration: 0},
		}}
}

func TestTree(t *testing.T) {
	var b bytes.Buffer
	Tree(&b, sample(), Options{MinPart: time.Millisecond})
	out := b.String()
	for _, want := range []string{"orders", "total 240 ms", "├─ 150 ms  CPU run-queue wait", "← ROOT CAUSE",
		"report-worker", "└─  10 ms  application code"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "other off-CPU") {
		t.Errorf("zero part should be hidden:\n%s", out)
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	if err := JSON(&b, sample(), true); err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(b.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v["total_ns"].(float64) != 240e6 || v["diagnosis"].(map[string]any)["cause"] != "cpu-queue" {
		t.Fatalf("bad json: %s", b.String())
	}
}

func TestCleanStripsEscapes(t *testing.T) {
	d := sample()
	d.Request.Comm = "evil\x1b]52;c;AAAA\x07"
	d.Service.Name = "x\x1b[2Ky"
	d.Summary = "\x9b31mfake"
	var b bytes.Buffer
	Tree(&b, d, Options{})
	if strings.ContainsAny(b.String(), "\x1b\x07\u009b") {
		t.Fatalf("control characters leaked: %q", b.String())
	}
}
