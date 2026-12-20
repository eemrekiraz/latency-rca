// Package render prints diagnoses as a per-request timeline tree or JSON.
package render

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/eemrekiraz/latency-rca/internal/analyze"
)

var labels = map[analyze.Component]string{
	analyze.CPUQueue: "CPU run-queue wait",
	analyze.Network:  "network",
	analyze.Disk:     "disk I/O",
	analyze.App:      "application code",
	analyze.Other:    "other off-CPU wait",
}

// Options controls the tree output.
type Options struct {
	Color   bool
	MinPart time.Duration // hide parts shorter than this (root cause always shown)
}

const (
	red   = "\033[1;31m"
	dim   = "\033[2m"
	bold  = "\033[1m"
	reset = "\033[0m"
)

// Tree writes the human timeline for one diagnosis.
func Tree(w io.Writer, d analyze.Diagnosis, o Options) {
	r := d.Request
	c := func(code, s string) string {
		if !o.Color {
			return s
		}
		return code + s + reset
	}
	svc := Clean(d.Service.Name)
	if svc == "" || svc == "host" {
		svc = Clean(r.Comm)
	}
	client := ""
	if r.Client.IsValid() {
		client = " ← " + r.Client.String()
	}
	fmt.Fprintf(w, "%s %s  %s[%d] :%d%s  →  total %s\n",
		c(dim, r.End.Format("15:04:05.000")), c(bold, svc), Clean(r.Comm), r.PID, r.Port, client,
		c(bold, analyze.Ms(r.Total())))

	parts := make([]analyze.Part, 0, len(d.Parts))
	for _, p := range d.Parts {
		if p.Root || p.Duration >= o.MinPart {
			parts = append(parts, p)
		}
	}
	width := 0
	for _, p := range parts {
		if n := len(analyze.Ms(p.Duration)); n > width {
			width = n
		}
	}
	for i, p := range parts {
		last := i == len(parts)-1
		branch, cont := "├─", "│ "
		if last {
			branch, cont = "└─", "  "
		}
		dur := fmt.Sprintf("%*s", width, analyze.Ms(p.Duration))
		line := fmt.Sprintf("  %s %s  %-20s", branch, dur, labels[p.Component])
		if p.Root {
			line += c(red, "  ← ROOT CAUSE")
		}
		fmt.Fprintln(w, strings.TrimRight(line, " "))
		note := p.Note
		if p.Root {
			note = d.Summary
		}
		if note != "" {
			fmt.Fprintf(w, "  %s %s  %s\n", cont, strings.Repeat(" ", width), c(dim, "("+Clean(note)+")"))
		}
	}
}

// JSONRecord is the machine-readable form, one per line.
type JSONRecord struct {
	Time        time.Time          `json:"time"`
	Service     string             `json:"service"`
	CgroupPath  string             `json:"cgroup"`
	Comm        string             `json:"comm"`
	PID         uint32             `json:"pid"`
	TID         uint32             `json:"tid"`
	Port        uint16             `json:"port"`
	Client      string             `json:"client,omitempty"`
	TotalNs     int64              `json:"total_ns"`
	Slow        bool               `json:"slow"`
	Retransmits uint32             `json:"retransmits"`
	NetPeer     string             `json:"net_peer,omitempty"`
	Diagnosis   *analyze.Diagnosis `json:"diagnosis,omitempty"`
}

// JSON writes one line of JSON.
func JSON(w io.Writer, d analyze.Diagnosis, slow bool) error {
	r := d.Request
	rec := JSONRecord{
		Time: r.End, Service: d.Service.Name, CgroupPath: d.Service.Path, Comm: r.Comm,
		PID: r.PID, TID: r.TID, Port: r.Port, TotalNs: int64(r.Total()), Slow: slow,
		Retransmits: r.Retransmits,
	}
	if r.Client.IsValid() {
		rec.Client = r.Client.String()
	}
	if r.NetPeer.IsValid() {
		rec.NetPeer = r.NetPeer.String()
	}
	dd := d
	rec.Diagnosis = &dd
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}
