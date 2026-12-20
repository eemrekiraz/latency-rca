package probe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// MaxPorts must match MAX_PORTS in bpf/latrca.bpf.c.
const MaxPorts = 8

// Options configures what the kernel side watches.
type Options struct {
	Ports     []uint16      // server ports that define a "request"
	MinReport time.Duration // requests faster than this are not sent to user space
}

// Blame is runqueue wait attributed to the cgroup that held the CPU.
type Blame struct {
	CgroupID uint64
	Wait     time.Duration
}

// Request is one server-side request as seen from the kernel.
type Request struct {
	Start, End time.Time // wall clock (converted from CLOCK_MONOTONIC)
	PID, TID   uint32
	Comm       string
	Port       uint16
	CgroupID   uint64
	Client     netip.AddrPort

	OnCPU, RunQueue, DiskIO, Network, Other time.Duration

	Blame       []Blame
	NetPeer     netip.AddrPort // downstream the thread blocked on
	Retransmits uint32
	RetransPeer netip.AddrPort
	Wakeups     uint32
}

// Total is the request's wall-clock duration.
func (r Request) Total() time.Duration { return r.End.Sub(r.Start) }

// CgroupCounters are cumulative per-cgroup counters since load.
type CgroupCounters struct {
	CPU        map[uint64]time.Duration
	IOBytes    map[uint64]uint64
	IOOps      map[uint64]uint64
	Retransmit map[uint64]uint64
}

// Probe owns the loaded objects and links.
type Probe struct {
	coll   *ebpf.Collection
	links  []link.Link
	rd     *ringbuf.Reader
	bootNs int64 // wall time (ns) minus monotonic time (ns)
	// Flavour is "fentry" or "kprobe", whichever attached.
	Flavour string
}

var fentryProgs = []string{"fe_tcp_recvmsg", "fx_tcp_recvmsg", "fe_tcp_sendmsg", "fx_tcp_sendmsg",
	"fe_inet_stream_connect", "fx_inet_stream_connect", "fe_sock_def_readable", "fx_sock_def_readable"}
var kprobeProgs = []string{"kp_tcp_recvmsg", "krp_tcp_recvmsg", "kp_tcp_sendmsg", "krp_tcp_sendmsg",
	"kp_inet_stream_connect", "krp_inet_stream_connect", "kp_sock_def_readable", "krp_sock_def_readable"}

// Load verifies, loads and attaches all programs. It prefers fentry/fexit and
// falls back to kprobes on kernels without trampolines or bpf_get_func_ret.
func Load(o Options) (*Probe, error) {
	if len(o.Ports) == 0 || len(o.Ports) > MaxPorts {
		return nil, fmt.Errorf("need 1..%d ports, got %d", MaxPorts, len(o.Ports))
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}
	p, errF := load(o, "fentry")
	if errF == nil {
		return p, nil
	}
	p, errK := load(o, "kprobe")
	if errK == nil {
		return p, nil
	}
	return nil, fmt.Errorf("fentry: %v; kprobe: %w", errF, errK)
}

func load(o Options, flavour string) (*Probe, error) {
	spec, err := loadLatrca()
	if err != nil {
		return nil, err
	}
	var ports [MaxPorts]uint16
	copy(ports[:], o.Ports)
	if err := spec.Variables["target_ports"].Set(ports); err != nil {
		return nil, err
	}
	if err := spec.Variables["n_ports"].Set(uint32(len(o.Ports))); err != nil {
		return nil, err
	}
	if err := spec.Variables["min_report_ns"].Set(uint64(o.MinReport)); err != nil {
		return nil, err
	}
	drop := kprobeProgs
	if flavour == "kprobe" {
		drop = fentryProgs
	}
	if flavour == "none" { // tests: scheduler programs only
		drop = append(append([]string{}, kprobeProgs...), fentryProgs...)
	}
	for _, n := range drop {
		delete(spec.Programs, n)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("verifier rejected program: %+v", ve)
		}
		return nil, fmt.Errorf("load: %w", err)
	}
	p := &Probe{coll: coll, bootNs: monoOffset(), Flavour: flavour}
	prog := func(n string) *ebpf.Program { return coll.Programs[n] }
	add := func(what string, l link.Link, err error) error {
		if err != nil {
			return fmt.Errorf("attach %s: %w", what, err)
		}
		p.links = append(p.links, l)
		return nil
	}
	tracing := func(n string) error {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog(n)})
		return add(n, l, err)
	}
	steps := []func() error{
		func() error { return tracing("handle_sched_switch") },
		func() error { return tracing("handle_sched_wakeup") },
		func() error { return tracing("handle_sched_wakeup_new") },
		func() error { return tracing("handle_sched_waking") },
		func() error {
			l, err := link.Tracepoint("tcp", "tcp_retransmit_skb", prog("tp_tcp_retransmit"), nil)
			return add("tcp_retransmit_skb", l, err)
		},
		func() error {
			l, err := link.Tracepoint("block", "block_bio_queue", prog("tp_block_bio_queue"), nil)
			return add("block_bio_queue", l, err)
		},
	}
	if flavour == "none" {
		// nothing more
	} else if flavour == "fentry" {
		for _, n := range fentryProgs {
			n := n
			steps = append(steps, func() error { return tracing(n) })
		}
	} else {
		for _, fn := range []string{"tcp_recvmsg", "tcp_sendmsg", "inet_stream_connect", "sock_def_readable"} {
			fn := fn
			short := strings.TrimPrefix(fn, "")
			steps = append(steps,
				func() error {
					l, err := link.Kprobe(fn, prog("kp_"+short), nil)
					return add("kprobe "+fn, l, err)
				},
				func() error {
					l, err := link.Kretprobe(fn, prog("krp_"+short), nil)
					return add("kretprobe "+fn, l, err)
				})
		}
	}
	for _, s := range steps {
		if err := s(); err != nil {
			p.Close()
			return nil, err
		}
	}
	p.rd, err = ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// Close detaches everything.
func (p *Probe) Close() error {
	if p.rd != nil {
		p.rd.Close()
	}
	for _, l := range p.links {
		l.Close()
	}
	if p.coll != nil {
		p.coll.Close()
	}
	return nil
}

// Read blocks until the next request arrives. Returns ringbuf.ErrClosed after Close.
func (p *Probe) Read() (Request, error) {
	rec, err := p.rd.Read()
	if err != nil {
		return Request{}, err
	}
	var e latrcaEvent
	if err := binary.Read(bytes.NewReader(rec.RawSample), binary.NativeEndian, &e); err != nil {
		return Request{}, fmt.Errorf("decode event: %w", err)
	}
	return p.convert(&e), nil
}

// ErrClosed is returned by Read after Close.
var ErrClosed = ringbuf.ErrClosed

func (p *Probe) convert(e *latrcaEvent) Request {
	r := Request{
		Start:       time.Unix(0, int64(e.StartNs)+p.bootNs),
		End:         time.Unix(0, int64(e.EndNs)+p.bootNs),
		PID:         e.Pid,
		TID:         e.Tid,
		Comm:        cstr(e.Comm[:]),
		Port:        e.Port,
		CgroupID:    e.Cgid,
		Client:      toAddrPort(e.Client),
		OnCPU:       time.Duration(e.OncpuNs),
		RunQueue:    time.Duration(e.RunqNs),
		DiskIO:      time.Duration(e.IoNs),
		Network:     time.Duration(e.NetNs),
		Other:       time.Duration(e.OtherNs),
		NetPeer:     toAddrPort(e.NetPeer),
		Retransmits: e.Retrans,
		RetransPeer: toAddrPort(e.RetransPeer),
		Wakeups:     e.Wakeups,
	}
	for _, b := range e.Blame {
		if b.Ns > 0 {
			r.Blame = append(r.Blame, Blame{CgroupID: b.Cgid, Wait: time.Duration(b.Ns)})
		}
	}
	return r
}

// Counters snapshots the per-cgroup counters.
func (p *Probe) Counters() (CgroupCounters, error) {
	c := CgroupCounters{
		CPU:        map[uint64]time.Duration{},
		IOBytes:    map[uint64]uint64{},
		IOOps:      map[uint64]uint64{},
		Retransmit: map[uint64]uint64{},
	}
	var k, v uint64
	it := p.coll.Maps["cg_cpu"].Iterate()
	for it.Next(&k, &v) {
		c.CPU[k] = time.Duration(v)
	}
	errCPU := it.Err()
	var io latrcaCgIo
	it = p.coll.Maps["cg_blkio"].Iterate()
	for it.Next(&k, &io) {
		c.IOBytes[k] = io.Bytes
		c.IOOps[k] = io.Ops
	}
	errIO := it.Err()
	it = p.coll.Maps["cg_retrans"].Iterate()
	for it.Next(&k, &v) {
		c.Retransmit[k] = v
	}
	return c, errors.Join(errCPU, errIO, it.Err())
}

// Stats returns kernel-side counters: events sent, events dropped, retransmits seen.
func (p *Probe) Stats() (events, drops, retrans uint64) {
	var v uint64
	if p.coll.Maps["counters"].Lookup(uint32(0), &v) == nil {
		events = v
	}
	if p.coll.Maps["counters"].Lookup(uint32(1), &v) == nil {
		drops = v
	}
	if p.coll.Maps["counters"].Lookup(uint32(2), &v) == nil {
		retrans = v
	}
	return
}

// ProgramRuntime sums run_time_ns over all our programs. It is non-zero only
// when kernel.bpf_stats_enabled=1.
func (p *Probe) ProgramRuntime() (time.Duration, uint64) {
	var total time.Duration
	var cnt uint64
	for _, prog := range p.coll.Programs {
		st, err := prog.Stats()
		if err != nil {
			continue
		}
		total += st.Runtime
		cnt += st.RunCount
	}
	return total, cnt
}

func toAddrPort(a latrcaAddr) netip.AddrPort {
	switch a.Family {
	case 2:
		var b [4]byte
		copy(b[:], a.A[:4])
		return netip.AddrPortFrom(netip.AddrFrom4(b), a.Port)
	case 10:
		return netip.AddrPortFrom(netip.AddrFrom16(a.A).Unmap(), a.Port)
	}
	return netip.AddrPort{}
}

func cstr(b []int8) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}

// monoOffset returns realtime - monotonic in ns, used to turn
// bpf_ktime_get_ns() values into wall-clock times.
func monoOffset() int64 {
	wall := time.Now().UnixNano()
	mono := monotonicNow()
	return wall - mono
}
