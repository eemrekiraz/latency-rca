// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// latency-rca kernel side.
//
// For every thread that serves a request on one of the target TCP ports we
// keep a small state machine (struct thr) that splits wall-clock time into:
//
//   oncpu  - the thread was running (application code + kernel work)
//   runq   - the thread was runnable but waiting for a CPU
//   io     - the thread was blocked in io_schedule() (disk / page-cache miss)
//   net    - the thread was blocked inside a TCP call on a non-server socket
//            (waiting for a downstream service)
//   other  - any other blocking (locks, sleeps, futex, ...)
//
// A request starts when tcp_recvmsg() returns data on a server socket and
// ends when the same thread calls tcp_sendmsg() on that socket. If the thread
// was woken up just before the read (blocked in recv/epoll), the request start
// is moved back to the wakeup so the CPU queueing before the read counts too.
//
// Runqueue wait is blamed on the cgroup that was running on the CPU right
// before the thread got it back. Per-cgroup CPU time and block-I/O are summed
// for all tasks so user space can name a noisy neighbour.

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_PORTS 8
#define MAX_BLAME 4
#define TASK_COMM_LEN 16
#define AF_INET 2
#define AF_INET6 10

enum st { ST_NONE = 0, ST_ONCPU = 1, ST_RUNQ = 2, ST_BLOCKED = 3 };
enum blk { BLK_OTHER = 0, BLK_IO = 1, BLK_NET = 2 };

/* Set from user space before load. Ports in host byte order. */
const volatile __u16 target_ports[MAX_PORTS] = {};
const volatile __u32 n_ports = 0;
const volatile __u64 min_report_ns = 0;

struct blame {
	__u64 cgid;
	__u64 ns;
};

struct addr {
	__u8 a[16];
	__u16 port; /* host order */
	__u16 family;
};

struct thr {
	__u64 last_ts;
	__u64 start_ns;
	__u64 end_ns; /* end of the previous request */
	__u64 server_sk;
	__u64 net_sk; /* non-zero while inside a TCP call on a downstream sock */
	__u64 oncpu_ns, runq_ns, io_ns, net_ns, other_ns;
	__u64 cgid;
	struct blame blame[MAX_BLAME];
	struct addr net_peer;
	struct addr retrans_peer;
	__u32 retrans;
	__u32 wakeups;
	__u8 state;
	__u8 blk;
	__u8 active;
	__u8 pad;
};

struct event {
	__u64 start_ns;
	__u64 end_ns;
	__u64 oncpu_ns, runq_ns, io_ns, net_ns, other_ns;
	__u64 cgid;
	struct blame blame[MAX_BLAME];
	struct addr client;
	struct addr net_peer;
	struct addr retrans_peer;
	__u32 pid;
	__u32 tid;
	__u32 retrans;
	__u32 wakeups;
	__u16 port;
	__u16 pad;
	char comm[TASK_COMM_LEN];
};

struct cg_io {
	__u64 bytes;
	__u64 ops;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 32768);
	__type(key, __u32);
	__type(value, struct thr);
} threads SEC(".maps");

/* tid -> sock pointer, stashed between kprobe and kretprobe */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768);
	__type(key, __u32);
	__type(value, __u64);
} recv_args SEC(".maps");

/* sock -> owning tid, for retransmit attribution */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, __u32);
} sock_owner SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, __u64);
} cg_cpu SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, struct cg_io);
} cg_blkio SEC(".maps");

/* Per-cgroup maps are LRU so cgroup churn (CI jobs, k8s pods) cannot fill
 * them up and silently stop attribution; the coldest cgroups are evicted. */
/* cgroup -> TCP retransmits on sockets owned by its request threads */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, __u64);
} cg_retrans SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} cpu_last SEC(".maps");

/* sock whose data-ready callback is running on this CPU (0 = none). Wakeups
 * issued while it is set are wakeups by network data: the woken thread was
 * waiting for the network, whether in recv(), poll(), select() or epoll. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} sk_waking SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} events SEC(".maps");

/* user space flips this to 1 to see the event count, for overhead tests */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

enum { CNT_EVENTS = 0, CNT_DROPS = 1, CNT_RETRANS = 2 };

static __always_inline void cnt_add(__u32 idx, __u64 v)
{
	__u64 *c = bpf_map_lookup_elem(&counters, &idx);
	if (c)
		__sync_fetch_and_add(c, v);
}

static __always_inline void map_add(void *map, __u64 key, __u64 v)
{
	__u64 *p = bpf_map_lookup_elem(map, &key);
	if (p) {
		__sync_fetch_and_add(p, v);
		return;
	}
	bpf_map_update_elem(map, &key, &v, BPF_NOEXIST);
	p = bpf_map_lookup_elem(map, &key);
	/* lost race with another CPU that created the entry first */
	if (p && *p != v)
		__sync_fetch_and_add(p, v);
}

struct task_struct___o {
	volatile long int state;
} __attribute__((preserve_access_index));

static __always_inline long task_state(struct task_struct *t)
{
	if (bpf_core_field_exists(t->__state))
		return BPF_CORE_READ(t, __state);
	return BPF_CORE_READ((struct task_struct___o *)t, state);
}

static __always_inline bool is_server_port(__u16 port)
{
#pragma unroll
	for (int i = 0; i < MAX_PORTS; i++) {
		if (i >= n_ports)
			break;
		if (target_ports[i] == port)
			return true;
	}
	return false;
}

static __always_inline __u16 sk_local_port(struct sock *sk)
{
	return BPF_CORE_READ(sk, __sk_common.skc_num);
}

static __always_inline void sk_peer(struct sock *sk, struct addr *out)
{
	__u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);
	out->family = fam;
	out->port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (fam == AF_INET) {
		__u32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		__builtin_memset(out->a, 0, sizeof(out->a));
		__builtin_memcpy(out->a, &d, 4);
	} else if (fam == AF_INET6) {
		BPF_CORE_READ_INTO(out->a, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}
}

static __always_inline void add_blame(struct thr *t, __u64 cg, __u64 ns)
{
	int victim = 0;
	__u64 min = (__u64)-1;
#pragma unroll
	for (int i = 0; i < MAX_BLAME; i++) {
		if (t->blame[i].cgid == cg) {
			t->blame[i].ns += ns;
			return;
		}
		if (t->blame[i].ns < min) {
			min = t->blame[i].ns;
			victim = i;
		}
	}
	/* space-saving style replacement keeps the heavy hitters */
	if (victim >= 0 && victim < MAX_BLAME) {
		t->blame[victim].cgid = cg;
		t->blame[victim].ns = min == (__u64)-1 ? ns : min + ns;
		if (min == 0)
			t->blame[victim].ns = ns;
	}
}

/* Close the currently open interval [last_ts, now) into its bucket. */
static __always_inline void account(struct thr *t, __u64 now)
{
	if (!t->last_ts || now < t->last_ts) {
		t->last_ts = now;
		return;
	}
	__u64 d = now - t->last_ts;
	switch (t->state) {
	case ST_ONCPU:
		t->oncpu_ns += d;
		break;
	case ST_RUNQ:
		t->runq_ns += d;
		break;
	case ST_BLOCKED:
		if (t->blk == BLK_IO)
			t->io_ns += d;
		else if (t->blk == BLK_NET)
			t->net_ns += d;
		else
			t->other_ns += d;
		break;
	}
	t->last_ts = now;
}

static __always_inline void reset_window(struct thr *t, __u64 now, __u8 state)
{
	t->start_ns = now;
	t->last_ts = now;
	t->state = state;
	t->oncpu_ns = t->runq_ns = t->io_ns = t->net_ns = t->other_ns = 0;
	t->retrans = 0;
	t->wakeups = 0;
	__builtin_memset(t->blame, 0, sizeof(t->blame));
	__builtin_memset(&t->net_peer, 0, sizeof(t->net_peer));
	__builtin_memset(&t->retrans_peer, 0, sizeof(t->retrans_peer));
}

/* ------------------------------------------------------------------ */
/* scheduler                                                           */
/* ------------------------------------------------------------------ */

static __always_inline void on_wakeup(struct task_struct *p)
{
	__u32 tid = BPF_CORE_READ(p, pid);
	struct thr *t = bpf_map_lookup_elem(&threads, &tid);
	if (!t)
		return;
	__u64 now = bpf_ktime_get_ns();
	if (t->active) {
		if (t->state == ST_BLOCKED) {
			account(t, now);
			t->state = ST_RUNQ;
		}
		t->wakeups++;
		return;
	}
	/* Idle thread woken up: open a provisional window. If it reads a new
	 * request before blocking again, the window becomes the request. */
	reset_window(t, now, ST_RUNQ);
}

/* sched_waking runs in the waker's context (sched_wakeup may run later on
 * the target CPU), so this is where we can see *why* a thread is woken. */
SEC("tp_btf/sched_waking")
int BPF_PROG(handle_sched_waking, struct task_struct *p)
{
	__u32 zero = 0;
	__u64 *skp = bpf_map_lookup_elem(&sk_waking, &zero);
	if (!skp || !*skp)
		return 0;
	__u32 tid = BPF_CORE_READ(p, pid);
	struct thr *t = bpf_map_lookup_elem(&threads, &tid);
	if (!t || !t->active || t->state != ST_BLOCKED)
		return 0;
	if (*skp == t->server_sk)
		return 0;
	if (t->blk == BLK_OTHER) {
		t->blk = BLK_NET;
		sk_peer((struct sock *)*skp, &t->net_peer);
		bpf_map_update_elem(&sock_owner, skp, &tid, BPF_ANY);
	}
	return 0;
}

static __always_inline void set_sk_waking(__u64 sk)
{
	__u32 zero = 0;
	__u64 *v = bpf_map_lookup_elem(&sk_waking, &zero);
	if (v)
		*v = sk;
}

SEC("fentry/sock_def_readable")
int BPF_PROG(fe_sock_def_readable, struct sock *sk)
{
	set_sk_waking((__u64)sk);
	return 0;
}

SEC("fexit/sock_def_readable")
int BPF_PROG(fx_sock_def_readable, struct sock *sk)
{
	set_sk_waking(0);
	return 0;
}

SEC("kprobe/sock_def_readable")
int BPF_KPROBE(kp_sock_def_readable, struct sock *sk)
{
	set_sk_waking((__u64)sk);
	return 0;
}

SEC("kretprobe/sock_def_readable")
int BPF_KRETPROBE(krp_sock_def_readable)
{
	set_sk_waking(0);
	return 0;
}

SEC("tp_btf/sched_wakeup")
int BPF_PROG(handle_sched_wakeup, struct task_struct *p)
{
	on_wakeup(p);
	return 0;
}

SEC("tp_btf/sched_wakeup_new")
int BPF_PROG(handle_sched_wakeup_new, struct task_struct *p)
{
	on_wakeup(p);
	return 0;
}

SEC("tp_btf/sched_switch")
int BPF_PROG(handle_sched_switch, bool preempt, struct task_struct *prev,
	     struct task_struct *next)
{
	__u64 now = bpf_ktime_get_ns();
	__u32 zero = 0;
	__u32 prev_tid = BPF_CORE_READ(prev, pid);
	__u32 next_tid = BPF_CORE_READ(next, pid);
	/* current task is still prev here */
	__u64 prev_cg = bpf_get_current_cgroup_id();

	__u64 *last = bpf_map_lookup_elem(&cpu_last, &zero);
	if (last) {
		if (*last && prev_tid != 0 && now > *last)
			map_add(&cg_cpu, prev_cg, now - *last);
		*last = now;
	}

	struct thr *t = bpf_map_lookup_elem(&threads, &prev_tid);
	if (t) {
		account(t, now);
		if (task_state(prev) == 0) {
			t->state = ST_RUNQ; /* preempted, still runnable */
		} else {
			t->state = ST_BLOCKED;
			if (t->net_sk)
				t->blk = BLK_NET;
			else if (BPF_CORE_READ_BITFIELD_PROBED(prev, in_iowait))
				t->blk = BLK_IO;
			else
				t->blk = BLK_OTHER;
			if (t->blk == BLK_NET && t->active)
				sk_peer((struct sock *)t->net_sk, &t->net_peer);
		}
	}

	t = bpf_map_lookup_elem(&threads, &next_tid);
	if (t) {
		if (t->state == ST_RUNQ && t->last_ts && now > t->last_ts)
			add_blame(t, prev_tid ? prev_cg : 0, now - t->last_ts);
		account(t, now);
		t->state = ST_ONCPU;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* TCP                                                                 */
/* ------------------------------------------------------------------ */

static __always_inline void finish(struct thr *t, __u32 tid, struct sock *sk,
				   __u64 now)
{
	account(t, now);
	__u64 dur = now > t->start_ns ? now - t->start_ns : 0;
	if (dur >= min_report_ns) {
		struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (!e) {
			cnt_add(CNT_DROPS, 1);
		} else {
			e->start_ns = t->start_ns;
			e->end_ns = now;
			e->oncpu_ns = t->oncpu_ns;
			e->runq_ns = t->runq_ns;
			e->io_ns = t->io_ns;
			e->net_ns = t->net_ns;
			e->other_ns = t->other_ns;
			e->cgid = t->cgid;
			__builtin_memcpy(e->blame, t->blame, sizeof(e->blame));
			sk_peer(sk, &e->client);
			__builtin_memcpy(&e->net_peer, &t->net_peer, sizeof(e->net_peer));
			__builtin_memcpy(&e->retrans_peer, &t->retrans_peer,
					 sizeof(e->retrans_peer));
			e->pid = bpf_get_current_pid_tgid() >> 32;
			e->tid = tid;
			e->retrans = t->retrans;
			e->wakeups = t->wakeups;
			e->port = sk_local_port(sk);
			e->pad = 0;
			bpf_get_current_comm(e->comm, sizeof(e->comm));
			bpf_ringbuf_submit(e, 0);
			cnt_add(CNT_EVENTS, 1);
		}
	}
	t->active = 0;
	t->end_ns = now;
	t->server_sk = 0;
}

static __always_inline int on_recv_enter(struct sock *sk)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	bool srv = is_server_port(sk_local_port(sk));
	struct thr *t = bpf_map_lookup_elem(&threads, &tid);
	if (!t) {
		if (!srv)
			return 0;
		struct thr z = {};
		__u64 now = bpf_ktime_get_ns();
		z.start_ns = now;
		z.last_ts = now;
		z.state = ST_ONCPU;
		z.cgid = bpf_get_current_cgroup_id();
		bpf_map_update_elem(&threads, &tid, &z, BPF_NOEXIST);
		t = bpf_map_lookup_elem(&threads, &tid);
		if (!t)
			return 0;
	}
	__u64 skp = (__u64)sk;
	bpf_map_update_elem(&recv_args, &tid, &skp, BPF_ANY);
	bpf_map_update_elem(&sock_owner, &skp, &tid, BPF_ANY);
	if (!srv)
		t->net_sk = skp;
	return 0;
}

static __always_inline int on_recv_exit(int ret)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	__u64 *skp = bpf_map_lookup_elem(&recv_args, &tid);
	if (!skp)
		return 0;
	__u64 skv = *skp;
	bpf_map_delete_elem(&recv_args, &tid);
	struct thr *t = bpf_map_lookup_elem(&threads, &tid);
	if (!t)
		return 0;
	if (t->net_sk == skv)
		t->net_sk = 0;
	if (ret <= 0 || t->active)
		return 0;
	struct sock *sk = (struct sock *)skv;
	if (!is_server_port(sk_local_port(sk)))
		return 0;

	__u64 now = bpf_ktime_get_ns();
	if (t->start_ns == 0 || t->start_ns <= t->end_ns) {
		/* back-to-back request without blocking: start now */
		reset_window(t, now, ST_ONCPU);
	} else {
		/* keep the window opened at wakeup (includes CPU queueing) */
		account(t, now);
	}
	t->state = ST_ONCPU;
	t->active = 1;
	t->server_sk = skv;
	t->cgid = bpf_get_current_cgroup_id();
	return 0;
}

static __always_inline int on_send_enter(struct sock *sk)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct thr *t = bpf_map_lookup_elem(&threads, &tid);
	if (!t)
		return 0;
	__u64 skp = (__u64)sk;
	bpf_map_update_elem(&sock_owner, &skp, &tid, BPF_ANY);
	if (t->active && skp == t->server_sk) {
		finish(t, tid, sk, bpf_ktime_get_ns());
		return 0;
	}
	if (!is_server_port(sk_local_port(sk)))
		t->net_sk = skp;
	return 0;
}

static __always_inline int on_net_exit(void)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct thr *t = bpf_map_lookup_elem(&threads, &tid);
	if (t)
		t->net_sk = 0;
	return 0;
}

/* Blocking connect() to a downstream also counts as network time. */
static __always_inline int on_connect_enter(struct socket *sock)
{
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct thr *t = bpf_map_lookup_elem(&threads, &tid);
	if (!t)
		return 0;
	__u64 skp = (__u64)BPF_CORE_READ(sock, sk);
	t->net_sk = skp;
	bpf_map_update_elem(&sock_owner, &skp, &tid, BPF_ANY);
	return 0;
}

/* Two attach flavours: fentry/fexit (lower overhead, needs 5.17+ for
 * bpf_get_func_ret) and kprobes (works everywhere). User space loads one. */

SEC("fentry/tcp_recvmsg")
int BPF_PROG(fe_tcp_recvmsg, struct sock *sk)
{
	return on_recv_enter(sk);
}

SEC("fexit/tcp_recvmsg")
int fx_tcp_recvmsg(void *ctx)
{
	__u64 ret = 0;
	bpf_get_func_ret(ctx, &ret);
	return on_recv_exit((int)ret);
}

SEC("fentry/tcp_sendmsg")
int BPF_PROG(fe_tcp_sendmsg, struct sock *sk)
{
	return on_send_enter(sk);
}

SEC("fexit/tcp_sendmsg")
int fx_tcp_sendmsg(void *ctx)
{
	return on_net_exit();
}

SEC("fentry/inet_stream_connect")
int BPF_PROG(fe_inet_stream_connect, struct socket *sock)
{
	return on_connect_enter(sock);
}

SEC("fexit/inet_stream_connect")
int fx_inet_stream_connect(void *ctx)
{
	return on_net_exit();
}

SEC("kprobe/tcp_recvmsg")
int BPF_KPROBE(kp_tcp_recvmsg, struct sock *sk)
{
	return on_recv_enter(sk);
}

SEC("kretprobe/tcp_recvmsg")
int BPF_KRETPROBE(krp_tcp_recvmsg, int ret)
{
	return on_recv_exit(ret);
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(kp_tcp_sendmsg, struct sock *sk)
{
	return on_send_enter(sk);
}

SEC("kretprobe/tcp_sendmsg")
int BPF_KRETPROBE(krp_tcp_sendmsg)
{
	return on_net_exit();
}

SEC("kprobe/inet_stream_connect")
int BPF_KPROBE(kp_inet_stream_connect, struct socket *sock)
{
	return on_connect_enter(sock);
}

SEC("kretprobe/inet_stream_connect")
int BPF_KRETPROBE(krp_inet_stream_connect)
{
	return on_net_exit();
}

/* Stable prefix of the tcp_retransmit_skb tracepoint record (since 4.15). */
struct tp_tcp_retrans {
	__u64 common;
	const void *skbaddr;
	const void *skaddr;
};

SEC("tracepoint/tcp/tcp_retransmit_skb")
int tp_tcp_retransmit(struct tp_tcp_retrans *ctx)
{
	__u64 skp = (__u64)ctx->skaddr;
	cnt_add(CNT_RETRANS, 1);
	__u32 *tid = bpf_map_lookup_elem(&sock_owner, &skp);
	if (!tid)
		return 0;
	__u32 k = *tid;
	struct thr *t = bpf_map_lookup_elem(&threads, &k);
	if (!t)
		return 0;
	map_add(&cg_retrans, t->cgid, 1);
	if (t->active) {
		t->retrans++;
		sk_peer((struct sock *)skp, &t->retrans_peer);
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* block I/O per cgroup (for the disk noisy-neighbour verdict)          */
/* ------------------------------------------------------------------ */

/* The owner of a bio is its blkcg (set by the submitter, kept through
 * device-mapper remaps and writeback), not whatever task happens to run the
 * tracepoint. Fall back to the current task's cgroup without blk-cgroup. */
SEC("tp_btf/block_bio_queue")
int BPF_PROG(handle_block_bio_queue, struct bio *bio)
{
	__u64 cg = 0;
	struct blkcg_gq *blkg = BPF_CORE_READ(bio, bi_blkg);
	if (blkg)
		cg = BPF_CORE_READ(blkg, blkcg, css.cgroup, kn, id);
	if (!cg)
		cg = bpf_get_current_cgroup_id();
	__u64 bytes = BPF_CORE_READ(bio, bi_iter.bi_size);
	struct cg_io *v = bpf_map_lookup_elem(&cg_blkio, &cg);
	if (v) {
		__sync_fetch_and_add(&v->bytes, bytes);
		__sync_fetch_and_add(&v->ops, 1);
		return 0;
	}
	struct cg_io n = { .bytes = bytes, .ops = 1 };
	bpf_map_update_elem(&cg_blkio, &cg, &n, BPF_NOEXIST);
	return 0;
}

/* keep types in BTF for bpf2go */
const struct event *unused_event __attribute__((unused));
const struct cg_io *unused_cg_io __attribute__((unused));

char LICENSE[] SEC("license") = "Dual BSD/GPL";
