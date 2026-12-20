# How latency-rca works

## The question

"Why was *this* request slow?" Averages per host or per container cannot
answer it. latency-rca follows the thread that serves one request through the
kernel and splits its wall-clock time into five buckets:

| bucket | what the thread was doing | how it is detected |
|---|---|---|
| **cpu-queue** | runnable, waiting for a CPU | `sched_wakeup` / preempted at `sched_switch` → next `sched_switch` that runs it |
| **network** | blocked inside a TCP call on a *downstream* socket | `tcp_recvmsg` / `tcp_sendmsg` / `inet_stream_connect` (fentry/fexit, kprobe fallback) mark the thread; time blocked while marked is network |
| **disk** | blocked in `io_schedule()` | `task_struct->in_iowait` at the moment the thread is switched out |
| **app** | on CPU | `sched_switch` in → `sched_switch` out |
| **other** | any other block (futex, sleep, mutex) | everything else |

## Request boundaries

A request starts when `tcp_recvmsg()` returns data on a socket whose local
port is one of `--port`, and ends when the same thread enters
`tcp_sendmsg()` on that socket. If the thread had just been woken up (it was
blocked in `recv`/`epoll`), the start moves back to the wakeup, so CPU queueing
*before* the read is counted too. Back-to-back keep-alive requests start at
the read.

This is server-side time to first response byte, per thread. It is exact for
thread-per-request servers (Java/Tomcat, Python, Ruby, PHP-FPM, most C/C++
servers). For runtimes that multiplex many requests on few threads (Go,
Node.js, async Rust) one thread can serve several requests in an interval, so
the split is approximate; see "Limits".

## Naming the culprit

* **cpu-queue**: each time the waiting thread finally gets the CPU, the wait is
  blamed on the cgroup of the task that ran just before it (`prev` in
  `sched_switch`). The top blamed cgroup that is not the service itself is the
  noisy neighbour. The window sampler adds its CPU share over the request.
* **disk**: `block_bio_queue` counts bytes and I/Os per cgroup. The heaviest
  other cgroup (≥ 1 MiB/s) over the request window is named.
* **network**: `tcp_retransmit_skb` is matched to the socket owner thread, so
  retransmits are counted per request with the peer address. Without
  retransmits the verdict is "slow downstream" with the peer the thread was
  blocked on.

cgroup IDs are mapped to names by walking `/sys/fs/cgroup` (cgroup v2 inode
= cgroup ID) and asking the Docker socket for container names. Kubernetes
(containerd/CRI-O) paths give pod UID and container ID; systemd units show
as `name.service`.

## Verdict

The engine keeps the median of each bucket over the last 512 normal requests
per port. For a slow request (`--slow`, or automatically 3× the median total,
at least 20 ms) the root cause is the bucket with the largest excess over its
own median. App time is weighted at 0.9 so an environmental cause wins a tie;
the developer already sees app time in their profiler.

A baseline that has been exceeded by every request for 5 minutes (at least
1000 requests) is rebuilt: the service changed (a deploy, a new load level)
and flagging everything forever would be useless.

## Robustness

* Per-cgroup kernel maps are LRU, so cgroup churn (CI jobs, short-lived pods)
  evicts cold entries instead of silently stopping attribution.
* cgroup names are resolved in the background; the event loop never waits on
  cgroupfs walks or the Docker API.
* Process and cgroup names are stripped of control characters before they are
  printed, so a process cannot inject terminal escape sequences into the
  operator's terminal.
* Latency percentiles use a fixed-size log histogram (5% buckets), so memory
  does not grow with run time.

## Overhead

* All hot-path work is in-kernel map updates; nothing is copied to user space
  except one ~300-byte event per request (ring buffer).
* `sched_switch`/`sched_wakeup` run on every context switch but do one hash
  lookup for threads that are not request handlers.
* The CLI measures its own cost: user+sys CPU of the process plus
  `run_time_ns` of every program when `kernel.bpf_stats_enabled=1`
  (`--summary-json`). The lab reports this number.

## Limits

* IPv4 and IPv6 TCP only; UDP/QUIC are not tracked.
* Async runtimes: approximate (see above).
* Buffered writes flushed later by kernel writeback threads are attributed to
  the writeback thread's cgroup, not the writer; direct I/O and reads are exact.
* Runqueue blame looks only at the task that ran right before the victim. With
  many short-lived competitors this underestimates the long tail of culprits.
