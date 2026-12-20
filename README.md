# latency-rca

**Why was *this* request slow?** latency-rca answers that on a live Linux
server, per request, with eBPF. It follows the thread that serves each request
through the kernel and tells you whether the time went to waiting for a CPU
(and which neighbour container took it), the network (with TCP retransmits and
the peer), the disk (and which container is hammering it), or your own code.

```
$ sudo latency-rca --port 8080
22:29:54.216 orders  python3[2376742] :8080 ← 172.18.0.1:51790  →  total 81 ms
  ├─  63 ms  CPU run-queue wait   ← ROOT CAUSE
  │          (noisy neighbour: "noisy" held the CPU for 47 ms of the 63 ms queue wait (45% of machine CPU))
  ├─  12 ms  application code
  │          (on-CPU)
  └─ 4.5 ms  network
             (peer 172.18.0.2:9000)
```

Most observability tools show averages per host or per container and leave the
detective work to you. latency-rca names the cause of one slow request.

## Install

Ubuntu 22.04+ / Debian 12+ (any kernel ≥ 5.8 with BTF), amd64:

```sh
curl -fsSL https://raw.githubusercontent.com/eemrekiraz/latency-rca/main/scripts/install.sh | sudo sh
```

or download the `.deb` from [Releases](https://github.com/eemrekiraz/latency-rca/releases)
and `sudo apt install ./latency-rca_*.deb`. A PPA / apt repository is described in
[docs/PPA.md](docs/PPA.md).

Build from source: `make build` (needs Go, clang, libbpf-dev).

## Use

```sh
sudo latency-rca --port 8080              # slow requests (auto threshold: 3x baseline median)
sudo latency-rca --port 8080 --slow 100ms # fixed threshold
sudo latency-rca --port 8080,8443 --json  # one JSON object per request
sudo latency-rca --port 8080 --duration 60s --quiet --summary-json run.json
```

At exit it prints how many requests were slow, by root cause, the top culprit
and the tool's own CPU overhead.

## What it measures

| bucket | meaning | kernel hooks |
|---|---|---|
| CPU run-queue wait | runnable but no CPU; blamed on the cgroup that held it | `sched_switch`, `sched_wakeup`, `sched_waking` |
| network | blocked on a downstream socket (recv, poll, epoll, connect); retransmits per request | `tcp_recvmsg`, `tcp_sendmsg`, `inet_stream_connect`, `sock_def_readable`, `tcp_retransmit_skb` |
| disk I/O | blocked in `io_schedule()`; neighbours ranked by bio blkcg | `task_struct.in_iowait`, `block_bio_queue` |
| application code | on CPU | `sched_switch` |
| other | locks, sleeps, futex | everything else |

Containers are named from cgroup v2 IDs (Docker names via the Docker socket,
Kubernetes pod/container IDs, systemd units). Details and limits:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Does it get the answer right? The fault-injection lab

`lab/` builds a small system on one machine with Docker: an `orders` service
(the one we watch) that does CPU work, calls `inventory` over TCP and reads
and writes the disk on every request, plus two idle neighbour containers.
`run_scenarios.py` injects one fault at a time and checks the tool's verdict
against the injected truth:

| fault | how | expected verdict |
|---|---|---|
| CPU noisy neighbour | `stress-ng --cpu N` in `noisy`, sharing CPUs with orders | cpu-queue, culprit `noisy` |
| packet loss | `tc netem loss X%` on inventory | network, culprit inventory's address |
| network delay | `tc netem delay X ms` on inventory | network, culprit inventory's address |
| disk noisy neighbour | `fio` in `noisy-io`, sharing an IOPS budget with orders | disk, culprit `noisy-io` |
| slow code | requests that do X ms of CPU work | app |

10 intensities per fault, 50 scenarios, plus an overhead test (same load with
and without the tool).

### Results (real runs on a 4-vCPU Ubuntu 24.04 VM, kernel 6.8)

**Root cause correct in 50/50 injected-fault scenarios, at 1.17 % of machine CPU
(eBPF programs: 0.41 %), with zero dropped events at 80 req/s.**

| fault | correct |
|---|---|
| CPU noisy neighbour | 10/10 |
| packet loss | 10/10 |
| network delay | 10/10 |
| disk noisy neighbour | 10/10 |
| slow application code | 10/10 |

The first full run scored 40/50 (slow code was misread as CPU queueing) at
4.4 % overhead; both were fixed and the whole suite re-run. A short re-check
after later hardening scored 8/10, missing the two mildest faults where only a
handful of requests were slow. All three runs, with the details and caveats,
are in [lab/results/RESULTS.md](lab/results/RESULTS.md).

Run it yourself:

```sh
cd lab && sudo ./setup.sh
sudo python3 run_scenarios.py --tool ../bin/latency-rca
```

## Layout

```
bpf/latrca.bpf.c        kernel side (CO-RE, libbpf conventions)
internal/probe          loads/attaches programs (cilium/ebpf, fentry with kprobe fallback)
internal/analyze        baselines, root-cause verdict, cgroup usage window
internal/cgroup         cgroup ID -> container / pod / service name
internal/render         timeline tree and JSON
cmd/latency-rca         CLI
lab/                    fault-injection lab and evaluator
packaging/, scripts/    .deb (nfpm), man page, one-line installer
```

## License

User space: Apache-2.0. eBPF program: GPL-2.0-only OR BSD-2-Clause.
