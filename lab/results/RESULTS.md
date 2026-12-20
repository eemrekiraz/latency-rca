# Lab results

Machine: Hostivon VDS (VMware), Ubuntu 24.04, kernel 6.8.0-139-generic, 4 vCPUs,
6 GB RAM. Load: 8 keep-alive clients, 30 req/s (app scenarios: 300/work_ms req/s).
Each scenario: 12 s warm-up without fault, then 20 s with the fault. The verdict
is the majority root cause of the requests the tool flagged slow during the
fault, and it must name the right culprit. Per-request JSONL of every run is in
the archives kept next to the lab, not in git.

## Run 2 — final (2026-12-20 20:17 UTC, code of commit 423ee59)

**Root cause correct in 50/50 injected-fault scenarios.**

| fault type | correct | scenarios | culprit named |
|---|---|---|---|
| CPU noisy neighbour (stress-ng 2–8 workers, 70–100% load) | 10 | 10 | `noisy` |
| packet loss (netem 2–15%) | 10 | 10 | inventory `172.18.0.3:9000` |
| network delay (netem 25–200 ms) | 10 | 10 | inventory `172.18.0.3:9000` |
| disk noisy neighbour (fio randrw/randwrite, iodepth 8–128, 1–4 jobs) | 10 | 10 | `noisy-io` |
| slow application code (40–400 ms CPU per request) | 10 | 10 | `orders` (self) |

### Overhead (80 req/s, 16 clients, 4 × 30 s runs in ABBA order after a warm-up)

| | value |
|---|---|
| tool CPU, total (eBPF programs + user space + sys) | **1.17 % of machine CPU** (runs: 1.08, 1.10, 1.34, 1.14) |
| eBPF programs alone (`kernel.bpf_stats_enabled`) | 0.41 % |
| events dropped | 0 |
| throughput without / with tool | 80.0 / 80.0 req/s |
| p50 without / with tool | 24.5 / 31.5 ms (single runs ranged 16.1–34.8 without, 26.5–34.8 with) |
| p99 without / with tool | 78.8 / 73.9 ms |

The latency rows are dominated by run-to-run noise on this shared VM: the
p50 without the tool alone moved between 16 and 35 ms. We do not claim a
latency impact in either direction from these numbers; the CPU figure is the
stable one.

## Run 1 — first full run (2026-12-20 19:34 UTC, code of commit 1c7b8de)

**40/50.** CPU, loss, delay and disk were 10/10 each; **slow application code
was 0/10.** In those scenarios the handler's own processes queued behind each
other for the CPU, and the tool reported that as "cpu-queue, culprit: the
service itself". That is the application saturating its CPUs, so the verdict
for self-inflicted queueing became "app" (the CPU-queue line stays marked in
the timeline). Overhead was 4.4 %, almost all user space: baselines were
re-sorted on every request. Both were fixed before run 2.

## Run 3 — regression check after review hardening (commit 5158aa2)

10 scenarios (2 per type) + one ABBA block: **8/10**, overhead 1.38 % (eBPF
0.47 %). The two misses were the mildest settings, `netem loss 2%` and
`stress-ng --cpu 2 --cpu-load 70`, where only 7–8 requests in the whole fault
window were slow and none of the loss ones had a retransmit, so the majority
was decided by 2-vs-3 requests. The same two scenarios passed in run 2 with
5 and 7 slow requests. Mild faults that barely move latency are the honest
weak spot; a scenario with fewer than ~20 slow requests should be read as
inconclusive.

`go vet`, `staticcheck`, `govulncheck` and `go test -race` were clean on 5158aa2. (Run tool versions in the archives show pre-rewrite short hashes; the code is identical.)
