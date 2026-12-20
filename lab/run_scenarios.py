#!/usr/bin/env python3
"""Fault-injection evaluation for latency-rca.

For every scenario:
  1. start latency-rca (JSON output) watching port 8080
  2. warm-up load with no fault (builds the tool's baseline)
  3. inject one fault (CPU hog / packet loss / delay / disk hog / heavy app code)
  4. load again, then remove the fault and stop the tool
  5. take the majority verdict of the slow requests seen during the fault and
     compare it with the injected ground truth

Writes results/<run>/scenarios.jsonl, results/<run>/summary.json and
results/<run>/RESULTS.md. Needs root, docker and the lab containers
(`sudo ./setup.sh` in this directory).
"""
import argparse
import collections
import datetime as dt
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LOADGEN = os.path.join(HERE, "services", "loadgen.py")


def sh(cmd, check=False, **kw):
    return subprocess.run(cmd, shell=True, check=check, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kw)


def ip_of(name):
    return sh(f"docker inspect -f '{{{{range .NetworkSettings.Networks}}}}{{{{.IPAddress}}}}{{{{end}}}}' {name}").stdout.strip()


def clear_faults():
    sh("docker exec inventory tc qdisc del dev eth0 root")
    sh("docker exec noisy pkill -9 stress-ng")
    sh("docker exec noisy-io pkill -9 fio")


# kind -> list of (label, inject shell command, url suffix, rps)
def scenarios(reps):
    cpu = [(2, 100), (2, 70), (3, 100), (3, 70), (4, 100), (4, 80), (6, 100), (6, 80), (8, 100), (8, 90)]
    loss = [2, 3, 4, 5, 5, 6, 8, 10, 12, 15]
    delay = [25, 30, 40, 50, 60, 80, 100, 120, 150, 200]
    disk = [(8, 1, "randwrite"), (16, 1, "randrw"), (32, 1, "randwrite"), (64, 1, "randrw"), (16, 2, "randwrite"),
            (32, 2, "randrw"), (64, 2, "randwrite"), (32, 4, "randrw"), (64, 4, "randwrite"), (128, 4, "randrw")]
    app = [40, 60, 80, 100, 120, 150, 200, 250, 300, 400]
    out = []
    for i in range(reps):
        n, load = cpu[i % len(cpu)]
        out.append(dict(kind="cpu", label=f"stress-ng --cpu {n} --cpu-load {load}", expect="cpu-queue", culprit="noisy",
                        inject=f"docker exec -d noisy stress-ng --cpu {n} --cpu-load {load} --timeout 120s"))
        p = loss[i % len(loss)]
        out.append(dict(kind="loss", label=f"netem loss {p}%", expect="network", culprit="inventory",
                        inject=f"docker exec inventory tc qdisc add dev eth0 root netem loss {p}%"))
        d = delay[i % len(delay)]
        out.append(dict(kind="delay", label=f"netem delay {d}ms", expect="network", culprit="inventory",
                        inject=f"docker exec inventory tc qdisc add dev eth0 root netem delay {d}ms"))
        qd, jobs, rw = disk[i % len(disk)]
        out.append(dict(kind="disk", label=f"fio {rw} iodepth={qd} jobs={jobs}", expect="disk", culprit="noisy-io",
                        inject=(f"docker exec -d noisy-io fio --name=hog --directory=/data --filename_format=fio.$jobnum "
                                f"--size=1G --rw={rw} --bs=4k --direct=1 --ioengine=libaio --iodepth={qd} "
                                f"--numjobs={jobs} --time_based --runtime=120 --group_reporting")))
        w = app[i % len(app)]
        out.append(dict(kind="app", label=f"handler does {w}ms of CPU work", expect="app", culprit="orders",
                        inject="", url_suffix=f"?work={w}", rps=max(2.0, min(20.0, 300.0 / w))))
    return out


def loadgen(url, seconds, rps, clients=8):
    r = sh(f"python3 {LOADGEN} {url} --clients {clients} --rps {rps} --seconds {seconds}")
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        return {"error": r.stdout[-500:]}


def run_one(sc, args, run_dir, idx, inv_ip):
    clear_faults()
    time.sleep(1)
    jl = os.path.join(run_dir, f"{idx:02d}-{sc['kind']}.jsonl")
    total = args.warmup + args.fault + 6
    tool = subprocess.Popen([args.tool, "--port", "8080", "--json", "--all", "--duration", f"{total}s"],
                            stdout=open(jl, "w"), stderr=subprocess.DEVNULL)
    time.sleep(2)
    base_url = f"http://{args.orders_ip}:8080/api/orders"
    warm = loadgen(base_url, args.warmup, args.rps)
    if sc["kind"] == "disk":
        # fio lays out its files before it starts hammering; give it a head start
        sh(sc["inject"])
        time.sleep(8)
    elif sc["inject"]:
        sh(sc["inject"])
        time.sleep(1)
    t_inject = time.time()
    fault = loadgen(base_url + sc.get("url_suffix", ""), args.fault, sc.get("rps", args.rps))
    t_end = time.time()
    clear_faults()
    tool.wait(timeout=total + 30)

    causes = collections.Counter()
    culprits = collections.Counter()
    slow = n_fault = 0
    for line in open(jl):
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("comm") == "docker-proxy":
            continue
        t = dt.datetime.fromisoformat(rec["time"].replace("Z", "+00:00")).timestamp()
        if not (t_inject <= t <= t_end):
            continue
        n_fault += 1
        if not rec["slow"]:
            continue
        slow += 1
        d = rec["diagnosis"]
        causes[d["cause"]] += 1
        culprits[d.get("culprit", "")] += 1
    verdict = causes.most_common(1)[0][0] if causes else "none"
    culprit = culprits.most_common(1)[0][0] if culprits else ""
    exp_culprit = sc["culprit"]
    if exp_culprit == "inventory":
        culprit_ok = culprit.startswith(inv_ip + ":")
    elif sc["kind"] == "app":
        culprit_ok = exp_culprit in culprit  # the service itself
    else:
        culprit_ok = culprit == exp_culprit
    ok = verdict == sc["expect"] and culprit_ok
    res = dict(idx=idx, kind=sc["kind"], fault=sc["label"], expected=sc["expect"], verdict=verdict,
               culprit=culprit, culprit_ok=culprit_ok, correct=ok, requests_in_fault=n_fault, slow=slow,
               causes=dict(causes), warmup=warm, fault_load=fault)
    return res


def overhead(args, run_dir):
    """Same load with and without the tool, in ABBA order after a warm-up, plus
    the tool's own CPU accounting (user+sys of the process and eBPF run time)."""
    clear_faults()
    url = f"http://{args.orders_ip}:8080/api/orders"
    sh("sysctl -w kernel.bpf_stats_enabled=1")
    loadgen(url, 15, args.overhead_rps, clients=16)  # warm-up, discarded
    out = {"rounds": []}
    order = []
    for _ in range(args.overhead_rounds):
        order += [False, True, True, False]
    off_runs, on_runs = [], []
    for i, with_tool in enumerate(order):
        if not with_tool:
            off_runs.append(loadgen(url, args.overhead_secs, args.overhead_rps, clients=16))
            continue
        sp = os.path.join(run_dir, f"overhead-summary-{i}.json")
        tool = subprocess.Popen([args.tool, "--port", "8080", "--quiet", "--duration", f"{args.overhead_secs + 4}s",
                                 "--summary-json", sp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2)
        on = loadgen(url, args.overhead_secs, args.overhead_rps, clients=16)
        tool.wait(timeout=args.overhead_secs + 30)
        s = json.load(open(sp))
        on["tool"] = dict(overhead_pct=s["overhead_pct_of_machine"], bpf_runtime_ns=s["bpf_runtime_ns"],
                          bpf_run_count=s["bpf_run_count"], user_cpu_ns=s["tool_user_cpu_ns"],
                          sys_cpu_ns=s["tool_sys_cpu_ns"], seconds=s["seconds"], requests=s["requests"],
                          drops=s["kernel_drops"])
        on_runs.append(on)
    sh("sysctl -w kernel.bpf_stats_enabled=0")
    out["without_tool"], out["with_tool"] = off_runs, on_runs
    mean = lambda xs, k: sum(x[k] for x in xs) / len(xs)
    out["mean_overhead_pct"] = sum(x["tool"]["overhead_pct"] for x in on_runs) / len(on_runs)
    out["mean_bpf_pct"] = sum(100 * x["tool"]["bpf_runtime_ns"] / (x["tool"]["seconds"] * 1e9 * os.cpu_count())
                              for x in on_runs) / len(on_runs)
    out["mean_p50_without_ms"], out["mean_p50_with_ms"] = mean(off_runs, "p50_ms"), mean(on_runs, "p50_ms")
    out["mean_p99_without_ms"], out["mean_p99_with_ms"] = mean(off_runs, "p99_ms"), mean(on_runs, "p99_ms")
    out["mean_rps_without"], out["mean_rps_with"] = mean(off_runs, "rps"), mean(on_runs, "rps")
    return out


def write_md(run_dir, results, ov, meta):
    ok = sum(r["correct"] for r in results)
    lines = [f"# latency-rca lab results ({meta['started']})", "",
             f"Machine: {meta['machine']}", "",
             f"**Root cause correct in {ok}/{len(results)} injected-fault scenarios.**", ""]
    by = collections.defaultdict(list)
    for r in results:
        by[r["kind"]].append(r)
    lines += ["| fault type | correct | scenarios |", "|---|---|---|"]
    for k, rs in by.items():
        lines.append(f"| {k} | {sum(x['correct'] for x in rs)} | {len(rs)} |")
    if ov:
        lines += ["", "## Overhead", "",
                  f"Tool CPU (eBPF programs + user space) = **{ov['mean_overhead_pct']:.2f}% of machine CPU** "
                  f"at ~{ov['mean_rps_with']:.0f} req/s (eBPF programs alone: {ov['mean_bpf_pct']:.2f}%). "
                  f"Runs alternate without/with/with/without after a warm-up.", "",
                  "| | without tool | with tool |", "|---|---|---|",
                  f"| p50 latency | {ov['mean_p50_without_ms']:.2f} ms | {ov['mean_p50_with_ms']:.2f} ms |",
                  f"| p99 latency | {ov['mean_p99_without_ms']:.2f} ms | {ov['mean_p99_with_ms']:.2f} ms |",
                  f"| throughput | {ov['mean_rps_without']:.1f} req/s | {ov['mean_rps_with']:.1f} req/s |"]
    lines += ["", "## Every scenario", "",
              "| # | fault | expected | verdict | culprit | slow / requests | ok |", "|---|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['idx']} | {r['fault']} | {r['expected']} | {r['verdict']} | {r['culprit']} | "
                     f"{r['slow']} / {r['requests_in_fault']} | {'✅' if r['correct'] else '❌'} |")
    open(os.path.join(run_dir, "RESULTS.md"), "w").write("\n".join(lines) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", default="latency-rca")
    ap.add_argument("--reps", type=int, default=10, help="scenarios per fault type")
    ap.add_argument("--kinds", default="cpu,loss,delay,disk,app")
    ap.add_argument("--warmup", type=int, default=12)
    ap.add_argument("--fault", type=int, default=20)
    ap.add_argument("--rps", type=float, default=30)
    ap.add_argument("--overhead-rps", type=float, default=80)
    ap.add_argument("--overhead-secs", type=int, default=30)
    ap.add_argument("--overhead-rounds", type=int, default=2, help="ABBA blocks")
    ap.add_argument("--skip-overhead", action="store_true")
    ap.add_argument("--out", default=os.path.join(HERE, "results"))
    args = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root")
    args.orders_ip = ip_of("orders")
    inv_ip = ip_of("inventory")
    if not args.orders_ip or not inv_ip:
        sys.exit("lab containers not running: docker compose up -d --build")
    started = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H-%M-%SZ")
    run_dir = os.path.join(args.out, started)
    os.makedirs(run_dir, exist_ok=True)
    meta = dict(started=started, machine=sh("uname -r").stdout.strip() + ", " + str(os.cpu_count()) + " CPUs",
                tool_version=sh(f"{args.tool} --version").stdout.strip())
    kinds = set(args.kinds.split(","))
    scs = [s for s in scenarios(args.reps) if s["kind"] in kinds]
    results = []
    with open(os.path.join(run_dir, "scenarios.jsonl"), "w") as f:
        for i, sc in enumerate(scs, 1):
            r = run_one(sc, args, run_dir, i, inv_ip)
            results.append(r)
            f.write(json.dumps(r) + "\n")
            f.flush()
            print(f"[{i}/{len(scs)}] {sc['kind']:5s} {sc['label']:40s} -> {r['verdict']:9s} {r['culprit'][:30]:30s} "
                  f"{'OK' if r['correct'] else 'WRONG'} ({r['slow']}/{r['requests_in_fault']} slow)", flush=True)
    ov = None if args.skip_overhead else overhead(args, run_dir)
    summ = dict(meta=meta, correct=sum(r["correct"] for r in results), total=len(results), overhead=ov)
    json.dump(summ, open(os.path.join(run_dir, "summary.json"), "w"), indent=2)
    write_md(run_dir, results, ov, meta)
    print(open(os.path.join(run_dir, "RESULTS.md")).read())


if __name__ == "__main__":
    main()
