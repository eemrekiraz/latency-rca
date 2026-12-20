#!/usr/bin/env python3
"""Closed-loop load generator with keep-alive connections.

usage: loadgen.py URL --clients 8 --rps 40 --seconds 30 [--out lat.json]
Each client sends rps/clients requests per second on its own connection.
"""
import argparse
import http.client
import json
import threading
import time
import urllib.parse


def client(u, rate, stop_at, out, errors):
    c = None
    target = (u.path or "/") + ("?" + u.query if u.query else "")
    gap = 1.0 / rate if rate > 0 else 0
    nxt = time.monotonic()
    while time.monotonic() < stop_at:
        try:
            if c is None:
                c = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=30)
            t0 = time.monotonic()
            c.request("GET", target)
            r = c.getresponse()
            r.read()
            out.append(time.monotonic() - t0)
        except Exception:
            errors.append(1)
            try:
                c.close()
            except Exception:
                pass
            c = None
            time.sleep(0.05)
        if gap:
            nxt += gap
            d = nxt - time.monotonic()
            if d > 0:
                time.sleep(d)
            else:
                nxt = time.monotonic()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--clients", type=int, default=8)
    ap.add_argument("--rps", type=float, default=40)
    ap.add_argument("--seconds", type=float, default=30)
    ap.add_argument("--out")
    a = ap.parse_args()
    u = urllib.parse.urlparse(a.url)
    lat, errs = [], []
    stop = time.monotonic() + a.seconds
    ts = [threading.Thread(target=client, args=(u, a.rps / a.clients, stop, lat, errs)) for _ in range(a.clients)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    lat.sort()
    n = len(lat)
    res = {"requests": n, "errors": len(errs), "rps": n / a.seconds,
           "p50_ms": lat[n // 2] * 1e3 if n else None,
           "p99_ms": lat[int(n * 0.99)] * 1e3 if n else None,
           "max_ms": lat[-1] * 1e3 if n else None}
    print(json.dumps(res))
    if a.out:
        with open(a.out, "w") as f:
            json.dump(res, f)


if __name__ == "__main__":
    main()
