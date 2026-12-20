#!/usr/bin/env python3
"""Lab service "orders": a process-per-connection (pre-fork style) HTTP/1.1 server.

Process-per-connection like gunicorn sync workers, PHP-FPM or Apache prefork:
no shared interpreter lock, so a request only waits for what we inject.

Each GET /api/orders does three things, so every resource is on the path:
  1. ~WORK_MS of CPU work (application code)
  2. one call to the "inventory" service over a kept-alive TCP connection (network)
  3. READS random 4 KiB O_DIRECT reads from a data file (disk, bypassing page cache)
"""
import hashlib
import http.client
import mmap
import os
import random
import threading
import time
import socketserver
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = int(os.environ.get("PORT", "8080"))
INVENTORY = os.environ.get("INVENTORY", "127.0.0.1:9000")
WORK_MS = float(os.environ.get("WORK_MS", "4"))
READS = int(os.environ.get("READS", "4"))
DATA = os.environ.get("DATA", "/data/orders.bin")
DATA_MB = int(os.environ.get("DATA_MB", "512"))
BLOCK = 4096

local = threading.local()


def ensure_data():
    want = DATA_MB * 1024 * 1024
    if os.path.exists(DATA) and os.path.getsize(DATA) >= want:
        return
    os.makedirs(os.path.dirname(DATA), exist_ok=True)
    chunk = os.urandom(1024 * 1024)
    with open(DATA, "wb") as f:
        for _ in range(DATA_MB):
            f.write(chunk)
        f.flush()
        os.fsync(f.fileno())


def cpu_work(ms):
    end = time.thread_time() + ms / 1000.0
    h = b"x"
    while time.thread_time() < end:
        h = hashlib.sha256(h).digest()
    return h


def disk_reads(n):
    if n <= 0:
        return
    if not hasattr(local, "fd"):
        try:
            local.fd = os.open(DATA, os.O_RDONLY | os.O_DIRECT)
        except OSError:
            local.fd = os.open(DATA, os.O_RDONLY)  # tmpfs etc. do not support O_DIRECT
        local.buf = mmap.mmap(-1, BLOCK)
        local.blocks = os.path.getsize(DATA) // BLOCK
    for _ in range(n):
        off = random.randrange(local.blocks) * BLOCK
        os.preadv(local.fd, [local.buf], off)


def inventory():
    c = getattr(local, "conn", None)
    for attempt in range(2):
        try:
            if c is None:
                host, port = INVENTORY.rsplit(":", 1)
                c = http.client.HTTPConnection(host, int(port), timeout=10)
                local.conn = c
            c.request("GET", "/stock")
            r = c.getresponse()
            return r.read()
        except (OSError, http.client.HTTPException):
            try:
                c.close()
            except Exception:
                pass
            c = None
            local.conn = None
            if attempt:
                raise


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path.startswith("/health"):
            body = b"ok"
        else:
            work = WORK_MS
            if "work=" in self.path:
                try:
                    work = float(self.path.split("work=", 1)[1].split("&", 1)[0])
                except ValueError:
                    pass
            cpu_work(work)
            stock = inventory()
            disk_reads(READS)
            body = b'{"orders": 3, "stock": ' + stock + b"}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ensure_data()
    class Server(socketserver.ForkingMixIn, HTTPServer):
        request_queue_size = 256
        max_children = 256
        block_on_close = False

    print(f"orders on :{PORT}, inventory={INVENTORY}", flush=True)
    Server(("0.0.0.0", PORT), H).serve_forever()
