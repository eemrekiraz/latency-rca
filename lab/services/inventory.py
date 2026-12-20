#!/usr/bin/env python3
"""Lab service "inventory": the downstream that orders calls."""
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "9000"))
WORK_MS = float(os.environ.get("WORK_MS", "1"))
# Pad the reply so packet loss actually hits data segments.
PAD = int(os.environ.get("PAD_BYTES", "16384"))
BODY = b'{"sku": 42, "left": 7, "pad": "' + b"x" * PAD + b'"}'


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        end = time.thread_time() + WORK_MS / 1000.0
        while time.thread_time() < end:
            pass
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer.daemon_threads = True
    print(f"inventory on :{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
