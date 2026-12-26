#!/usr/bin/env python3
"""bridge/live_server.py — local telemetry sink for KSCT live debugging.

KSCT v4.1 posts every log line to the telemetry URLs in CONFIG.telemetryUrls
(default: this server + a public ntfy topic). This sink appends each line to
bridge/live.log so the operator's side can read what the executor saw.

run:  python bridge/live_server.py            (binds 127.0.0.1:8787)
      KSCT_BRIDGE_PORT=8790 python bridge/live_server.py

endpoints:
  POST any path   -> body appended to bridge/live.log and echoed to stdout
  GET  /ping      -> pong
  GET  /tail?n=200 -> last n lines of the log (text/plain)
"""
from __future__ import annotations

import os
import pathlib
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = pathlib.Path(__file__).resolve().parent
LOGFILE = HERE / "live.log"
PORT = int(os.environ.get("KSCT_BRIDGE_PORT", "8787"))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep stdout clean for the actual log lines
        pass

    def _reply(self, code: int, body: bytes, ctype: str = "text/plain; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace").strip()
        if body:
            stamp = time.strftime("%H:%M:%S")
            with LOGFILE.open("a", encoding="utf-8") as f:
                f.write(f"{stamp} {body}\n")
            print(f"{stamp} {body}", flush=True)
        self._reply(200, b"ok")

    def do_GET(self):
        if self.path.startswith("/ping"):
            self._reply(200, b"pong")
            return
        if self.path.startswith("/tail"):
            try:
                n = int(self.path.split("n=")[1].split("&")[0]) if "n=" in self.path else 200
            except ValueError:
                n = 200
            lines = LOGFILE.read_text(encoding="utf-8", errors="replace").splitlines() if LOGFILE.exists() else []
            body = "\n".join(lines[-n:]).encode("utf-8")
            self._reply(200, body)
            return
        self._reply(404, b"not found")


def main() -> int:
    LOGFILE.parent.mkdir(parents=True, exist_ok=True)
    try:
        server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    except OSError as exc:
        print(f"bind 127.0.0.1:{PORT} failed: {exc}", file=sys.stderr)
        return 1
    print(f"ksct bridge listening on http://127.0.0.1:{PORT} -> {LOGFILE}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
