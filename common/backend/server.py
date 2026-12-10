"""Minimal HTTP backend simulating a legacy RHEL 6/7/8 application."""

import json
from http.server import HTTPServer, BaseHTTPRequestHandler


class BackendHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({
            "status": "ok",
            "server": "legacy-rhel-backend",
            "path": self.path,
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, fmt, *args):
        print(f"[backend] {fmt % args}", flush=True)


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 8080), BackendHandler)
    print("[backend] listening on :8080", flush=True)
    server.serve_forever()
