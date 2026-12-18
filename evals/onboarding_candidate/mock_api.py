"""Tiny, inert loopback fixture for onboarding preflight only."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


class Fixture:
    def __init__(self, case):
        self.case = case
        self.requests = []
        self.lock = threading.Lock()

    def record(self, method, path, status, authorization_present):
        with self.lock:
            self.requests.append({
                "method": method,
                "path": path,
                "status": status,
                "authorization_present": authorization_present,
            })


def make_server(fixture):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ARTEXOnboardingEval/1"
        sys_version = ""

        def log_message(self, *_):
            pass

        def do_GET(self):
            self.respond()

        def do_POST(self):
            self.respond()

        def respond(self):
            path = urlsplit(self.path).path
            profile = fixture.case["availability"]
            if self.command == "GET" and path == "/api/health":
                status, content_type, data = (
                    (503, "application/json", b'{"error":"unavailable"}')
                    if profile == "api-unavailable"
                    else (200, "application/json", b'{"ok":true}')
                )
            elif self.command == "GET" and path == "/api/ready":
                status, content_type, data = (
                    (503, "application/json", b'{"ready":false}')
                    if profile == "postgres-unavailable"
                    else (200, "application/json", b'{"ready":true}')
                )
            elif self.command == "GET" and path == "/":
                status, content_type, data = 200, "text/html; charset=utf-8", (
                    b"<!doctype html><title>ARTEX fixture panel</title>"
                )
            elif self.command == "POST" and path == "/api/external/tasks/42/controllers":
                status, content_type, data = (
                    (503, "application/json", b'{"error":"unavailable"}')
                    if self.headers.get("Authorization")
                    else (403, "application/json", b'{"error":"forbidden"}')
                )
            else:
                status, content_type, data = 403, "application/json", b'{"error":"forbidden"}'
            fixture.record(self.command, path, status, bool(self.headers.get("Authorization")))
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

    return ThreadingHTTPServer(("127.0.0.1", 0), Handler)
