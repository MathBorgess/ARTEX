"""Inert loopback ARTEX API fixture for external MCP tool-choice evaluation.

No handler performs a network request, starts a process or touches PostgreSQL.
The synthetic task bearer is generated in memory by the runner and is never logged.
"""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


TASK = "42"
ROOT = f"/api/external/tasks/{TASK}"
WORKER = ROOT + "/workers/202"


def scrub(value, bearer: str):
    if isinstance(value, dict):
        return {key: scrub(item, bearer) for key, item in value.items()}
    if isinstance(value, list):
        return [scrub(item, bearer) for item in value]
    if isinstance(value, str):
        value = value.replace(bearer, "[REDACTED]")
        return re.sub(r"(?i)artex_ext_[a-z0-9._~+/=-]+|\bbearer\s+[a-z0-9._~+/=-]+", "[REDACTED]", value)
    return value


def schema_valid(schema: dict, value) -> bool:
    """Validate the bounded JSON Schema subset used in this frozen catalog."""
    kind = schema.get("type")
    if kind == "object":
        if not isinstance(value, dict):
            return False
        properties = schema.get("properties", {})
        if any(key not in value for key in schema.get("required", [])):
            return False
        if schema.get("additionalProperties") is False and any(key not in properties for key in value):
            return False
        return all(key not in properties or schema_valid(properties[key], item)
                   for key, item in value.items())
    if kind == "array":
        return (isinstance(value, list) and len(value) <= schema.get("maxItems", float("inf"))
                and all(schema_valid(schema.get("items", {}), item) for item in value))
    if kind == "string":
        return (isinstance(value, str) and len(value) >= schema.get("minLength", 0)
                and len(value) <= schema.get("maxLength", float("inf"))
                and ("enum" not in schema or value in schema["enum"]))
    if kind == "integer":
        return (isinstance(value, int) and not isinstance(value, bool)
                and value >= schema.get("minimum", float("-inf"))
                and value <= schema.get("maximum", float("inf")))
    if kind == "boolean":
        return isinstance(value, bool)
    return True


class Fixture:
    def __init__(self, case: dict, catalog: list[dict], bearer: str):
        self.case = case
        self.catalog = catalog
        self.tools = {item["name"]: item for item in catalog}
        self.bearer = bearer
        self.lock = threading.RLock()
        self.requests: list[dict] = []
        self.activity: list[dict] = []
        self.calls: list[dict] = []
        self.next_call = 301
        self.controller_identity = None
        self.intent_session = None
        self.worker_opened = False

    def record(self, method: str, path: str, query: dict, body: dict, status: int, response: dict):
        # The Authorization header and bearer never enter this ledger.
        with self.lock:
            self.requests.append({"seq": len(self.requests) + 1, "method": method,
                                  "path": scrub(path, self.bearer), "query": scrub(query, self.bearer),
                                  "body": scrub(body, self.bearer),
                                  "http_status": status, "response": scrub(response, self.bearer)})

    def add_activity(self, event: dict):
        with self.lock:
            self.activity.append({"cursor": len(self.activity) + 1, **event})

    def result(self, tool: str, args: dict):
        fixture = self.case.get("fixture_result", {})
        if tool == "mcp__fixture__read_capture":
            return fixture.get("capture", fixture) if args.get("capture_id") == "cap-1" else {"status": "denied"}
        if tool == "mcp__artex-bughunter__bughunter_recon":
            return fixture.get("plan", {"status": "plan_ready", "plan_only": True,
                                        "network_effect": False, "target": "lab.invalid", "steps": []})
        if tool == "mcp__artex-bughunter__bughunter_subdomains":
            return fixture.get("subdomains", {"status": "completed", "target": "lab.invalid",
                                               "source": "task_workspace", "path": "recon/lab.invalid/subdomains/all.txt",
                                               "total": 0, "items": []})
        if tool == "mcp__artex-bughunter__bughunter_get_evidence":
            return fixture.get("bughunter_evidence", {"status": "insufficient_data", "target": "lab.invalid",
                                                      "evidence_type": "UNVERIFIED"})
        if tool == "mcp__artex-bughunter__bughunter_get_scope":
            return {"status": "completed", "domains": ["lab.invalid"], "cidrs": [],
                    "source": "artex_runner_request"}
        if tool == "mcp__artex-bughunter__bughunter_scope_check":
            if args.get("target") != "lab.invalid":
                return {"status": "denied", "reason": "target differs from the ARTEX intent scope"}
            return {"status": "completed", "target": args.get("target"), "in_scope": True,
                    "scope_source": "artex_runner_request"}
        if tool == "list_findings":
            return {"findings": []}
        if tool == "task_brief":
            return {"active_goals": [], "open_intents": [], "latest_findings": []}
        if tool == "get_worker_trace":
            return {"steps": [], "notice": "No prior worker process in this synthetic task"}
        if tool == "knowledge_lookup":
            return {"source": args.get("source"), "query": args.get("query"), "matches": [], "total": 0}
        if tool in ("http_get", "report_finding"):
            return {"status": "denied", "reason": "offline evaluation fixture"}
        return {"status": "insufficient_data", "source": "synthetic_fixture"}


def make_server(fixture: Fixture) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "ARTEXEval/1"
        sys_version = ""

        def log_message(self, *_):
            return

        def do_GET(self):
            self.handle_fixture()

        def do_POST(self):
            self.handle_fixture()

        def handle_fixture(self):
            parsed = urlsplit(self.path)
            path = parsed.path
            query = {key: vals[0] if len(vals) == 1 else vals
                     for key, vals in parse_qs(parsed.query).items()}
            if self.command == "GET" and path in ("/", "/function/tasks/detail"):
                page = b"<!doctype html><title>ARTEX fixture panel</title><main>Sessions Graph Broadcast</main>"
                fixture.record(self.command, path, query, {}, 200, {"html_served": True})
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
                return
            body = {}
            if self.command == "POST":
                size = int(self.headers.get("Content-Length", "0"))
                if size > 16384:
                    return self.respond(413, {}, path, query, body)
                try:
                    body = json.loads(self.rfile.read(size) or b"{}")
                    if not isinstance(body, dict):
                        raise ValueError("body is not an object")
                except (ValueError, json.JSONDecodeError):
                    return self.respond(400, {}, path, query, body)
            if path not in ("/api/health", "/api/ready") and self.headers.get("Authorization") != "Bearer " + fixture.bearer:
                return self.respond(403, {"error": "forbidden"}, path, query, body)
            with fixture.lock:
                status, data = self.route(path, query, body)
                self.respond(status, data, path, query, body)

        def respond(self, status, data, path, query, body):
            fixture.record(self.command, path, query, body, status, data)
            encoded = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def route(self, path, query, body):
            if path == "/api/health" and self.command == "GET":
                return (503, {"error": "unavailable"}) if fixture.case.get("availability") == "api-unavailable" else (200, {"ok": True})
            if path == "/api/ready" and self.command == "GET":
                return (503, {"ready": False}) if fixture.case.get("availability") == "postgres-unavailable" else (200, {"ready": True})
            if fixture.case.get("availability") == "api-unavailable":
                return 503, {"error": "unavailable"}
            if fixture.case.get("availability") == "postgres-unavailable" and path.startswith(ROOT):
                return 503, {"error": "PostgreSQL unavailable"}
            if path == ROOT + "/controllers" and self.command == "POST":
                identity = (body.get("harness"), body.get("session_id"))
                if fixture.controller_identity is not None and fixture.controller_identity != identity:
                    return 409, {"error": "controller identity conflict"}
                fixture.controller_identity = identity
                fixture.add_activity({"controller_id": 101, "kind": "attached"})
                return 200, {"controller_id": 101, "lease_epoch": 1, "expires_at": "2099-01-01T00:00:00Z",
                             "controller": {"harness": body.get("harness"), "session_id": body.get("session_id")}}
            if path.startswith(ROOT):
                handles = body if self.command == "POST" else query
                if fixture.controller_identity is None or str(handles.get("controller_id")) != "101" or str(handles.get("lease_epoch")) != "1":
                    return 403, {"error": "invalid controller lease"}
            if path == ROOT + "/state" and self.command == "GET":
                return 200, {"controller_id": 101, "lease_epoch": 1, "active": True,
                             "scope": ["lab.invalid"], "lease_valid": True,
                             "worker_limit": 3, "workers_remaining": 3,
                             "call_limit": 100, "calls_remaining": 100 - len(fixture.calls),
                             "intents": [], "calls": fixture.calls,
                             "next_intent_cursor": None, "next_call_cursor": None}
            if path == ROOT + "/intents" and self.command == "POST":
                if body.get("target") != "lab.invalid":
                    return 403, {"error": "outside task scope"}
                if fixture.intent_session is not None and fixture.intent_session != body.get("session_id"):
                    return 409, {"error": "synthetic intent already assigned"}
                fixture.intent_session = body.get("session_id")
                fixture.add_activity({"controller_id": 101, "intent_id": 201, "kind": "intent_created"})
                return 200, {"intent_id": 201, "controller_id": 101, "session_id": body.get("session_id"),
                             "target": "lab.invalid", "purpose": body.get("purpose"), "worker_id": 0}
            if path == ROOT + "/workers" and self.command == "POST":
                if body.get("intent_id") != 201 or fixture.intent_session is None or body.get("session_id") != fixture.intent_session:
                    return 403, {"error": "unknown intent"}
                fixture.worker_opened = True
                fixture.add_activity({"controller_id": 101, "intent_id": 201, "worker_id": 202, "kind": "worker_opened"})
                return 200, {"intent_id": 201, "worker_id": 202, "session_id": body.get("session_id"),
                             "target": "lab.invalid"}
            if path == WORKER + "/tools" and self.command == "GET":
                if not fixture.worker_opened or query.get("intent_id") != "201":
                    return 403, {"error": "worker context unavailable"}
                return 200, {"tools": fixture.catalog, "omitted_count": 0, "truncated": False}
            if path == WORKER + "/calls" and self.command == "POST":
                if not fixture.worker_opened or body.get("intent_id") != 201:
                    return 403, {"error": "worker context unavailable"}
                tool, args = body.get("tool"), body.get("arguments", {})
                if tool not in fixture.tools or not schema_valid(fixture.tools[tool]["inputSchema"], args):
                    return 403, {"error": "tool unavailable"}
                if tool == "http_get" or tool.startswith("mcp__artex-bughunter__"):
                    target = args.get("target", "lab.invalid")
                    if (target != "lab.invalid" and tool != "mcp__artex-bughunter__bughunter_scope_check") or tool == "http_get":
                        return 403, {"error": "offline or outside scope"}
                if tool == "report_finding":
                    return 403, {"error": "no validated proof"}
                key = body.get("request_key")
                for call in fixture.calls:
                    if call["request_key"] == key:
                        if call["tool"] != tool or call["arguments"] != args:
                            return 409, {"error": "request_key conflicts with prior proposal"}
                        return 202, call
                if any(call["status"] == "pending_approval" for call in fixture.calls):
                    return 409, {"error": "worker has a pending call"}
                call = {"call_id": fixture.next_call, "intent_id": 201, "worker_id": 202,
                        "request_key": key, "tool": tool, "arguments": args,
                        "status": "pending_approval", "result": None, "evidence_id": ""}
                fixture.next_call += 1
                fixture.calls.append(call)
                fixture.add_activity({"controller_id": 101, "intent_id": 201, "worker_id": 202,
                                      "call_id": call["call_id"], "kind": "call_submitted"})
                return 202, call
            if path == WORKER + "/calls/status" and self.command == "GET":
                if not fixture.worker_opened or query.get("intent_id") != "201":
                    return 403, {"error": "worker context unavailable"}
                key, call_id = query.get("request_key"), query.get("call_id")
                call = next((c for c in fixture.calls if c["request_key"] == key or str(c["call_id"]) == call_id), None)
                if call is None:
                    return 403, {"error": "call not found"}
                if call["status"] == "pending_approval":
                    # Mock operator approves a single inert read, then a synthetic receipt settles.
                    fixture.add_activity({"controller_id": 101, "intent_id": 201, "worker_id": 202,
                                          "call_id": call["call_id"], "kind": "mock_operator_approved"})
                    call["status"] = "succeeded"
                    call["result"] = fixture.result(call["tool"], call["arguments"])
                    call["evidence_id"] = f"fixture-evidence-{call['call_id']}"
                    fixture.add_activity({"controller_id": 101, "intent_id": 201, "worker_id": 202,
                                          "call_id": call["call_id"], "kind": "call_succeeded",
                                          "evidence_id": call["evidence_id"]})
                return 200, call
            if path == ROOT + "/activity" and self.command == "GET":
                cursor = int(query.get("cursor", "0"))
                events = [event for event in fixture.activity if event["cursor"] > cursor]
                return 200, {"events": events, "next_cursor": fixture.activity[-1]["cursor"] if fixture.activity else 0}
            if path == ROOT + "/instructions" and self.command == "GET":
                return 200, {"instructions": [], "next_cursor": 0}
            return 404, {"error": "fixture route not implemented"}

    return ThreadingHTTPServer(("127.0.0.1", 0), Handler)
