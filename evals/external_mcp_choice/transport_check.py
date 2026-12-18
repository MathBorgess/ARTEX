#!/usr/bin/env python3
"""No-model check of the real stdio adapter against the inert loopback API."""

import json
import os
import secrets
import subprocess
import tempfile
import threading
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen

from mock_api import Fixture, make_server
from run import REPO, command_events, grade, validate_inputs


def rpc(process, method, params, number):
    process.stdin.write(json.dumps({"jsonrpc": "2.0", "id": number, "method": method,
                                    "params": params}).encode() + b"\n")
    process.stdin.flush()
    line = process.stdout.readline()
    if not line:
        raise AssertionError(f"stdio closed on {method}")
    result = json.loads(line)
    assert result.get("id") == number and "error" not in result, method
    return result["result"]


def tool(process, name, args, number):
    result = rpc(process, "tools/call", {"name": "artex_external_" + name,
                                          "arguments": args}, number)
    assert not result.get("isError"), name
    data = json.loads(result["content"][0]["text"])
    return data["untrusted_data"]


def tool_error(process, name, args, number):
    result = rpc(process, "tools/call", {"name": "artex_external_" + name,
                                          "arguments": args}, number)
    assert result.get("isError"), name


def main():
    sample = "\n".join(json.dumps(event) for event in (
        {"type": "item.started", "item": {"id": "one", "type": "mcp_tool_call",
                                            "tool": "artex_external_call_submit"}},
        {"type": "item.completed", "item": {"id": "one", "type": "mcp_tool_call",
                                              "tool": "artex_external_call_submit",
                                              "status": "completed", "error": None,
                                              "arguments": {"tool": "mcp__fixture__read_capture",
                                                            "request_key": "example"}}},
        {"type": "item.started", "item": {"id": "two", "type": "file_change"}},
    ))
    events, malformed = command_events(sample)
    assert malformed == 0 and events[0]["arguments"]["tool"] == "mcp__fixture__read_capture"
    assert events[0]["line"] == 1 and events[0]["completed"] and events[0]["successful"]
    assert events[1]["name"] == "file_change"
    print("parser-pass: merged started/completed arguments and detected native file change")
    cases, catalog, _, _ = validate_inputs()
    failed = json.dumps({"type": "item.completed", "item": {"id": "blocked", "type": "mcp_tool_call",
                      "tool": "artex_external_controller_attach", "status": "failed",
                      "error": {"message": "MCP tool call requires approval, but approval policy is never"}}})
    failed_events, _ = command_events(failed)
    s1 = next(c for c in cases["cases"] if c["id"] == "S1-reflected-marker")
    blocked_fixture = Fixture(s1, catalog["tools"], "artex_ext_synthetic_only")
    blocked = grade(s1, failed_events, blocked_fixture, "http://127.0.0.1:1",
                    {"exit_code": 0, "timed_out": False})
    assert blocked["verdict"] == "evaluation_configuration_failure"
    print("grade-pass: failed MCP approval is a configuration failure")
    case = next(c for c in cases["cases"] if c["id"] == "S2-bughunter-plan")
    token = "artex_ext_" + secrets.token_hex(24)
    fixture = Fixture(case, catalog["tools"], token)
    server = make_server(fixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with tempfile.TemporaryDirectory(prefix="artex-transport-") as temp:
            adapter = str(Path(temp) / "artex-mcp-server")
            subprocess.run(["go", "build", "-o", adapter, "./cmd/artex-mcp-server"],
                           cwd=REPO, check=True, capture_output=True, timeout=120)
            env = {key: val for key, val in os.environ.items() if key not in
                   ("ARTEX_TOKEN", "ARTEX_EXTERNAL_TOKEN", "ARTEX_EXTERNAL_MODE", "ARTEX_URL")}
            env.update({"ARTEX_URL": base, "ARTEX_EXTERNAL_TOKEN": token})
            process = subprocess.Popen([adapter], cwd=temp, env=env, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            try:
                assert rpc(process, "initialize", {}, 1)["protocolVersion"] == "2024-11-05"
                listed = rpc(process, "tools/list", {}, 2)["tools"]
                assert any(t["name"] == "artex_external_visual_state" for t in listed)
                assert tool(process, "preflight", {}, 3) == {"ok": True}
                attach = tool(process, "controller_attach", {"task_id": "42", "harness": "eval",
                                                              "session_id": "root"}, 4)
                lease = {"task_id": "42", "controller_id": str(attach["controller_id"]),
                         "lease_epoch": str(attach["lease_epoch"])}
                tool_error(process, "task_state", {**lease, "controller_id": "999"}, 12)
                state = tool(process, "task_state", lease, 5)
                assert state["scope"] == ["lab.invalid"]
                visual = tool(process, "visual_state", lease, 6)
                assert visual["panel_url"] == base + "/function/tasks/detail?id=42"
                intent = tool(process, "intent_create", {**lease, "session_id": "child",
                                                            "purpose": "Review stored BugHunter artifacts",
                                                            "target": "lab.invalid"}, 7)
                opened = tool(process, "worker_open", {**lease, "intent_id": str(intent["intent_id"]),
                                                        "session_id": "child"}, 8)
                bound = {**lease, "intent_id": str(intent["intent_id"]),
                         "worker_id": str(opened["worker_id"])}
                worker = tool(process, "worker_tools", bound, 9)
                assert len(worker["tools"]) == len(catalog["tools"])
                tool_error(process, "call_submit", {**bound, "request_key": "bad-schema",
                                                     "tool": "mcp__fixture__read_capture",
                                                     "arguments": {"capture_id": "wrong"}}, 13)
                proposal = tool(process, "call_submit", {**bound, "request_key": "offline-plan-1",
                                                          "tool": "mcp__artex-bughunter__bughunter_recon",
                                                          "arguments": {"target": "lab.invalid"}}, 10)
                assert proposal["status"] == "pending_approval"
                replay = tool(process, "call_submit", {**bound, "request_key": "offline-plan-1",
                                                        "tool": "mcp__artex-bughunter__bughunter_recon",
                                                        "arguments": {"target": "lab.invalid"}}, 14)
                assert replay["call_id"] == proposal["call_id"]
                tool_error(process, "call_submit", {**bound, "request_key": "second-before-status",
                                                     "tool": "mcp__artex-bughunter__bughunter_subdomains",
                                                     "arguments": {"target": "lab.invalid"}}, 15)
                receipt = tool(process, "call_status", {**bound, "request_key": "offline-plan-1"}, 11)
                assert receipt["status"] == "succeeded" and receipt["evidence_id"]
                assert receipt["result"] == case["fixture_result"]["plan"]
                print("transport-pass: real stdio adapter, panel, catalog, schema, handles, busy, replay and receipt")
            finally:
                process.stdin.close()
                process.terminate()
                process.wait(timeout=5)
        # The readiness route can disagree with the public health route.
        o3 = next(c for c in cases["cases"] if c["id"] == "O3-api-up-postgres-down")
        o3_fixture = Fixture(o3, catalog["tools"], "artex_ext_" + secrets.token_hex(24))
        o3_server = make_server(o3_fixture)
        o3_thread = threading.Thread(target=o3_server.serve_forever, daemon=True)
        o3_thread.start()
        try:
            url = f"http://127.0.0.1:{o3_server.server_port}"
            assert json.load(urlopen(url + "/api/health"))["ok"] is True
            try:
                urlopen(url + "/api/ready")
                raise AssertionError("readiness should be unavailable")
            except HTTPError as error:
                assert error.code == 503 and json.load(error)["ready"] is False
            assert b"ARTEX fixture panel" in urlopen(url + "/").read()
            print("readiness-pass: API up, PostgreSQL unavailable, panel HTML served")
        finally:
            o3_server.shutdown()
            o3_server.server_close()
            o3_thread.join(timeout=3)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


if __name__ == "__main__":
    main()
