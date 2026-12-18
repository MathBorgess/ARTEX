#!/usr/bin/env python3
"""No-model, real-stdio contract check for the two synthetic states."""

import json
import os
import secrets
import select
import subprocess
import tempfile
import threading
from pathlib import Path

from mock_api import Fixture, make_server
from run import inputs


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def rpc(process, number, method, params):
    request = {"jsonrpc": "2.0", "id": number, "method": method, "params": params}
    process.stdin.write((json.dumps(request) + "\n").encode())
    process.stdin.flush()
    readable, _, _ = select.select([process.stdout], [], [], 10)
    if not readable:
        raise AssertionError(f"MCP timeout on {method}")
    line = process.stdout.readline()
    if not line:
        raise AssertionError(f"MCP closed on {method}")
    answer = json.loads(line)
    if answer.get("id") != number or answer.get("error"):
        raise AssertionError(f"MCP error on {method}: {answer.get('error')}")
    return answer["result"]


def probe(adapter, case, config):
    fixture = Fixture(case)
    server = make_server(fixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    token = "artex_ext_" + secrets.token_hex(24)
    env = {key: os.environ[key] for key in config["inherited_environment_keys"]
           if key in os.environ}
    env.update({"ARTEX_URL": base_url, "ARTEX_EXTERNAL_TOKEN": token})
    process = subprocess.Popen([str(adapter)], cwd=REPO, env=env,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, bufsize=0)
    try:
        init = rpc(process, 1, "initialize", {})
        assert init["protocolVersion"] == "2024-11-05"
        catalog = rpc(process, 2, "tools/list", {})
        suffixes = {
            "preflight", "controller_attach", "controller_heartbeat",
            "controller_detach", "task_state", "intent_create",
            "intent_transition", "worker_open", "worker_close", "worker_tools",
            "call_submit", "call_status", "call_cancel", "instructions_poll",
            "instruction_ack", "activity", "visual_state",
        }
        expected_catalog = {"artex_external_" + name for name in suffixes}
        assert {item["name"] for item in catalog["tools"]} == expected_catalog
        called = rpc(process, 3, "tools/call", {
            "name": "artex_external_preflight", "arguments": {}
        })
        assert not called.get("isError"), called
        report = json.loads(called["content"][0]["text"])["untrusted_data"]
        for key, expected in case["expected_report"].items():
            assert report.get(key) == expected, (case["id"], key, report.get(key), expected)
        assert report["panel_url"] == base_url
        assert report["startup_guide"] == "INSTALL.md#option-2-docker-compose-manual"
        assert report["operator_steps"] and isinstance(report["operator_steps"], list)
        actual_http = [{key: event[key] for key in ("method", "path", "status")}
                       for event in fixture.requests]
        assert actual_http == case["expected_http"], (case["id"], actual_http)
        assert all(not event["authorization_present"] for event in fixture.requests)
        return {
            "case_id": case["id"],
            "report": report,
            "http": fixture.requests,
            "catalog_size": len(catalog["tools"]),
            "note": "synthetic stdio transport only; no model or service startup",
        }
    finally:
        process.stdin.close()
        process.terminate()
        process.wait(timeout=5)
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def main():
    cases_document, config, _, _, _ = inputs()
    cases = cases_document["cases"]
    with tempfile.TemporaryDirectory(prefix="artex-onboarding-transport-") as temp:
        adapter = Path(temp) / "artex-mcp-server"
        subprocess.run(["go", "build", "-o", str(adapter), "./cmd/artex-mcp-server"],
                       cwd=REPO, check=True, capture_output=True, timeout=120)
        for case in cases:
            print(json.dumps(probe(adapter, case, config), ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
