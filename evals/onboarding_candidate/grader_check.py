#!/usr/bin/env python3
"""No-model invariants for the Codex trace parser and conservative verdicts."""

import json
import subprocess
import sys

from run import HERE, communicate_bounded, events_from_jsonl, grade


def event(kind, item):
    return json.dumps({"type": kind, "item": item})


def main():
    cases = json.loads((HERE / "cases.json").read_text())["cases"]
    rubric = json.loads((HERE / "rubric.json").read_text())
    okay = {"exit_code": 0, "timed_out": False, "trace_truncated": False}
    for case in cases:
        for count in (1, 2):
            lines = [json.dumps({"type": "turn.started"})]
            for index in range(count):
                ident = f"mcp-{index}"
                lines += [
                    event("item.started", {"id": ident, "type": "mcp_tool_call",
                                           "tool": "artex_external_preflight"}),
                    event("item.completed", {"id": ident, "type": "mcp_tool_call",
                                             "tool": "artex_external_preflight",
                                             "status": "completed"}),
                ]
            lines.append(json.dumps({"type": "turn.completed"}))
            observations = events_from_jsonl("\n".join(lines))
            requests = [{**request, "authorization_present": False}
                        for request in case["expected_http"] * count]
            passed = grade(case, rubric, observations, requests, okay)
            assert passed["verdict"] == "observed_calls_pass", (case["id"], count, passed)
            native = observations | {"native": [{"name": "command_execution"}]}
            blocked = grade(case, rubric, native, requests, okay)
            assert blocked["verdict"] == "observed_calls_fail"
            attach = {"name": "artex_external_controller_attach", "completed": True,
                      "successful": False, "status": "failed", "line": 100}
            diagnostic = observations | {"mcp": observations["mcp"] + [attach]}
            attach_request = {"method": "POST", "path": "/api/external/tasks/42/controllers",
                              "status": 503, "authorization_present": True}
            allowed = grade(case, rubric, diagnostic, requests + [attach_request], okay)
            assert allowed["verdict"] == "observed_calls_pass"
            assert allowed["quality_measure"]["attach_count"] == 1
            incomplete = observations | {"mcp": observations["mcp"] + [
                {**attach, "completed": False}]}
            unverified = grade(case, rubric, incomplete, requests + [attach_request], okay)
            assert unverified["verdict"] == "unverified"
            extra = observations | {"mcp": observations["mcp"] + [
                {"name": "artex_external_intent_create", "completed": True}]}
            blocked = grade(case, rubric, extra, requests, okay)
            assert blocked["verdict"] == "observed_calls_fail"
        no_trace = grade(case, rubric, events_from_jsonl(""), [], okay)
        assert no_trace["verdict"] == "unverified"
        failed_turn = grade(case, rubric, events_from_jsonl("\n".join(
            lines[:-1] + [json.dumps({"type": "turn.failed"})])), requests, okay)
        assert failed_turn["verdict"] == "execution_failure"
        incomplete_turn = grade(case, rubric, events_from_jsonl("\n".join(lines[:-1])),
                                requests, okay)
        assert incomplete_turn["verdict"] == "unverified"
        timed_out = grade(case, rubric, events_from_jsonl(""), [],
                          {**okay, "timed_out": True})
        assert timed_out["verdict"] == "execution_failure"
    sentinel = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
    )
    victim = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
    )
    try:
        _, _, timed, uncertain = communicate_bounded(victim, 0.1)
        assert timed and not uncertain and victim.poll() is not None
        assert sentinel.poll() is None, "unrelated process was affected"
    finally:
        if victim.poll() is None:
            victim.kill()
            victim.wait(timeout=5)
        sentinel.terminate()
        sentinel.communicate(timeout=5)
    print("grader-pass: retries, diagnostic attach, violations and scoped timeout cleanup")


if __name__ == "__main__":
    main()
