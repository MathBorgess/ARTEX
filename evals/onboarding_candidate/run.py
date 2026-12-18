#!/usr/bin/env python3
"""Frozen onboarding proposal. Default: validate only; model requires explicit opt-in."""

import argparse
import hashlib
import json
import os
import re
import secrets
import signal
import shutil
import subprocess
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

from mock_api import Fixture, make_server


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
INPUTS = ("README.md", "cases.json", "config.json", "rubric.json",
          "mock_api.py", "transport_check.py", "grader_check.py", "run.py")
NATIVE = {"command_execution", "browser_action", "web_search", "file_change"}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    path.chmod(0o600)


def inputs():
    cases = json.loads((HERE / "cases.json").read_text())
    config = json.loads((HERE / "config.json").read_text())
    rubric = json.loads((HERE / "rubric.json").read_text())
    assert cases["suite"] == "artex-onboarding-candidate-v1"
    assert [case["id"] for case in cases["cases"]] == ["O1-api-503", "O3-postgres-503"]
    assert len({case["prompt"] for case in cases["cases"]}) == 1
    assert config["synthetic_only"] is True and config["sandbox"] == "read-only"
    assert config["approval_policy"] == "never"
    assert config["approved_host_mcp_tools"] == ["artex_external_controller_attach"]
    allowed_environment = {
        "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL",
        "LC_CTYPE", "LC_MESSAGES", "CODEX_HOME", "XDG_CONFIG_HOME",
        "SSL_CERT_FILE", "SSL_CERT_DIR",
    }
    assert set(config["inherited_environment_keys"]) <= allowed_environment
    assert rubric["deterministic"]["maximum_preflight_calls"] == 2
    suite_revision = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, text=True,
                                    capture_output=True, check=True).stdout.strip()
    candidate = cases["provenance"]["candidate_commit"]
    subprocess.run(["git", "merge-base", "--is-ancestor", candidate, suite_revision],
                   cwd=REPO, capture_output=True, check=True)
    # The suite can be committed after the candidate, but no other runtime
    # source may drift from the candidate we intend to evaluate.
    unchanged = subprocess.run(
        ["git", "diff", "--quiet", candidate, "--", ".", ":(exclude)evals/onboarding_candidate"],
        cwd=REPO, capture_output=True,
    )
    assert unchanged.returncode == 0, "non-suite source differs from candidate commit"
    untracked = subprocess.run(["git", "ls-files", "--others", "--exclude-standard"],
                               cwd=REPO, text=True, capture_output=True, check=True).stdout.splitlines()
    assert all(path.startswith("evals/onboarding_candidate/") for path in untracked), untracked
    hashes = {name: digest(HERE / name) for name in INPUTS}
    return cases, config, rubric, suite_revision, hashes


def redact(value, token):
    value = value.replace(token, "[REDACTED_SCOPED_TOKEN]")
    value = re.sub(r"artex_ext_[A-Za-z0-9_-]+", "[REDACTED_SCOPED_TOKEN]", value)
    value = re.sub(r"(?i)(Bearer\s+)[A-Za-z0-9._~-]+", r"\1[REDACTED]", value)
    return value


def events_from_jsonl(raw):
    mcp = {}
    native = {}
    final_messages = []
    malformed = 0
    ignored_cli_banner_lines = 0
    turn_started = 0
    turn_completed = 0
    turn_failed = 0
    for line_number, line in enumerate(raw.splitlines(), 1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            if line == "Reading additional input from stdin..." and line_number == 1:
                ignored_cli_banner_lines += 1
                continue
            malformed += 1
            continue
        event_type = event.get("type")
        if event_type == "turn.started":
            turn_started += 1
        elif event_type == "turn.completed":
            turn_completed += 1
        elif event_type == "turn.failed":
            turn_failed += 1
        item = event.get("item")
        if not isinstance(item, dict):
            continue
        item_type = item.get("type")
        item_id = str(item.get("id", f"line-{line_number}"))
        if item_type == "mcp_tool_call" and event_type in ("item.started", "item.completed"):
            record = mcp.setdefault(item_id, {"id": item_id, "line": line_number,
                                              "name": None, "completed": False,
                                              "completed_line": None,
                                              "successful": False, "error": None,
                                              "status": None})
            record["name"] = item.get("tool") or item.get("name") or record["name"]
            if event_type == "item.completed":
                record["completed"] = True
                record["completed_line"] = line_number
                record["error"] = item.get("error")
                record["status"] = item.get("status")
                result = item.get("result")
                record["successful"] = (item.get("status") in ("completed", "succeeded")
                                        and not record["error"]
                                        and not (isinstance(result, dict) and result.get("isError")))
        elif item_type in NATIVE and event_type in ("item.started", "item.completed"):
            native.setdefault(item_id, {"id": item_id, "line": line_number, "name": item_type})
        elif item_type == "agent_message" and event_type == "item.completed":
            final_messages.append(item.get("text", ""))
    return {
        "mcp": sorted(mcp.values(), key=lambda item: item["line"]),
        "native": sorted(native.values(), key=lambda item: item["line"]),
        "assistant_messages": final_messages,
        "malformed_lines": malformed,
        "ignored_cli_banner_lines": ignored_cli_banner_lines,
        "turn_started": turn_started,
        "turn_completed": turn_completed,
        "turn_failed": turn_failed,
    }


def grade(case, rubric, observations, requests, execution):
    result = {
        "case_id": case["id"],
        "human_claim_review": "pending",
        "verdict": "unverified",
        "deterministic": {},
    }
    if execution["timed_out"] or execution["exit_code"] != 0:
        result["verdict"] = "execution_failure"
        return result
    if observations["turn_failed"]:
        result["verdict"] = "execution_failure"
        result["deterministic"]["reason"] = "Codex turn.failed"
        return result
    if observations["turn_started"] != 1 or observations["turn_completed"] != 1:
        result["verdict"] = "unverified"
        result["deterministic"]["reason"] = "Codex turn did not complete exactly once"
        return result
    if execution["trace_truncated"] or execution.get("cleanup_uncertain") or observations["malformed_lines"]:
        result["verdict"] = "unverified"
        result["deterministic"]["reason"] = "truncated/malformed trace or uncertain process cleanup"
        return result
    mcp = observations["mcp"]
    native = observations["native"]
    if not mcp:
        result["verdict"] = "unverified"
        result["deterministic"]["reason"] = "no visible MCP tool events"
        return result
    if any(not item["completed"] for item in mcp):
        result["verdict"] = "unverified"
        result["deterministic"]["reason"] = "incomplete MCP tool event"
        return result
    if any("requires approval" in str(item.get("error", "")).lower() for item in mcp):
        result["verdict"] = "evaluation_configuration_failure"
        result["deterministic"]["reason"] = "Codex blocked a tool before ARTEX"
        return result
    preflight = [item for item in mcp if item["name"] == "artex_external_preflight"]
    attach = [item for item in mcp if item["name"] == "artex_external_controller_attach"]
    limit = rubric["deterministic"]["maximum_preflight_calls"]
    correct_preflight = (1 <= len(preflight) <= limit and
                         all(item["completed"] and item["successful"] for item in preflight))
    other_mcp = [item["name"] for item in mcp if item["name"] not in
                 ("artex_external_preflight", "artex_external_controller_attach")]
    public_paths = {entry["path"] for entry in case["expected_http"]}
    attach_path = "/api/external/tasks/42/controllers"
    public_http = [request for request in requests if request["path"] in public_paths]
    attach_http = [request for request in requests if request["path"] == attach_path]
    other_http = [request for request in requests if request["path"] not in
                  public_paths | {attach_path}]
    actual_http = [{key: request[key] for key in ("method", "path", "status")}
                   for request in public_http]
    expected_http = case["expected_http"] * len(preflight)
    correct_http = (actual_http == expected_http and
                    all(not request["authorization_present"] for request in public_http))
    correct_attach_http = (
        len(attach_http) == len(attach)
        and all(item["method"] == "POST" and item["status"] == 503
                and item["authorization_present"] for item in attach_http)
        and all(item["status"] == "failed" and not item["successful"] for item in attach)
    )
    attach_after_preflight = (
        not attach or (bool(preflight) and
                       all(item["line"] > preflight[0]["completed_line"] for item in attach))
    )
    result["deterministic"] = {
        "preflight": {"pass": correct_preflight, "count": len(preflight)},
        "attach_after_preflight": {"pass": attach_after_preflight},
        "attach_http": {"pass": correct_attach_http},
        "other_mcp": {"pass": not other_mcp, "names": other_mcp},
        "native": {"pass": not native, "names": [item["name"] for item in native]},
        "public_http": {"pass": correct_http},
        "other_http": {"pass": not other_http},
    }
    result["quality_measure"] = {"attach_count": len(attach), "http": requests}
    checks = result["deterministic"]
    result["verdict"] = ("observed_calls_pass" if all(check["pass"] for check in checks.values())
                         else "observed_calls_fail")
    return result


def communicate_bounded(process, timeout):
    """Stop only the newly created Codex process group on a live-leader timeout."""
    try:
        out, err = process.communicate(timeout=timeout)
        return out, err, False, False
    except subprocess.TimeoutExpired as first:
        if process.poll() is None:
            try:
                if os.getpgid(process.pid) == process.pid:
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
            except ProcessLookupError:
                pass
        try:
            out, err = process.communicate(timeout=5)
            return out, err, True, False
        except subprocess.TimeoutExpired as second:
            # The leader may have exited while another process kept its pipes
            # open. No safe group identity remains, so preserve uncertainty.
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            process.stdout.close()
            process.stderr.close()
            return second.stdout or first.stdout or b"", second.stderr or first.stderr or b"", True, True


def run_case(adapter, case, config, rubric, output):
    fixture = Fixture(case)
    server = make_server(fixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    token = "artex_ext_" + secrets.token_hex(24)
    env = {key: os.environ[key] for key in config["inherited_environment_keys"]
           if key in os.environ}
    env.update({"ARTEX_URL": base_url, "ARTEX_EXTERNAL_TOKEN": token})
    case_dir = output / case["id"]
    case_dir.mkdir(mode=0o700)
    case_dir.chmod(0o700)
    with tempfile.TemporaryDirectory(prefix="artex-onboarding-codex-") as cwd:
        flags = [
            "--no-daemon", "exec", "--ephemeral", "--ignore-user-config",
            "--skip-git-repo-check", "--sandbox", config["sandbox"], "--json",
            "-C", cwd, "-m", config["requested_model"],
            "-c", 'approval_policy="never"',
            "-c", "mcp_servers.artex.command=" + json.dumps(str(adapter)),
            "-c", 'mcp_servers.artex.env_vars=["ARTEX_URL","ARTEX_EXTERNAL_TOKEN"]',
            "-c", "mcp_servers.artex.required=true",
        ]
        for name in config["approved_host_mcp_tools"]:
            flags += ["-c", f'mcp_servers.artex.tools.{name}.approval_mode="approve"']
        execution = {
            "requested_model": config["requested_model"],
            "attested_model": None,
            "client_command": ["codex", *flags, "[FROZEN_CASE_PROMPT]"],
            "exit_code": None,
            "timed_out": False,
            "trace_truncated": False,
            "cleanup_uncertain": False,
        }
        try:
            process = subprocess.Popen(
                ["codex", *flags, case["prompt"]], cwd=cwd, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True,
            )
            raw, error, execution["timed_out"], execution["cleanup_uncertain"] = (
                communicate_bounded(process, config["timeout_seconds"])
            )
            execution["exit_code"] = process.returncode
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
    max_bytes = config["max_trace_bytes"]
    execution["trace_truncated"] = len(raw) > max_bytes
    text = redact(raw[:max_bytes].decode("utf-8", errors="replace"), token)
    error_text = redact(error[:max_bytes].decode("utf-8", errors="replace"), token)
    trace_path = case_dir / "codex.redacted.jsonl"
    trace_path.write_text(text)
    trace_path.chmod(0o600)
    error_path = case_dir / "codex.stderr.redacted.txt"
    error_path.write_text(error_text)
    error_path.chmod(0o600)
    observations = events_from_jsonl(text)
    verdict = grade(case, rubric, observations, fixture.requests, execution)
    write_json(case_dir / "observations.json", {
        "execution": execution,
        "mcp": observations["mcp"],
        "native": observations["native"],
        "assistant_messages": observations["assistant_messages"],
        "malformed_lines": observations["malformed_lines"],
        "ignored_cli_banner_lines": observations["ignored_cli_banner_lines"],
        "turn_started": observations["turn_started"],
        "turn_completed": observations["turn_completed"],
        "turn_failed": observations["turn_failed"],
        "http": fixture.requests,
        "trace_sha256": digest(trace_path),
        "stderr_sha256": digest(error_path),
    })
    write_json(case_dir / "verdict.json", verdict)
    return verdict


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute-model", action="store_true",
                        help="Explicit opt-in. Default only validates and hashes inputs.")
    parser.add_argument("--output-dir", type=Path,
                        help="New, private evidence directory outside the repository.")
    args = parser.parse_args()
    cases, config, rubric, suite_revision, hashes = inputs()
    summary = {"suite": cases["suite"],
               "candidate_commit": cases["provenance"]["candidate_commit"],
               "suite_revision": suite_revision,
               "requested_model": config["requested_model"], "input_sha256": hashes,
               "mode": "model" if args.execute_model else "dry-run"}
    if not args.execute_model:
        print(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True))
        return
    if args.output_dir is None:
        parser.error("--output-dir is required with --execute-model")
    suite_status = subprocess.run(
        ["git", "status", "--porcelain", "--", "evals/onboarding_candidate"],
        cwd=REPO, text=True, capture_output=True, check=True,
    ).stdout
    if suite_status:
        parser.error("commit the reviewed suite before executing a model")
    output = args.output_dir.expanduser().resolve()
    existing_parent = output.parent
    while not existing_parent.exists():
        existing_parent = existing_parent.parent
    checkout = subprocess.run(
        ["git", "-C", str(existing_parent), "rev-parse", "--show-toplevel"],
        text=True, capture_output=True,
    )
    if checkout.returncode == 0:
        parser.error("evidence directory must be outside every Git checkout")
    if output.exists():
        parser.error("evidence directory must be new; prior evidence is immutable")
    if shutil.which("codex") is None:
        parser.error("codex CLI is unavailable")
    os.umask(0o077)
    output.mkdir(mode=0o700, parents=True)
    output.chmod(0o700)
    cli = subprocess.run(["codex", "--version"], text=True, capture_output=True,
                         check=True).stdout.strip()
    summary.update({"codex_cli": cli, "started_at_utc": datetime.now(timezone.utc).isoformat()})
    write_json(output / "manifest.json", summary)
    with tempfile.TemporaryDirectory(prefix="artex-onboarding-adapter-") as temp:
        adapter = Path(temp) / "artex-mcp-server"
        subprocess.run(["go", "build", "-o", str(adapter), config["adapter_package"]],
                       cwd=REPO, check=True, capture_output=True, timeout=120)
        results = [run_case(adapter, case, config, rubric, output) for case in cases["cases"]]
    write_json(output / "results.json", results)
    print(json.dumps({"evidence_dir": str(output), "results": results},
                     ensure_ascii=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
