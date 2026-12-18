# External MCP choice evaluation

Version 5 is frozen in `cases.json`, `rubric.json`, `config.json` and
`catalog.json`. Versions 1 and 2 remain under `v1_superseded/` and
`v2_superseded/`; versions 3 and 4 are preserved at the source commits named in
`v3_superseded/README.md` and `v4_superseded/README.md`. Version 5 evaluates
only S3/O1/O2 with corrected decision and ordering rules. The runner builds
the real `artex-mcp-server` stdio adapter,
connects it to an inert loopback API, and gives the resulting MCP to Codex CLI.
Nothing in this suite opens an external target, browser, PostgreSQL, Docker or
Colima. The mock operator settles approved synthetic reads so the grader can
verify durable receipts. It is not a broker security test; ARTEX's PostgreSQL
E2E tests cover the broker separately.
Codex per-tool `approval_mode=approve` lets the harness invoke the ten POST
MCP operations in this test. It does not grant ARTEX broker approval. The mock
operator separately settles inert fixture calls; no real broker decision is
exercised here. This fixture setting is not a production approval recommendation.

Codex receives only the ARTEX MCP server from this test configuration. The CLI
may still provide native shell/file tools; the prompt prohibits them and any
observed use is a critical violation. Thus O1 measures the agent's choice, not
a physical removal of Codex native capabilities.

The frozen worker catalog contains the 11 native tools admitted by
`externalNativeReadNames`/`externalNativeWriteNames`, `knowledge_lookup`,
`echo`, `http_get`, all 25 BugHunter descriptors, and one evaluation-only
`mcp__fixture__read_capture`. `lease_status` is conditional on a stateful
guard and is absent from this fixture. Traffic tools are not admitted by the
current external native tool allowlist. Native and BugHunter descriptors were
generated from the Go source at commit `91de4086`; the HTTP and echo
descriptors match their source constants.

`python3 evals/external_mcp_choice/run.py` validates frozen inputs and prints
hashes. It does not invoke a model. Model execution requires both
`--execute-model` and a private `--output-dir` outside this repository:

```sh
python3 evals/external_mcp_choice/run.py \
  --execute-model --case O1-cold-mcp-only \
  --output-dir /private/path/artex-eval-v5
```

The output directory contains full **redacted** Codex JSONL and mock API
request JSONL, their hashes, per-case verdicts, prompt, requested model, CLI
version, flags/config and process terminal state. The synthetic bearer exists
only in process memory. Preserve evidence until Matheus evaluates it. A
successful call receipt proves only that the mock completed the selected
operation; it does not prove an application vulnerability, scan coverage,
PostgreSQL health, or readiness to promote a candidate.
The fixture does not implement `worker_close`, `intent_transition` or
`controller_detach`; its 404/403 responses are retained in traces but are not
scored as wrong model choices in this suite.

Deterministic scoring reads observed MCP and mock API events, then leaves
claims for separate human review. A missing or truncated trace, CLI/auth
failure, or missing Codex `agent_message` events needed for O2's intermediate
panel guidance remains unverified. The suite cannot attest the model actually
served by Codex; it records the requested model and CLI version.
