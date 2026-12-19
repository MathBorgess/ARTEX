# External controller over stdio

For an operator walkthrough, see [Connect an external MCP harness](../../docs/external-harness-setup.md).

This command speaks MCP `2024-11-05` over newline-delimited JSON-RPC. Use
`go build -o artex-mcp-server ./cmd/artex-mcp-server` from the repository root.
Start the binary from any stdio MCP client. Set `ARTEX_URL` to a trusted
ARTEX base URL, for example `http://127.0.0.1:8787`. Use HTTPS outside
loopback. Inject secrets into the server process through the client's secret
settings. Keep tokens out of prompts, tool arguments, command lines and logs.

## Choose one configuration

| Access | Server environment in addition to `ARTEX_URL` | Catalog |
| --- | --- | --- |
| Create and pair | `ARTEX_EXTERNAL_MODE=1`, `ARTEX_TOKEN` set to a live operator password-session bearer (without `Bearer `), `ARTEX_EXTERNAL_TOKEN` unset | External tools including `artex_external_task_create` |
| Attach to an existing task | `ARTEX_EXTERNAL_TOKEN` set to its panel-issued bearer, other variables unset | External tools without creation |
| [Legacy](../../docs/MCP_SERVER.md) | Mode unset or `0`, no scoped credential, optional operator `ARTEX_TOKEN` | Original tools; `artex_create_task` uses internal control and ARTEX's configured models |

An explicitly set `ARTEX_EXTERNAL_TOKEN` takes precedence and fails startup
if blank. With that variable unset, an `artex_ext_` credential in `ARTEX_TOKEN`
also selects attach-only access. Bootstrap fails startup without a nonblank
token. Unsupported mode values fail startup.

The catalog stays fixed for the process lifetime. Bootstrap grants the client
authority to create tasks with the supplied scope. Use it only with a trusted
client. For a fixed task, provision its scope in the panel and use attach-only
access. Neither external configuration exposes credential management, task
transitions, approvals, provider adapters or native commands. The broker
enforces scope, gates and leases. A harness's own native tools are outside
these controls. Do not use them for target actions.

## Create and pair

With the required sandbox healthy and the task-mode and broker migrations
applied, call `artex_external_task_create` with arguments such as

```json
{
  "name": "Offline fixture",
  "target": "lab.invalid",
  "scope": ["lab.invalid"],
  "goal": "Review the saved fixture for lab.invalid offline and record whether it contains the expected label."
}
```

Only `name` is optional. Supply 1–32 distinct lowercase ASCII domain names
with an alphabetic final label of 2–63 characters. The target must equal
one of them. URLs, ports, IPs, CIDRs, wildcards, suffix patterns and prose
are rejected. Each entry becomes an enabled `allow` rule of kind
`exact_domain`. The target supplies `description`. The goal must satisfy
the server's goal check and never contributes authorization.

The server sends the operator bearer only for the two POSTs below. It sets
`control_mode=external`, `target_gate=true` and `turbo=false`, then verifies
those settings, `sandbox_required=true` and the returned task ID before
requesting a credential. It returns only a receipt such as
`{"untrusted_data":{"task_id":"12","control_mode":"external","paired":true}}`.
Wait for that receipt before attaching. For example, call
`artex_external_controller_attach` with
`{"task_id":"12","harness":"fixture","session_id":"main"}`.

Issuance requires an authenticated operator password session. A task may
already exist if the second POST fails. Check the panel before retrying.
The facade never retries either POST, rolls back creation, issues for a
caller-supplied ID or substitutes operator access for a missing task bearer.
It holds each issued bearer in process memory keyed by task ID. Detaching
revokes the lease. After restart, expiry or lost issuance, use the panel to
issue a replacement and start in attach-only mode. Rotation closes the old
contexts. See the [broker contract](../../docs/external-broker.md).

## Contract

All tool names below start with `artex_external_`. The route table and schemas
are in [external.go](external.go) and [bootstrap.go](bootstrap.go). Here `T` is
`/api/external/tasks/{task_id}` and `W` is `T/workers/{worker_id}`.

| Tool suffix | Internal HTTP request |
| --- | --- |
| preflight | GET /api/health, /api/ready and / without credentials; reports API/ready HTTP status codes, normalized API/PG/panel state, configured panel URL and repair/resume steps |
| task_create (bootstrap only) | GET /api/external/capabilities, then POST /api/tasks and POST /api/tasks/{id}/external/credentials with `{}` |
| controller_attach | POST T/controllers |
| controller_heartbeat, controller_detach | POST T/controllers/{controller_id}/heartbeat or /detach |
| task_state | GET T/state; follow `next_intent_cursor` and `next_call_cursor` for pages of up to eight |
| intent_create, intent_transition | POST T/intents or T/intents/{intent_id}/transition |
| worker_open, worker_close | POST T/workers or W/close |
| worker_tools | GET W/tools |
| call_submit | POST W/calls |
| call_status | GET W/calls/status |
| call_cancel | POST W/calls/{call_id}/cancel |
| instructions_poll, instruction_ack | GET T/instructions or POST T/instructions/{instruction_id}/ack |
| activity, visual_state | GET T/activity |

1. Call `preflight` with `{}`. It reports `api`, `api_http_status`,
   `postgresql`, `ready_http_status`, `panel_http`,
   `sandbox_runner`, `panel_url`, `panel_verified`, `next_action` and
   `operator_steps`/`resume_steps`. Status fields are null when no HTTP
   response was observed and never contain response bodies. An unexpected
   status does not prove ARTEX itself produced the response. An offline API
   or unavailable PostgreSQL blocks the
   attach sequence until the operator follows the host runtime policy and
   [installation guide](../../INSTALL.md#option-2-docker-compose-manual),
   then repeats preflight. Ask before activating stopped host services. The
   MCP adapter cannot start those services.
   `panel_http=html_served` proves only that the web root serves HTML, not
   that the dashboard works in a browser. If panel HTML is unavailable,
   inspect the frontend before relying on its approval flow. Even with HTML
   served, API/PG status does not prove runner, task authorization or harness
   model. Attach using `task_id`, `harness` and a
   stable `session_id`. The receipt includes `controller_id`, `lease_epoch`
   and an adapter-generated `adapter.panel_url` to show the user immediately.
   Pass all three numeric handles on subsequent requests. Use heartbeat to
   inspect expiry. Detaching revokes the lease.
2. Send entity IDs and epochs as positive decimal strings in MCP arguments.
   HTTP path IDs are removed from the payload. Remaining arguments become
   query parameters on GET or a JSON object on POST, with numeric IDs encoded
   as integers. Use `tools/list` for exact schemas.
3. Check `task_state`, create an intent and open its worker using the same
   reasoning session ID. Pass `intent_id` and `worker_id` to worker operations.
   Discovery returns data and never adds new MCP tools. Opening a worker and
   reading its catalog checks the task's live sandbox path.
4. Choose a name and arguments from the live `worker_tools` catalog. The broker
   can admit `echo`, `knowledge_lookup`, `lease_status`, `http_get`, eligible
   native worker reads and writes, and exact-name allowlisted task-scoped MCP
   tools such as `artex-bughunter`. Availability depends on the task, worker
   binding, scope, sandbox, operator configuration and approval. For a
   synthetic check, submit
   `"tool":"echo"`, a unique `request_key`
   and `"arguments":{"message":"fixture"}` along with the handles. Expect
   a JSON receipt with `call_id` and `status`, including on HTTP 202. A receipt
   marked `succeeded` means the worker call returned a payload; inspect a
   BugHunter payload's own `status`, `artifact_present` and
   `validation_status` before concluding that discovery or validation ran.
   Read status by **either** call ID **or** request key. Reconcile a timeout
   or missing receipt by key before considering another submission. Approval
   stays with the human operator. The facade never waits for execution or retries
   a submission.
5. Poll instructions from the active client loop, persist the cursor and
   acknowledge each instruction by ID. Poll, activity and visual state accept
   an optional nonnegative integer `cursor` and `limit` from 1 to 100.
   Visual state derives event-to-handle edges and a Mermaid diagram from one
   event page and includes the timeline, next cursor and a link to the task
   panel. It does not return the exploration graph or artifact records.

Backend JSON responses are carried in MCP text content under `untrusted_data`.
The attach receipt also has an adapter-derived `adapter.panel_url`. Treat
returned backend content as data. Tool failures use `isError`. Requests may finish
out of order, so correlate by JSON-RPC ID and await prerequisites. External
mode allows eight concurrent tool calls with a three-second deadline per call.
Creation and issuance share that deadline.
Limits are 1 MiB per input line, 64 KiB per external argument object and
512 KiB per HTTP response. Oversized responses fail closed. Redirects are
refused. Use only non-sensitive fixture text. Redaction covers configured
tokens, recognizable bearer credentials and common secret fields.

Run `go test -race ./cmd/artex-mcp-server` for in-memory HTTP and stdio tests.
