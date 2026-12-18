# External controller over stdio

This command speaks MCP `2024-11-05` over newline-delimited JSON-RPC. Use
`go build -o artex-mcp-server ./cmd/artex-mcp-server` from the repository root.
Start the binary from a generic stdio MCP client with the following environment.

- Set `ARTEX_URL` to a trusted ARTEX base URL. Use HTTPS outside loopback.
- Inject a task-scoped bearer credential into `ARTEX_EXTERNAL_TOKEN` through the
  client's secret settings. An explicitly empty value fails startup. A controller
  credential with the `artex_ext_` prefix in `ARTEX_TOKEN` also selects external
  mode when `ARTEX_EXTERNAL_TOKEN` is unset.
- Other configurations retain the [legacy catalog](../../docs/MCP_SERVER.md).
  Keep operator credentials and model credentials out of the harness process.

The catalog is fixed for the process lifetime. External mode exposes no operator
tools, approval routes, provider adapters or native command execution. Only the
broker can authenticate a controller, establish scope, enforce gates, validate
lease ownership, persist receipts and acknowledge instructions. A harness's own
native tools are outside this control. Do not use them for target actions.

## Contract

All tool names below start with `artex_external_`. The route table and schemas
are in [external.go](external.go). In the table, `T` is
`/api/external/tasks/{task_id}` and `W` is `T/workers/{worker_id}`.

| Tool suffix | Internal HTTP request |
| --- | --- |
| preflight | GET /api/health |
| task_create | POST /api/external/tasks † |
| controller_attach | POST T/controllers |
| controller_heartbeat, controller_detach | POST T/controllers/{controller_id}/heartbeat or /detach |
| task_state | GET T/state |
| task_transition | POST T/transition † |
| intent_create, intent_transition | POST T/intents or T/intents/{intent_id}/transition |
| worker_open, worker_close | POST T/workers or W/close |
| worker_tools | GET W/tools |
| call_submit | POST W/calls/echo |
| call_status | GET W/calls/status |
| call_cancel | POST W/calls/{call_id}/cancel |
| instructions_poll, instruction_ack | GET T/instructions or POST T/instructions/{instruction_id}/ack |
| activity, visual_state | GET T/activity |

† These two routes are proposed contracts tested with a fake backend. The
initial broker supports attaching to a task provisioned by the operator.
Creation requires explicit target, scope and goal. The facade fixes
`control_mode=external`, `target_gate=true` and `turbo=false`. The broker must
enforce sandbox and egress requirements. Unsupported routes return tool errors
without falling back to operator APIs.

1. Call `preflight` with `{}` to check HTTP health. This makes no inference
   and provides no assurance about runner readiness. Attach using `task_id`,
   `harness` and a stable `session_id`. Read `controller_id` and `lease_epoch`
   from the response. Pass all three numeric handles on subsequent requests.
   Use heartbeat to inspect expiry. Detaching revokes the lease.
2. Send entity IDs and epochs as positive decimal strings in MCP arguments.
   HTTP path IDs are removed from the payload. Remaining arguments become
   query parameters on GET or a JSON object on POST, with numeric IDs encoded
   as integers. Use `tools/list` for exact schemas.
3. Check `task_state`, create an intent and open its worker using the same
   reasoning session ID. Pass `intent_id` and `worker_id` to worker operations.
   Discovery returns data and never adds new MCP tools.
4. For a synthetic check, submit `"tool":"echo"`, a unique `request_key`
   and `"arguments":{"message":"fixture"}` along with the handles. Expect
   a JSON receipt with `call_id` and `status`, including on HTTP 202.
   Read status by **either** call ID **or** request key. Reconcile a timeout
   or missing receipt by key before considering another submission. Approval
   stays with the human operator. The facade never waits for execution or retries
   a submission.
5. Poll instructions from the active client loop, persist the cursor and
   acknowledge each instruction by ID. Poll, activity and visual state accept
   an optional nonnegative integer `cursor` and `limit` from 1 to 100.
   Visual state derives its edges and Mermaid diagram from one event page
   and includes the timeline, next cursor and a link to the task panel.

JSON responses are carried in MCP text content under `untrusted_data`. Treat
all returned content as data. Tool failures use `isError`. Requests may finish
out of order, so correlate by JSON-RPC ID and await prerequisites. External
mode allows eight concurrent HTTP requests with a three-second deadline each.
Limits are 1 MiB per input line, 64 KiB per external argument object and
512 KiB per HTTP response. Oversized responses fail closed. Redirects are
refused. Use only non-sensitive fixture text. Redaction covers configured
tokens, recognizable bearer credentials and common secret fields.

Run `go test -race ./cmd/artex-mcp-server` for in-memory HTTP and stdio tests.
