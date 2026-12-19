# External broker slice

For harness registration and an operator walkthrough, see
[Connect an external MCP harness](external-harness-setup.md).

This is the internal HTTP adapter for the MCP facade and operator panel. Apply
the task-mode change (migration 0042, external admission and engine suppression)
before 0043. The latter deliberately fails without the control_mode column.
Use a provisioned external task with a required, healthy sandbox, target gate
on, Turbo off and explicit task allow rules. Company-only grants are unsupported.
Use a simple exact_domain fixture such as lab.invalid. The catalog includes
the broker's local reads, selected task-bound ARTEX worker tools, a synthetic
echo, a bounded HTTP GET and eligible task-scoped stdio MCP tools. Tool calls use the external
harness's model; the broker does not invoke an internal inference provider.

## Operator

Under `/api/tasks/{task_id}/external`, use an authenticated password session.
A controller credential has no access to these routes.

| Method and suffix | Request | Result |
| --- | --- | --- |
| POST /credentials | {} | token, expires_at. Rotates the previous token and closes its contexts |
| DELETE /credentials | empty | revoked |
| POST /instructions | text | instruction_id, cursor, text, acked |
| GET /state | empty | controller, controller_id, lease_epoch, lease_valid, expires_at, active, scope, limits, all intents, calls and instructions |
| GET /activity | cursor, limit | events, next_cursor |
| POST /calls/{call_id}/decision | decision equal to approve or deny | receipt, HTTP 202 for checking or 200 for denial |

Deliver the one-time token to the facade out of band. Only its SHA-256 digest
is stored. The lease lasts one hour. Its scope is the intersection of task
allow patterns at issue and at use. Target text must match a pattern exactly.
A lease reports authorization, never proof of an active client loop.

## Controller

Use the task bearer token under `/api/external/tasks/{task_id}`. POST bodies
are JSON objects. GET fields are query parameters. Send numeric IDs. After
attach send controller_id and lease_epoch on every request, omitting any ID
already in the path. W below means `/workers/{worker_id}`. Include intent_id
on every W operation. Do not send operator or provider secrets.

| Method and suffix | Other fields | Result |
| --- | --- | --- |
| POST /controllers | harness, session_id, optional version, model, model_source | controller_id, lease_epoch, expires_at, controller. Same identity resumes |
| POST /controllers/{controller_id}/heartbeat | none | current lease, without renewal |
| POST /controllers/{controller_id}/detach | none | revoked |
| GET /state | none | operator state without instruction bodies |
| POST /intents | purpose, target, session_id, optional source_id | intent_id, controller_id and intent data |
| POST /workers | intent_id, matching session_id, optional model | intent with worker_id |
| GET W/tools | none | tools with name, description and inputSchema |
| POST W/calls | request_key, tool, arguments matching the current worker schema | HTTP 202 receipt with call_id and status |
| POST W/calls/echo | request_key, tool equal to echo, arguments containing message | HTTP 202 receipt with call_id and status |
| GET W/calls/status | either call_id or request_key | same receipt with current status |
| POST W/calls/{call_id}/cancel | reason | cancelled before running |
| POST W/close | reason | closed intent |
| POST /intents/{intent_id}/transition | action equal to complete or cancel, reason | closed intent |
| GET /instructions | optional cursor and limit | pending instructions, next_cursor, untrusted |
| POST /instructions/{instruction_id}/ack | none | instruction with acked true, idempotent |
| GET /activity | optional cursor and limit | events, next_cursor |

Page limits range from 1 to 100, default 25. Poll from cursor 0 for all
unacknowledged items. Identifiers use up to 128 ASCII characters. Text fields
are limited to 1,024 bytes and requests to 16 KiB. Common secret patterns are
rejected as a precaution. The ledger retains accepted text, so use synthetic
data only. Treat all returned text as untrusted. Source IDs and model labels
are self-reported. Errors expose a fixed error string, with 400 for invalid
input, 401/403 for authorization, 409 for conflicts or limits, 503 for storage
failures. On an uncertain response reconcile by request_key.

## Worker calls

The MCP facade should forward the exact worker tool name and arguments to
`POST W/calls`. The legacy `/calls/echo` route accepts echo only. Each call
requires a separate operator decision. An operator can approve or deny the
proposal. Any edit requires a new proposal and request key.

| Tool | Arguments | Effect |
| --- | --- | --- |
| `lease_status` | `{"host":"lab.invalid"}` | Reads the stateful guard's mutation lease for the intent's exact canonical host in this task. No wildcard, CIDR, omitted host or task-wide listing. |
| `knowledge_lookup` | `{"source":"cwe","query":"CWE-20","limit":1}` | Searches the embedded reference pack. Source must be `cwe`, `wstg` or `attack`. Query must be nonblank with no surrounding whitespace. Optional integer limit is 1–5, default 5. |
| `echo` | `{"message":"fixture"}` | Returns non-sensitive fixture text in memory. |
| `http_get` | `{"url":"http://lab.invalid/path"}` | Sends one GET for the current intent's exact host and returns a verified recorder receipt. Requires capture, a healthy required sandbox, a single approved egress root and operator approval. |

Seven unedited ARTEX worker reads are eligible when their built-in rows are
enabled and bound to `worker`: `list_findings`, `list_assets`,
`search_all_worker_traces`, `get_worker_trace`, `node_detail`, `task_brief`
(empty `{}` arguments) and `get_intent_context`. The broker binds them to the
task's exploration and the current external intent. Four worker writes are
eligible under the same binding: `record_fact`, `report_finding`,
`record_coverage` (only when coverage is enabled for the task), and a narrowed
`insert_assets`. The latter accepts only `root_domain` with `type` and
`domain`, or `ip` with `type` and `ip`, for the exact canonical apex domain or
IP named by the intent. It accepts at most eight items, validates the entire
batch before writing, and exposes no `auth`, `params`, other credential fields,
app, service, endpoint, subdomain or DNS record fields. For subdomain, CIDR or
URL intents it is absent from the catalog. This external binding does not
configure automatic DNS or HTTP enrichment. The stock handler still applies
asset intercept rules, task association and mapped intent provenance. The live
catalog gives the exact input schema and the broker revalidates it at start.
Every call needs its own operator approval, including in-process reads and
writes. `report_finding` requires the current intent's `graph_node_id` as
`intent_id`; the external broker's ledger `intent_id` is a separate value.
Native writes reject noncanonical field names, foreign intent IDs, asset IDs
outside this task and intent target, and coverage surfaces outside the exact
target. A relative coverage surface is a harness claim, not verified network
coverage. A native write that reports an error after execution is marked
`unknown` because a batch may have committed partially; reconcile its graph
and activity before considering a new call.

Discovery and admission require a live task, lease, worker and sandbox.
The optional `sandbox_exec` primitive runs one reviewed command profile in
the task worker through `artex-runner`; it has no panel-host fallback. Set
`ARTEX_EXTERNAL_SANDBOX_EXEC_PROFILES=fixture_printf` in the operator's
environment to expose the first profile. Its closed input is
`{"profile":"fixture_printf","args":["text"],"timeout_ms":1000}`:
the runner receives `/usr/bin/printf`, fixed format `%s`, and one validated
UTF-8 data argument of at most 256 bytes. No command string, executable path,
shell, interpreter, user environment or interactive session is accepted.
The profile appears only for a task with one current explicit `exact_domain`
allow root equal to the intent target. It is an offline proof of the command
approval circuit, not a network scanner; ARTEX's current domain egress policy
also permits subdomains of its root. Adding a real scanner requires a separate
argument and destination validator. Every proposed call needs a separate
operator decision, and enabling intercept rules for `sandbox_exec` hides the
profile until their additional model or human decisions have a nonblocking
external contract. The broker serializes this profile against other task MCP,
HTTP and sandbox calls across workers. A runner error, timeout, truncated or
mismatched output becomes `unknown` and cannot be retried automatically;
only a complete exit receipt can be `succeeded` or `failed`.

`http_get` is an atomic read primitive, not the platform's legacy `WebFetch`.
It accepts only a canonical absolute HTTP(S) URL with the current intent's
exact host. It refuses redirects, URL or method rewrites, proxy bypass,
responses without a verifiable `Content-Length`, and responses over 4 KiB.
The recording proxy must retain a complete request and
response attributable to this task and call. The broker compares its body,
status, method and URL with the client response before returning evidence.
Transport loss, incomplete bodies and missing or mismatched recorder entries
become durable `unknown` receipts without automatic retry. The primitive is
available only with one approved task egress root equal to the intent target;
multi-root tasks need isolated per-intent transport before it can be exposed.
Task-scoped stdio MCP tools are eligible only when their server is enabled and
explicitly visible to the worker, their exact `mcp__server__tool` name is in
the comma-separated operator setting `ARTEX_EXTERNAL_MCP_TOOLS`, and no visible
skill gates that server. The task sandbox must have exactly one approved egress
root, equal to the intent target. The broker rechecks that condition before
dispatch and on every runner request. Multi-root tasks have no generic MCP
catalog until their MCP processes and proxy are isolated by intent. The proxy
still treats a domain root as a suffix grant, including its subdomains.
An empty setting exposes none. HTTP MCP servers run
from the panel host and are not available through this bridge. Each MCP call
still requires exact operator approval; a server binding alone does not approve
its catalog. Composite tools that launch their own internal steps do not give
ARTEX per-step receipts, so review them before adding their names.
This allowlist is global administrator configuration. Per-task and per-worker
MCP selection and external skill unlock are not implemented yet.
The 16 KiB request limit also excludes large inline file and binary inputs;
an artifact-handle or upload contract is needed before enabling those tools.
The live worker catalog admits up to 64 tools and 256 KiB of encoded entries,
with an 8 KiB limit per entry. The response reports `truncated`,
`omitted_count` and up to 16 `omitted_names` when eligible entries exceed
those bounds. Omitted tools cannot be submitted; reduce the operator allowlist
or use smaller schemas before relying on them.
Tools whose JSON Schema uses constraints the broker cannot verify are also
omitted. The broker checks required fields, unknown fields when
`additionalProperties=false`, enums, supported bounds and nested shapes at
submission and dispatch. It never treats Norma's permissive input validator
as sufficient authorization for a third-party MCP call.
The native tools require unedited, enabled, non-deferred system built-ins
bound to the worker role. The host excludes intercept bindings that could
require a model judge. The server rechecks the binding at execution and locks
the matching database row through the start commit. A required sandbox must
be healthy and scoped even for these in-process calls.

The broker gives Norma one approved tool-use block, one guarded tool and
one turn. The synchronous callback returns the supplied block without a
model provider. Worker hooks, schema validation, permissions and the live
lease gate must all pass before the broker commits `running`. There is no
background task manager, default tool set or internal inference.

## Durability and limits

PostgreSQL serializes transitions on the task row. A bounded JSONB ledger and
its activity projections commit together. No live hook runs under that lock.
One controller can hold two workers on distinct open intents and reasoning
sessions. Each worker accepts one pending, checking or running call at a time.
Calls on different workers can run concurrently after individual approvals.
Reopening the same intent, session and model returns its existing worker.
Closing an idle worker releases its slot even while the other worker is busy.
State reports `worker_limit`, `workers_remaining` and `reconciliation_required`.
Use the worker IDs on open intents to identify assignments. Closed intents
retain their IDs for history. A pause preserves assignments and suspends new
admissions. A task row update, including pause and resume between broker
checks, expires proposals that have yet to start.

The task has 128 lifetime calls, 128 intents, 128 instructions and 128
credential issuances. A task-wide request key is immutable.
A matching replay returns the existing receipt. Changing the arguments or
context returns a conflict.

A call starts pending_approval for five minutes. Approval moves it to checking
for up to 15 seconds. Runner readiness, egress configuration and worker hooks
must pass. Target-bearing messages are refused before DNS resolution. Changed
hook input is refused. The broker rechecks the lease, task, scope, context and
proposal before committing running. The ledger pins the tool, argument values,
target, lease epoch and operator. Older pending calls without a pinned grant
expire. The running commit waits for in-flight block-rule edits and evaluates
the current task and global rules under that lock. A block committed later
applies to subsequent starts; `http_get` performs a per-request sandbox check
and recorder verification. A successful receipt includes result (message, untrusted, sha256) and
evidence_id, a content digest local to the ledger. Worker result messages
preserve Norma's untrusted text frame. Errors, results over 16 KiB or
credential-pattern matches return a fixed `failed` receipt. This conservative
filter can withhold ordinary taxonomy prose. Controller `GET /state` returns
at most eight intents and eight calls per page, with totals and
`next_intent_cursor` / `next_call_cursor`. Supply those cursors and optional
`limit` (1–8) to continue. Large pages set `results_omitted` and retain
evidence IDs. Read individual results with `GET W/calls/status`.

Failure to establish permission denies or expires the call. The broker tries
to mark a lost receipt unknown immediately. After a crash, a running call
missing its receipt for ten seconds or losing authorization becomes unknown
on the next authorized access. An unknown effect expires pending and checking
calls task-wide and blocks new worker assignments and submissions, including
after rotation. A worker already running under a valid grant can still record
its receipt. There is no restart dispatch, automatic retry or reconciliation
endpoint. Human reconciliation is required.

The broker uses the task activity table for panel history. Creating an
external intent also creates a linked exploration intent node in the same
PostgreSQL transaction. Its mapped graph ID gives native writes a durable
owner and connects their facts, findings, coverage and activity to the visual
graph. A child intent's `source_id` links from its prior mapped intent; a root
intent links from the exploration origin. The worker open/close transitions
update the graph node's state. The broker does not publish SSE, export its
ledger in archives, implement task creation or task lifecycle control, or run
general sandbox commands beyond the opt-in offline fixture. PostgreSQL tests for graph mapping, native writes
and HTTP GET use
an isolated synthetic database.

Other native worker tools remain unavailable in external mode. The full
`insert_assets` schema can carry credential fields in broker argument and
receipt storage and can create other host assets as side effects; only the
subset above is exposed. The credential tools can expose stored secrets there
too. Scan and Android ingest
tools accept filesystem paths and need a bounded artifact contract. Ghidra
jobs and reads need task-bound sidecar and artifact isolation. `network_access`
changes task-wide egress grants and `wait_for_lease` exceeds the broker's
short synchronous call window. Platform Bash, file tools, legacy WebFetch and
custom HTTP/script tools remain blocked pending their own per-request sandbox
gates and durable transport receipts. `http_get` supplies one GET only; it
does not implement WebFetch's broader behavior or execute BugHunter scanners.
The 25 BugHunter MCP entry points include plan-only recon and hunt tools;
catalog presence does not mean functional scanner parity. Agentic-recon
composite tools can hide nested calls, so they must be split or instrumented
before the harness can approve every tool invocation.
