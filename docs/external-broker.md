# External broker slice

For harness registration and an operator walkthrough, see
[Connect an external MCP harness](external-harness-setup.md).

This is the internal HTTP adapter for the MCP facade and operator panel. Apply
the task-mode change (migration 0042, external admission and engine suppression)
before 0043. The latter deliberately fails without the control_mode column.
Use a provisioned external task with a required, healthy sandbox, target gate
on, Turbo off and explicit task allow rules. Company-only grants are unsupported.
Use a simple exact_domain fixture such as lab.invalid. The catalog includes
two local worker reads and a synthetic echo. No command, target connection,
skill, custom tool, inference provider or generic tool resolver is exposed.

## Operator

Under `/api/tasks/{task_id}/external`, use an authenticated password session.
A controller credential has no access to these routes.

| Method and suffix | Request | Result |
| --- | --- | --- |
| POST /credentials | {} | token, expires_at. Rotates the previous token and closes its contexts |
| DELETE /credentials | empty | revoked |
| POST /instructions | text | instruction_id, cursor, text, acked |
| GET /state | empty | controller, controller_id, lease_epoch, lease_valid, expires_at, active, scope, limits, intents with worker IDs, calls and instructions |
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

Discovery and admission require a live task, lease, worker and sandbox.
The two reads require unedited, enabled, non-deferred system built-ins bound
to the worker role. The host excludes intercept bindings that could require a
model judge. The server rechecks the binding at execution and locks the
matching database row through the start commit. A required sandbox must be
healthy and scoped even for these in-process reads.

The broker gives Norma one approved tool-use block, one guarded tool and
one turn. The synchronous callback returns the supplied block without a
model provider. Worker hooks, schema validation, permissions and the live
lease gate must all pass before the broker commits `running`. There is no
background task manager, default tool set or internal inference.

## WebFetch safety review

**Disabled.** The catalog, submission validator and worker resolver still
exclude WebFetch. No external worker has an approved URL. The following
constraints are defensive checks, exercised with synthetic inputs.

* The proposed input has a single required `url` string of at most 1,024
  bytes. GET is fixed. No method, headers, body, userinfo, fragment, SDK
  extraction option or other field is accepted. An explicit path is required.
* `intercept.ExternalRequestLimit` compares the canonical intent host and
  exact serialized URL before sandbox DNS. One decision covers one request.
  All redirects, including same-host hops, are refused. The recorder's
  upstream dial must match the host and port before normal egress and DNS
  pinning. The external constraint grants no permission.
* An ordinary capture pin is mutable. Both rules and tamper hooks can edit
  a request in `traffic/rewrite_flow.go`. The recorder rejects external
  requests without an existing immutable, TLS-verifying pin with failure
  reporting. It checks the GET and URL at the recorder and keeps that
  route across the rewrite phase. Ordinary flows retain their rules.

Two gaps prevent release.

1. `agent/worker.go` adds the SDK tool outside the managed domain catalog
   in `agent/toolcatalog.go`. There is no seeded WebFetch worker binding for
   `store.go` to lock. A separate, default-off external binding needs its
   own reviewed schema and admission and start locks. An absent or changed
   row must veto execution. The SDK's interactive permission request also
   cannot be treated as implicit approval.
2. Norma v0.4.14 discards body read errors in `tool/webfetch.go`.
   `TestWebFetchIncompleteBodyLooksSuccessful` observes a 20-byte declared
   body ending after seven bytes and a successful text result. The plain
   HTTP pin leg in `traffic/capture.go` can also synthesize a 502 on an
   upstream error. One text block cannot establish a complete origin receipt.
   A reviewed transport change must carry origin versus proxy status, body
   completion or intentional truncation, and capture attribution independently
   of rendered text. A missing or inconsistent receipt must leave the call
   unknown. Keep the 16 KiB broker ceiling and withhold partial diagnostics.

The in-memory checks cover vetoes, pin registration and recorder callbacks
separately. On a host permitting loopback listeners, run the following
additional checks. They cover the mutable-pin refusal, the existing sandbox
and recorder paths, and origin failure handling. They do not demonstrate
an end-to-end external GET.

```sh
go test -count=1 ./agent -run '^(TestExternalWebFetchRefusesMutableRecorder|TestSandboxWebFetchThroughRecordingProxy|TestSandboxWebFetchRecordingFailureNeverRetriesDirectly|TestWebFetchRecordingProxyAttributesTaskID)$'
go test -count=1 ./traffic -run '^(TestPinnedFingerprintBypassesRecorderRewrites|TestPinnedFingerprintMidBodyFailureIsNotRecorded|TestPinnedHTTPSFingerprintIsRecorded)$'
```

## Durability and limits

PostgreSQL serializes transitions on the task row. A bounded JSONB ledger and
its activity projections commit together. No live hook runs under that lock.
The task has one serial worker slot, 128 lifetime calls, 128 intents, 128
instructions and 128 credential issuances. A task-wide request key is immutable.
A matching replay returns the existing receipt. Changing the arguments or
context returns a conflict.

A call starts pending_approval for five minutes. Approval moves it to checking
for up to 15 seconds. Runner readiness, egress configuration and worker hooks
must pass. Target-bearing messages are refused before DNS resolution. Changed
hook input is refused. The broker rechecks the lease, task, scope, context and
proposal before committing running. The ledger pins the tool, argument values,
target, lease epoch and operator. Older pending calls without a pinned grant
expire. A successful receipt includes result (message, untrusted, sha256) and
evidence_id, a content digest local to the ledger. Worker result messages
preserve Norma's untrusted text frame. Local read errors, results over 16 KiB or
credential-pattern matches return a fixed `failed` receipt. This conservative
filter can withhold ordinary taxonomy prose. Large controller state responses
set `results_omitted` and retain evidence IDs. Read individual results with
`GET W/calls/status`.

Failure to establish permission denies or expires the call. An uncertain
start or result commit, cancellation, panic or malformed receipt triggers a
bounded attempt to mark the exact running call unknown. A committed receipt
is preserved. If the process dies or storage is unavailable, a running call
missing its receipt after ten seconds or losing authorization becomes
unknown on the next authorized access. No restart dispatch or automatic retry
exists. Unknown blocks further submissions, including after rotation. There
is no reconciliation endpoint yet.

The broker uses the task activity table for panel history. It does not publish
SSE, create exploration nodes, export the ledger in archives, implement task
creation or task lifecycle control, or run a sandbox command. Offline tests
exercise both built-ins through HTTP and Norma using fake storage and a
runner that rejects execution. TestBrokerPostgresReplay additionally
requires a configured isolated test PostgreSQL database and migrations
0042 and 0043.
