# External broker slice

For harness registration and an operator walkthrough, see
[Connect an external MCP harness](external-harness-setup.md).

This is the internal HTTP adapter for the MCP facade and operator panel. Apply
the task-mode change (migration 0042, external admission and engine suppression)
before 0043. The latter deliberately fails without the control_mode column.
Use a provisioned external task with a required, healthy sandbox, target gate
on, Turbo off and explicit task allow rules. Company-only grants are unsupported.
Use a simple exact_domain fixture such as lab.invalid. The only operation is
an in-memory echo of non-sensitive fixture text. No command, network tool,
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
proposal before committing running. A successful receipt includes result
(message, untrusted, sha256) and evidence_id, a content digest local to the
ledger. Failure to establish permission denies or expires the call. A running
call missing its receipt after ten seconds or losing authorization becomes
unknown on the next authorized access. No restart dispatch or automatic retry
exists. Unknown blocks further submissions, including after rotation. There
is no reconciliation endpoint yet.

The broker uses the task activity table for panel history. It does not publish
SSE, create exploration nodes, export the ledger in archives, implement task
creation or task lifecycle control, or run a sandbox command. The fake tool
tests exercise HTTP and serialized state. TestBrokerPostgresReplay additionally
requires a configured isolated test PostgreSQL database and migration 0042.
