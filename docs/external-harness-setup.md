# Connect an external MCP harness

ARTEX can keep scope, execution state, approvals and evidence while an MCP
client supplies the model and chooses every worker tool call. Codex and Claude
Code use the same ARTEX MCP contract. The client must remain active to poll
panel instructions; an idle client is never awakened by the server.

## Prepare ARTEX

1. Start ARTEX with a healthy **required** sandbox. Follow the
   [installation guide](../INSTALL.md#option-2-docker-compose-manual) and the
   container-runtime policy for your host. The Compose stack starts
   PostgreSQL, the ARTEX API and web panel, and the sandbox runner. On hosts
   using Colima, follow the host's on-demand procedure before Compose. The MCP
   server connects to that instance; it cannot start ARTEX, Compose, Colima or
   PostgreSQL.
2. Build the MCP adapter from this checkout:

   ```sh
   go build -o ./bin/artex-mcp-server ./cmd/artex-mcp-server
   ```

3. In the ARTEX panel, create a task with **External harness** control, an
   explicit exact domain or IP allow scope, target gate on and Turbo off.
   On its Sessions tab, issue a task credential. Copy it once to the MCP
   client's secret environment. ARTEX stores only its digest. Revoking or
   rotating it closes the old controller context.

The adapter reads `ARTEX_URL` and `ARTEX_EXTERNAL_TOKEN` from its process
environment. Set `ARTEX_URL` to the already running ARTEX instance. Use HTTPS
outside loopback. Inject the one-time token through the client's secret
settings or a local secret manager. Keep it out of prompts, command arguments,
shell history and repository files. The token is limited to its task and cannot
approve its own tool calls.

## Register the stdio adapter

The installed CLI versions observed on 18 December 2026 accept these commands.
Replace the path with the absolute path to the binary built above:

```sh
codex mcp add artex-external -- /absolute/path/to/artex-mcp-server
claude mcp add --scope user artex-external -- /absolute/path/to/artex-mcp-server
```

Run the selected harness with `ARTEX_URL` and `ARTEX_EXTERNAL_TOKEN` available
to its MCP subprocess. Registration alone does not establish a connection or
prove model access. For an ephemeral CLI session, use the client's supported
environment injection; for a desktop client, verify how that client supplies
secrets to local MCP subprocesses.

For the synthetic smoke on `codex-cli 0.177.3`, the following flags connected
the model to the stdio adapter without editing global Codex configuration.
Supply `ARTEX_URL` and `ARTEX_EXTERNAL_TOKEN` to the parent process through a
secret environment, never as `-c` values:

```sh
codex --no-daemon exec --ephemeral --ignore-user-config \
  --sandbox read-only -m gpt-6-sol \
  -c 'approval_policy="never"' \
  -c 'mcp_servers.artex.command="/absolute/path/to/artex-mcp-server"' \
  -c 'mcp_servers.artex.env_vars=["ARTEX_URL","ARTEX_EXTERNAL_TOKEN"]' \
  -c 'mcp_servers.artex.tools.artex_external_controller_attach.approval_mode="approve"' \
  -c 'mcp_servers.artex.tools.artex_external_intent_create.approval_mode="approve"' \
  -c 'mcp_servers.artex.tools.artex_external_worker_open.approval_mode="approve"' \
  -c 'mcp_servers.artex.tools.artex_external_call_submit.approval_mode="approve"' \
  -c 'mcp_servers.artex.required=true' \
  'Use the artex MCP tools to inspect the worker catalog and submit one approved call.'
```

Codex filters inherited variables for stdio MCP servers; `env_vars` forwards
only the two named values. This noninteractive example explicitly allows the
controller, intent and worker setup calls, then permits the harness to submit
a proposal through MCP. ARTEX still requires a separate operator decision
before executing that proposal. Without those setup approvals, Codex CLI
0.177.3 refused `controller_attach` before it reached ARTEX in a first-run
synthetic evaluation. Grant other lifecycle operations only when the session
needs them. The [E2E smoke](../server/external_stdio_e2e_test.go)
verified `worker_tools`, `call_submit`, `call_status` and an `echo` receipt on
this CLI version; the model ID was requested by `-m`, not attested by the JSONL
trace. Other versions and clients need their own check.

An operator can also set `ARTEX_EXTERNAL_MODE=1` and a live password-session
`ARTEX_TOKEN` for task creation directly from the harness. That bootstrap mode
has broader create authority and keeps the issued task tokens only in the
adapter process. See [the MCP adapter contract](../cmd/artex-mcp-server/README.md).

## Drive the workers

1. Call `artex_external_preflight`. It reads public `/api/health`,
   `/api/ready` and the web root without a token. It returns normalized API,
   PostgreSQL and `panel_http` states, `api_http_status` and
   `ready_http_status` (null when no response was observed), `panel_url`,
   `panel_verified=false`, repair and resume steps. A reported HTTP code is
   from the configured URL; an unexpected response does not establish that
   ARTEX itself produced it. `panel_http=html_served` only proves
   that HTML is served, not that the dashboard works in a browser. If the API
   is unavailable, explain which stack components need repair and ask the
   operator whether to activate them before changing the host. Then follow
   the host's documented procedure and repeat preflight. If PostgreSQL is
   unavailable, repair it before proceeding.
   An unknown state requires inspection; do not infer readiness from an HTTP
   health response. The configured panel URL is a location to open, not proof
   that the web UI or sandbox runner works. If panel HTML is unavailable,
   repair the frontend before relying on its approval flow.
2. Once the API is healthy, PostgreSQL ready and panel HTML served, call
   `artex_external_controller_attach` with the task ID, harness name and a
   stable reasoning `session_id`. Record `controller_id` and `lease_epoch`.
   Show the user the exact task link in `adapter.panel_url` from this receipt.
   It is available before any worker tool call. The operator can open the
   panel to follow Sessions, Graph, Broadcast and approvals while the harness
   continues.
3. Read `artex_external_task_state`, create an intent and open its worker with
   that same reasoning session ID. Read `artex_external_worker_tools` for the
   worker's current names and input schemas. State returns at most eight
   intents and calls per page; follow its two `next_*_cursor` fields.
4. Choose one tool and its complete arguments in the harness. Submit it with
   a unique `request_key`. A submission receipt is an accepted proposal, not
   evidence of execution. An operator decides pending approvals in the panel.
   Read `artex_external_call_status` by call ID or request key until a terminal
   state. On a transport timeout, query the key before considering any retry.
   A second reasoning session can open a second worker on another intent.
   Each worker's calls are serial; the two workers can have separate calls in
   flight. An `unknown` effect blocks new calls for the whole task.
5. Read `artex_external_activity` or `artex_external_visual_state` for one
   event page, cursor and event-to-handle diagram. This is not the exploration
   graph or an artifact listing. The latter repeats the task panel link. Poll and
   acknowledge panel instructions from an **active** harness loop.

Preflight does not probe the runner, the panel's frontend, task authorization
or the external model. A successful attach establishes its lease; opening a
worker and reading its live catalog is the first scoped runner check. If it
fails, stop and inspect the sandbox and task state before submitting calls.

The external task never starts ARTEX's internal planner or worker LLM loop.
The harness's own native tools remain outside ARTEX's broker and audit trail;
use the ARTEX MCP tools for target actions. Model names sent in controller
metadata are self-reported. A successful model inference in the selected
harness is needed to establish that model access actually works.
