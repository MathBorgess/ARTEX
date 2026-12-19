# ARTEX agent instructions

## Agent skills

### Issue tracker

Specs and implementation tasks live in this fork's GitHub Issues. See `docs/agents/issue-tracker.md`.

### Triage labels

Use the canonical issue triage labels. See `docs/agents/triage-labels.md`.

### Domain docs

Use the single-context domain documentation layout. See `docs/agents/domain.md`.

## External MCP assessment readiness

Before attaching a harness to an ARTEX task or running application security tests, check the actual deployment and report each observed state separately:

1. Call `artex_external_preflight` for the configured `ARTEX_URL`. Check the API response through `/api/health`, PostgreSQL through `/api/ready`, and the panel's HTTP response. A public health response alone does not prove service identity, and HTML does not prove the dashboard works in a browser. If the MCP is unavailable, use read-only requests to those public endpoints; do not infer readiness from a process name or a prior report.
2. For a deployment on this Mac that uses Colima, read `colima status`, `colima list`, the Docker context and the relevant Compose service health using `docker --context colima`. Check PostgreSQL with `/api/ready` or the Compose `postgres` healthcheck; avoid exposing database credentials. For a remote or non-Colima deployment, mark Colima as not applicable instead of treating it as a failed dependency. Follow the installed MathAI agent configuration's `docs/colima-on-demand.md` for any Colima lifecycle action.
3. Even when API, PostgreSQL and panel HTTP respond, confirm the sandbox runner and worker catalog before a worker tool call. Show the operator the configured panel URL and, after attach, the task-specific URL; explain that Sessions, Graph and Broadcast can be viewed there. See `docs/external-harness-setup.md` and `INSTALL.md` for the startup and verification steps.

If a required component is stopped, unhealthy or unverified, pause the test. Tell Matheus what was observed, give the relevant startup or repair steps, and ask whether he wants you to activate the required local services. Wait for his answer before starting ARTEX, Colima, Compose or PostgreSQL. After an authorized activation, repeat the readiness checks, then attach and continue the task. Do not claim that the MCP preflight starts services or proves dashboard or runner readiness.
