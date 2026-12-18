# BugHunter tools in an external ARTEX task

ARTEX provides 25 task-scoped BugHunter-compatible MCP entry points under the
reserved server name `artex-bughunter`. The suffixes match the 25 entry points
in Agentic-Bug-Hunter's MCP server in `agentic-recon`. This adapter is ARTEX
code; it does not run the third-party BugHunter server, recon scripts, hunt
scanner or a model. All calls still enter through the external worker broker,
which applies the task's scope, approval, sandbox and receipt ledger. A harness
chooses the tool and arguments for every call.

The four original pipeline entry points now return **plans only**:
`bughunter_research`, `bughunter_recon`, `bughunter_hunt` and
`bughunter_hunt_class`. Their results say `plan_only=true` and
`network_effect=false`, then list individual MCP tool calls with arguments.
They do not claim that recon, hunting or validation happened. The broker can
expose `http_get` for one exact-scope HTTP(S) GET when capture, sandbox, egress
and operator approval requirements are met. A harness must submit each GET as
its own worker call; none of these four plans schedules a GET or replaces the
original scanners. Never add the original BugHunter composite server to the
external allowlist to fill that gap: it launches several hidden shell and
network steps.

## Capability map

| Entry point suffix | Behavior in ARTEX | Data |
| --- | --- | --- |
| `bughunter_research` | plan only, mode-specific atomic reads | none |
| `bughunter_scope_check` | exact intent-scope check | runner request |
| `bughunter_get_scope` | authoritative scope snapshot | runner request |
| `bughunter_recon` | plan only | none |
| `bughunter_attack_surface` | count recon artifacts and identify missing inputs | task workspace |
| `bughunter_subdomains` | read an existing subdomain list or return `not_run` | task workspace |
| `bughunter_endpoints` | read an existing URL list or return `not_run` | task workspace |
| `bughunter_parameters` | read an existing parameter list or return `not_run` | task workspace |
| `bughunter_hunt` | plan only | none |
| `bughunter_hunt_class` | plan only, carries class hint | none |
| `bughunter_list_findings` | list finding files | task workspace |
| `bughunter_get_finding` | read bounded finding preview and hash | task workspace |
| `bughunter_validate` | read stored validation; no test performed | task workspace |
| `bughunter_get_validation` | read stored validation | task workspace |
| `bughunter_generate_report` | list draft files; no report generated | task workspace |
| `bughunter_get_report` | list draft files | task workspace |
| `bughunter_get_evidence` | inspect local validation artifact; `STORED` requires a validated finding with a proof field or linked evidence ID | task workspace |
| `bughunter_memory_search` | search target's journal entries | task workspace |
| `bughunter_memory_get` | list target's journal entries | task workspace |
| `bughunter_memory_patterns` | filter target's patterns | task workspace |
| `bughunter_leads` | list target's leads | task workspace |
| `bughunter_next_lead` | select untouched lead by priority | task workspace |
| `bughunter_update_lead` | atomically write existing lead state; `reported` is only a local label | task workspace |
| `bughunter_program` | read cached program stats; no live fetch | task workspace |
| `bughunter_program_policy` | read cached program policy; no live fetch | task workspace |

Artifact-backed tools use `/workspace/bughunter/` inside the task's MCP container;
`bughunter_update_lead` persistently changes its lead ledger. ARTEX
mounts a different `/workspace` for each task. Recon files follow the
BugHunter layout under `recon/<target>/`: `subdomains/all.txt`,
`live/urls.txt` (falling back to `urls/all.txt`) and `params/all.txt`.
Findings use `findings/<target>/` and `validation.json`; report drafts use
`reports/<target>/`. The journal and patterns are
`memory/journal.jsonl` and `memory/patterns.jsonl`, with a required
`target` field per JSONL row. Leads use `memory/leads/<target>.jsonl`.
Cached public program files use `programs/<handle>/stats.json` and
`programs/<handle>/policy.md`. For IP/CIDR targets, the directory component
is `scope-` followed by the first 24 hexadecimal characters of the SHA-256
of the canonical target string; the tool still receives the original target.

No file from the personal `agentic-recon` checkout or its live scope is read.
The adapter bounds reads to 1 MiB and output to 14 KiB. It uses Go's `os.Root`
for task directory setup and pinned directory handles for artifact access.
The finding reader refuses paths outside the target's
finding directory. Stored content is untrusted and common credential patterns
are redacted; the external broker may reject a result when it still detects
sensitive text. The adapter's local artifact store is separate from ARTEX's
exploration database. To put a finding or fact in the ARTEX graph, use the
broker's native graph tools when available.

Missing recon lists return `not_run` and `artifact_present=false`, distinct
from a present empty list with `status=completed` and `total=0`. The attack
surface result carries presence per input file and is `not_run`, `partial` or
`completed` according to required inputs. Missing validation evidence and
report drafts return `insufficient_data`; a missing file is not treated as a
completed validation or generated report. `bughunter_get_validation` reports
the recorded `validation_status` separately from the read status.
`bughunter_get_evidence` returns `STORED` only when local `validation.json`
says `validated_finding` and includes a nonempty proof field or linked evidence
ID, with no contradictory gate or verifier result or rejection reason. This is a local
claim, with `observed_by_artex=false`; it is not proof that ARTEX replayed or
verified target traffic. A failed or empty validation remains `UNVERIFIED`.
The broker's outer `succeeded` receipt means the tool call returned a payload;
the payload's `status` and `validation_status` describe the domain result.
Artifact paths are opened one component at a time without following symlinks,
and multiply linked files are rejected, including the lead ledger and its lock.
A normal concurrent lead update uses a
task-local file lock and atomic rename. If the write commits but its final
receipt fails, the broker reports an uncertain outcome for reconciliation.

## Configure

Build an administrator-owned MCP runtime image containing the current
`artex-mcp-bridge` binary. The existing runtime target can be used:

```sh
docker build -f Dockerfile.mcp-rea --target runtime -t artex-mcp-runtime:local .
```

This build command is documentation; it was not run during the isolated host
tests. Use an immutable image digest for a deployed runner. In the runner's
`ARTEX_MCP_PROFILES_FILE`, add:

```json
{
  "artex-bughunter": {
    "image": "artex-mcp-runtime:local",
    "command": "/usr/local/bin/artex-mcp-bridge",
    "args": ["--builtin-bughunter"],
    "memory_mib": 512
  }
}
```

In ARTEX MCP management, register a **stdio** server with the exact name
`artex-bughunter`, enable it and make it visible to `worker`. Use the same
command and argument there; with sandbox required, the runner profile is
authoritative. A profile under this reserved name with a different command
or argument fails closed.

The external broker also requires an operator-owned exact-name allowlist.
Set `ARTEX_EXTERNAL_MCP_TOOLS` on the ARTEX server to the comma-separated
names below. This is a deliberate review step, not an automatic import:

```text
mcp__artex-bughunter__bughunter_research,mcp__artex-bughunter__bughunter_scope_check,mcp__artex-bughunter__bughunter_get_scope,mcp__artex-bughunter__bughunter_recon,mcp__artex-bughunter__bughunter_attack_surface,mcp__artex-bughunter__bughunter_subdomains,mcp__artex-bughunter__bughunter_endpoints,mcp__artex-bughunter__bughunter_parameters,mcp__artex-bughunter__bughunter_hunt,mcp__artex-bughunter__bughunter_hunt_class,mcp__artex-bughunter__bughunter_list_findings,mcp__artex-bughunter__bughunter_get_finding,mcp__artex-bughunter__bughunter_validate,mcp__artex-bughunter__bughunter_get_validation,mcp__artex-bughunter__bughunter_generate_report,mcp__artex-bughunter__bughunter_get_report,mcp__artex-bughunter__bughunter_get_evidence,mcp__artex-bughunter__bughunter_memory_search,mcp__artex-bughunter__bughunter_memory_get,mcp__artex-bughunter__bughunter_memory_patterns,mcp__artex-bughunter__bughunter_leads,mcp__artex-bughunter__bughunter_next_lead,mcp__artex-bughunter__bughunter_update_lead,mcp__artex-bughunter__bughunter_program,mcp__artex-bughunter__bughunter_program_policy
```

The broker currently restricts generic MCP tools to tasks with a single
approved scope root equal to the intent target. This temporary restriction
avoids changing a shared task proxy between different intent roots. It does
not turn a cached program lookup into an active public API fetch.

## Verification and remaining work

Unit tests exercise all 25 descriptors, plan-only behavior, authoritative
scope, task file isolation, finding path traversal, lead state update and
cached program reads without target traffic. A live Docker profile test and
a harness-model smoke test are still required after the image and server
configuration exist. The harness can compose single-request `http_get` calls
when the broker exposes that tool, then inspect their recorder receipts. Map
task-local BugHunter artifacts into ARTEX graph records where
the operator needs Graph and Broadcast views beyond the call ledger.
