# mcp-in-production

The code for the three-part series **"MCP in Production"**. It contains a Model Context Protocol server you could actually hand to an AI agent: typed tools, a least-privilege permission model, two-step confirmation for destructive actions, an audit log, OAuth bearer tokens, and a stateless HTTP deployment that runs behind a plain load balancer.

The code targets the **MCP 2026-07-28** specification (stateless core) using the official Python SDK (`mcp==2.3.0`).

| Part | Topic | Code |
|---|---|---|
| 1 | What MCP is, how it works, your first server | `examples/hello_server.py` |
| 2 | Designing and securing tools | `opsdesk/server.py`, `opsdesk/security.py`, `examples/naive_server.py`, `scripts/attack_demo.py`, `scripts/pin_tools.py` |
| 3 | Remote, authenticated, horizontally scaled | `opsdesk/http.py`, `opsdesk/auth.py`, `deploy/`, `scripts/cluster_checks.py`, `scripts/failover.sh`, `scripts/loadtest.py` |

## The server: OpsDesk

OpsDesk puts an MCP server in front of an on-call ticket queue (SQLite, seeded with 41 tickets; one of them carries a prompt-injection payload).

| Capability | Kind | Scope | Notes |
|---|---|---|---|
| `search_tickets` | tool | `tickets:read` | read-only; enums and length limits in the schema |
| `get_ticket` | tool | `tickets:read` | ticket bodies are returned fenced as untrusted content and flagged when they look like injection |
| `add_comment` | tool | `tickets:write` | written as the authenticated caller |
| `close_ticket` | tool | `tickets:admin` | destructive: needs a two-step confirmation, using a stateless HMAC token bound to the arguments and the caller |
| `opsdesk://services` | resource | | open-ticket counts |
| `runbook://{name}` | resource template | | names are allow-listed, so path traversal is rejected |
| `triage` | prompt | | a reusable triage workflow |

## Run it

```bash
pip install -r requirements.txt
python -m pytest -q                      # 17 tests

# local, over stdio (point Claude Desktop, Claude Code or any MCP client at this)
python -m opsdesk.server

# remote: 2 replicas + nginx round-robin on :8080
bash scripts/dev_keys.sh
OPSDESK_SECRET=$(openssl rand -hex 32) bash deploy/run_local_cluster.sh
python scripts/cluster_checks.py
```

Client config for local use:

```json
{ "mcpServers": { "opsdesk": { "command": "python", "args": ["-m", "opsdesk.server"], "cwd": "/path/to/mcp-in-production" } } }
```

## Results (from `results/`)

**Same malicious ticket, same instruction-following "model", two servers** (`attack_demo.py`):

| | naive `run_sql` server | OpsDesk |
|---|---|---|
| open P1 tickets before / after | 6 / **0** | 6 / 6 |
| injection noticed | no | flagged in the tool result |
| destructive calls attempted / denied | 1 / 0 | 24 / 24 (all audited) |

**Auth matrix** (`cluster_checks.py`): a valid token gets 200. A missing, wrong-audience, expired, `alg=none` or tampered token gets 401. A token without the base scope gets 403. A read-only token calling `add_comment` gets a tool error.

**Stateless confirmation:** step 1 runs on replica 1 and step 2 on replica 2, and the ticket closes. The same token is refused for a different ticket.

**Failover** (`failover.sh`): replica 2 was killed with SIGKILL mid-run. 1 request failed (the one in flight) out of 7,569, and no sessions needed rebuilding. Throughput through nginx was about 860 req/s at p50 14 ms; this was a 2-core sandbox shared by the load generator, nginx and both replicas, so treat the numbers as relative.

## What this repo is not

- **Not an authorization server.** In production, use Okta, Entra ID, Auth0, Keycloak or Cognito to issue tokens. `opsdesk/auth.py:mint` exists only for tests.
- **Rate limiting is per replica and in-process.** Behind several replicas, move it to Redis or the gateway.
- **SQLite is a demo store.** Point the replicas at Postgres in production.

MIT licensed.
