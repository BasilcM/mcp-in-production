"""Checks against the running local cluster (deploy/run_local_cluster.sh).

1. Auth matrix: missing / wrong-audience / expired / alg=none / tampered tokens.
2. Scope enforcement: a read-only token cannot write.
3. Stateless confirmation: step 1 on replica 1, step 2 on replica 2.
Writes results/cluster_checks.json.
"""
import base64, json, sys, time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from opsdesk.auth import mint

PUB = "http://localhost:8080/mcp"
ISS = "https://auth.example.com"
PRIV = Path("keys/dev_private.pem").read_text()
META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}}


def call(url, token, name, args):
    h = {"accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
         "Mcp-Method": "tools/call", "Mcp-Name": name}
    if token:
        h["authorization"] = f"Bearer {token}"
    r = httpx.post(url, headers=h, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                         "params": {"name": name, "arguments": args, "_meta": META}})
    res = r.json().get("result", {}) if r.status_code == 200 else {}
    return r.status_code, res


def tok(**kw):
    base = dict(sub="asha@example.com", scopes=["tickets:read"], issuer=ISS, audience=PUB)
    base.update(kw)
    return mint(PRIV, **base)


def none_alg():
    h = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    p = base64.urlsafe_b64encode(json.dumps({"sub": "eve", "scope": "tickets:admin", "iss": ISS, "aud": PUB,
                                             "exp": int(time.time()) + 600}).encode()).rstrip(b"=").decode()
    return f"{h}.{p}."


def main():
    q = {"query": "latency", "limit": 1}
    good = tok()
    tampered = good[:-4] + ("AAAA" if not good.endswith("AAAA") else "BBBB")
    auth = {
        "valid_token": call(PUB, good, "search_tickets", q)[0],
        "no_token": call(PUB, None, "search_tickets", q)[0],
        "wrong_audience": call(PUB, tok(audience="http://other-server/mcp"), "search_tickets", q)[0],
        "expired": call(PUB, tok(ttl_s=-120), "search_tickets", q)[0],
        "alg_none": call(PUB, none_alg(), "search_tickets", q)[0],
        "tampered_signature": call(PUB, tampered, "search_tickets", q)[0],
        "missing_base_scope": call(PUB, tok(scopes=["tickets:write"]), "search_tickets", q)[0],
    }
    _, res = call(PUB, good, "add_comment", {"ticket_id": 3, "body": "hi"})
    scope = {"read_only_token_add_comment_is_error": res.get("isError"),
             "message": res.get("content", [{}])[0].get("text", "")}

    admin = tok(scopes=["tickets:read", "tickets:admin"])
    _, found = call(PUB, admin, "search_tickets", {"query": "on", "status": "open", "limit": 2})
    a_id, b_id = [x["id"] for x in found["structuredContent"]["tickets"]]
    args = {"ticket_id": a_id, "reason": "duplicate of #4"}
    _, r1 = call("http://localhost:8081/mcp", admin, "close_ticket", args)
    t = r1["structuredContent"]["confirm_token"]
    _, r2 = call("http://localhost:8082/mcp", admin, "close_ticket", {**args, "confirm_token": t})
    _, r3 = call("http://localhost:8082/mcp", admin, "close_ticket",
                 {"ticket_id": b_id, "reason": "duplicate of #4", "confirm_token": t})
    confirm = {"step1_replica1": r1["structuredContent"]["status"],
               "step2_replica2": r2.get("structuredContent", {}).get("status"),
               "token_reused_for_other_ticket_is_error": r3.get("isError")}

    out = {"auth_http_status": auth, "scope": scope, "stateless_confirmation": confirm}
    Path("results/cluster_checks.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
