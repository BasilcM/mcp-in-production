"""Closed-loop load test against the remote server: each virtual user has its own
token and sends tools/call requests back to back. Prints throughput and latency."""
import argparse, asyncio, json, statistics, sys, time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from opsdesk.auth import mint

META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}}


def body(i, name, args):
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call",
            "params": {"name": name, "arguments": args, "_meta": META}}


async def user(client, url, token, deadline, lat, errs, n):
    h = {"authorization": f"Bearer {token}", "accept": "application/json, text/event-stream",
         "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "search_tickets"}
    i = 0
    while time.perf_counter() < deadline:
        i += 1
        t0 = time.perf_counter()
        try:
            r = await client.post(url, json=body(i, "search_tickets", {"query": "latency", "limit": 5}),
                                  headers=h)
            ok = r.status_code == 200 and not r.json().get("result", {}).get("isError")
            code = r.status_code
        except httpx.HTTPError as e:  # connection dropped mid-response
            ok, code = False, type(e).__name__
        lat.append((time.perf_counter() - t0) * 1000)
        if not ok:
            errs.append(code)
        n[0] += 1


async def run(url, users, seconds, audience):
    priv = Path("keys/dev_private.pem").read_text()
    toks = [mint(priv, sub=f"user{u}", scopes=["tickets:read"], issuer="https://auth.example.com",
                 audience=audience) for u in range(users)]
    lat, errs, n = [], [], [0]
    limits = httpx.Limits(max_connections=users, max_keepalive_connections=users)
    async with httpx.AsyncClient(limits=limits, timeout=30) as c:
        await asyncio.gather(*[user(c, url, toks[0], time.perf_counter() + 1, [], [], [0])])  # warm-up
        t0 = time.perf_counter()
        deadline = t0 + seconds
        await asyncio.gather(*[user(c, url, t, deadline, lat, errs, n) for t in toks])
        dt = time.perf_counter() - t0
    q = statistics.quantiles(lat, n=100)
    return {"users": users, "requests": n[0], "rps": round(n[0] / dt, 1), "p50_ms": round(q[49], 1),
            "p95_ms": round(q[94], 1), "errors": len(errs),
            "error_kinds": {str(k): errs.count(k) for k in set(errs)}}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8080/mcp")
    ap.add_argument("--audience", default="http://localhost:8080/mcp")
    ap.add_argument("--users", type=int, default=16)
    ap.add_argument("--seconds", type=float, default=10)
    a = ap.parse_args()
    print(json.dumps(asyncio.run(run(a.url, a.users, a.seconds, a.audience))))
