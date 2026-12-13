"""Remote OpsDesk: streamable HTTP, stateless, behind OAuth bearer tokens.

    OPSDESK_PUBLIC_KEY=keys/dev_public.pem OPSDESK_SECRET=... python -m opsdesk.http

Stateless mode means no MCP session lives in this process, so any request can be
served by any replica behind a plain round-robin load balancer (MCP 2026-07-28).
"""
from __future__ import annotations

import os
from pathlib import Path

import uvicorn
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse

from .auth import JWTVerifier
from .server import build_server

ISSUER = os.environ.get("OPSDESK_ISSUER", "https://auth.example.com")
PUBLIC_URL = os.environ.get("OPSDESK_PUBLIC_URL", "http://localhost:8080/mcp")


def create_app():
    state = Path(os.environ.get("OPSDESK_STATE", "/tmp/opsdesk"))
    state.mkdir(parents=True, exist_ok=True)
    pub = Path(os.environ.get("OPSDESK_PUBLIC_KEY", "keys/dev_public.pem")).read_text()
    secret = os.environ["OPSDESK_SECRET"].encode()      # shared by all replicas (confirm tokens)

    server = build_server(
        str(state / "tickets.db"),
        str(state / f"audit-{os.environ.get('OPSDESK_REPLICA', '0')}.jsonl"),
        secret=secret,
        local_scopes=frozenset(),                       # over HTTP, no token means no access
        rate_per_s=float(os.environ.get("OPSDESK_RATE_PER_S", "5")),
        burst=int(os.environ.get("OPSDESK_BURST", "20")),
        token_verifier=JWTVerifier(pub, ISSUER, PUBLIC_URL),
        auth=AuthSettings(
            issuer_url=ISSUER,
            resource_server_url=PUBLIC_URL,             # advertised in protected-resource metadata
            required_scopes=["tickets:read"],           # floor for touching the server at all
            validate_token_resource=True,               # refuse tokens minted for another server
        ),
    )

    @server.custom_route("/healthz", methods=["GET"])
    async def healthz(_: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "replica": os.environ.get("OPSDESK_REPLICA", "0")})

    hosts = os.environ.get("OPSDESK_ALLOWED_HOSTS", "localhost:*,127.0.0.1:*").split(",")
    return server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=[]),
        host="0.0.0.0",
    )


if __name__ == "__main__":
    uvicorn.run(create_app(), host=os.environ.get("HOST", "127.0.0.1"),
                port=int(os.environ.get("PORT", "8080")), log_level="warning")
