import base64
import json
import time

import pytest
from starlette.testclient import TestClient

from opsdesk.auth import JWTVerifier, mint

PUB = "http://testserver/mcp"
ISS = "https://auth.example.com"
META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}}


@pytest.fixture
def app(keys, tmp_path, monkeypatch):
    _, pub = keys
    monkeypatch.setenv("OPSDESK_PUBLIC_KEY", str(pub))
    monkeypatch.setenv("OPSDESK_SECRET", "test-secret")
    monkeypatch.setenv("OPSDESK_STATE", str(tmp_path))
    monkeypatch.setenv("OPSDESK_ALLOWED_HOSTS", "testserver")
    import opsdesk.http as h
    monkeypatch.setattr(h, "PUBLIC_URL", PUB)
    with TestClient(h.create_app()) as c:
        yield c


def call(c, token, name, args):
    h = {"accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
         "Mcp-Method": "tools/call", "Mcp-Name": name}
    if token:
        h["authorization"] = f"Bearer {token}"
    return c.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                           "params": {"name": name, "arguments": args, "_meta": META}})


def t(keys, **kw):
    base = dict(sub="asha", scopes=["tickets:read"], issuer=ISS, audience=PUB)
    base.update(kw)
    return mint(keys[0], **base)


def test_auth_matrix(app, keys):
    q = {"query": "latency", "limit": 1}
    assert call(app, t(keys), "search_tickets", q).status_code == 200
    assert call(app, None, "search_tickets", q).status_code == 401
    assert call(app, t(keys, audience="http://elsewhere/mcp"), "search_tickets", q).status_code == 401
    assert call(app, t(keys, ttl_s=-120), "search_tickets", q).status_code == 401
    assert call(app, t(keys, scopes=["tickets:write"]), "search_tickets", q).status_code == 403
    h = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    p = base64.urlsafe_b64encode(json.dumps({"sub": "eve", "scope": "tickets:admin", "iss": ISS, "aud": PUB,
                                             "exp": int(time.time()) + 60}).encode()).rstrip(b"=").decode()
    assert call(app, f"{h}.{p}.", "search_tickets", q).status_code == 401


def test_protected_resource_metadata(app):
    r = app.get("/.well-known/oauth-protected-resource/mcp")
    assert r.status_code == 200
    assert r.json()["authorization_servers"] == [ISS]


def test_scopes_enforced_per_tool(app, keys):
    r = call(app, t(keys), "add_comment", {"ticket_id": 1, "body": "hello"})
    assert r.json()["result"]["isError"] is True
    r = call(app, t(keys, scopes=["tickets:read", "tickets:write"]), "add_comment", {"ticket_id": 1, "body": "hi"})
    assert r.json()["result"]["isError"] is False


def test_dns_rebinding_host_rejected(app, keys):
    h = {"host": "evil.example", "authorization": f"Bearer {t(keys)}",
         "accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28"}
    r = app.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                                          "params": {"_meta": META}})
    assert r.status_code in (403, 421)


@pytest.mark.anyio
async def test_verifier_unit(keys):
    v = JWTVerifier(keys[1].read_text(), ISS, PUB)
    assert (await v.verify_token(t(keys))).subject == "asha"
    assert await v.verify_token(t(keys, issuer="https://evil")) is None


@pytest.fixture
def anyio_backend():
    return "asyncio"
