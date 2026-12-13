"""Bearer-token verification for the remote OpsDesk server.

The MCP server is an OAuth 2.1 *resource server*: it never sees passwords and never
issues tokens. An authorization server (Okta, Entra ID, Auth0, Keycloak, Cognito...)
issues a signed JWT; we check signature, issuer, audience, expiry and scopes.
"""
from __future__ import annotations

import time
from typing import Any

import jwt
from mcp.server.auth.provider import AccessToken, TokenVerifier


class JWTVerifier(TokenVerifier):
    def __init__(self, public_key_pem: str, issuer: str, audience: str, leeway_s: int = 30):
        self.key, self.issuer, self.audience, self.leeway = public_key_pem, issuer, audience, leeway_s

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                self.key,
                algorithms=["RS256"],        # pin the algorithm: never accept 'none' or HS* here
                issuer=self.issuer,
                audience=self.audience,      # token must be minted FOR this server (RFC 8707)
                leeway=self.leeway,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError:
            return None
        return AccessToken(
            token=token,
            client_id=str(claims.get("client_id") or claims.get("azp") or "unknown"),
            subject=str(claims["sub"]),
            scopes=str(claims.get("scope", "")).split(),
            expires_at=int(claims["exp"]),
            resource=self.audience,
            claims=claims,
        )


def mint(private_key_pem: str, *, sub: str, scopes: list[str], issuer: str, audience: str,
         ttl_s: int = 900, client_id: str = "demo-client") -> str:
    """Dev-only token minting. In production your authorization server does this."""
    now = int(time.time())
    return jwt.encode(
        {"sub": sub, "scope": " ".join(scopes), "iss": issuer, "aud": audience,
         "iat": now, "exp": now + ttl_s, "client_id": client_id},
        private_key_pem, algorithm="RS256",
    )
