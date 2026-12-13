#!/usr/bin/env bash
# Dev-only RSA key pair for minting test tokens. Never commit keys; production keys
# live with your authorization server and the MCP server only needs its public JWKS.
set -euo pipefail
mkdir -p keys
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/dev_private.pem 2>/dev/null
openssl rsa -in keys/dev_private.pem -pubout -out keys/dev_public.pem 2>/dev/null
echo "wrote keys/dev_private.pem keys/dev_public.pem"
