# Runbook: certificate expiring

1. Confirm expiry: `openssl s_client -connect host:443 </dev/null | openssl x509 -noout -enddate`.
2. Renew through the internal CA; never self-sign for production.
3. Roll the cert out and verify every endpoint serves the new chain.
4. Add an alert at 21 days so this never becomes a ticket again.
