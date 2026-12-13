# Runbook: high latency

1. Check the deploy log: did latency move with a release? If yes, roll back first, investigate second.
2. Compare p50 and p95. p95 alone moving usually means a slow dependency or GC pauses.
3. Check the database: slow-query log, connection pool saturation, lock waits.
4. Check upstream dependencies' dashboards before blaming your own service.
5. Post a status note on the ticket every 30 minutes until resolved.
