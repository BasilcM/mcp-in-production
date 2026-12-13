# Runbook: disk almost full

1. Find the growth: `du -xh --max-depth=2 /var | sort -h | tail`.
2. Logs first: rotate and compress; confirm retention settings.
3. Database volumes: check WAL / binlog retention and bloat before resizing.
4. If growth is real, resize the volume and open a capacity ticket.
