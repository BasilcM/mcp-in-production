#!/usr/bin/env bash
# Kill replica 2 three seconds into a 10-second load run; restart it at 7s.
# Needs the cluster from deploy/run_local_cluster.sh running.
set -uo pipefail
cd "$(dirname "$0")/.."
python scripts/loadtest.py --users 16 --seconds 10 > /tmp/failover.json &
LT=$!
sleep 3
PID=""
[ -z "$PID" ] && PID=$(ss -ltnp | awk '/:8082 /{print $NF}' | grep -o 'pid=[0-9]*' | cut -d= -f2 | head -1)
kill -9 "$PID"; echo "killed replica 2 (pid $PID) at t=3s"
sleep 4
(OPSDESK_REPLICA=2 PORT=8082 nohup python -m opsdesk.http > /tmp/replica2.log 2>&1 &)
echo "restarted replica 2 at t=7s"
wait $LT
cat /tmp/failover.json
