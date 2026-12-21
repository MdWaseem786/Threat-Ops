#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: ./attack.sh <Attack>"
  exit 1
fi

ATTACK="$1"
MONITOR="${MONITOR:-10.10.10.1:8080}"
BASE_URL="http://${MONITOR}"

echo "Launching simulated '${ATTACK}' attack against ThreatOps monitor at ${BASE_URL}"
echo "Watching /api/health for 50s to observe when containment blocks this host..."

curl -fsS -m 5 -X POST "${BASE_URL}/api/launch" \
  -H "Content-Type: application/json" \
  -d "{\"attack\":\"${ATTACK}\"}"
echo ""

for sec in $(seq 1 50); do
  now=$(date +"%H:%M:%S")
  if curl -fsS -m 1 "${BASE_URL}/api/health" >/dev/null 2>&1; then
    echo "[${now}] t=${sec}s REACHABLE"
  else
    echo "[${now}] t=${sec}s BLOCKED (monitor stopped answering)"
  fi
  sleep 1
done
