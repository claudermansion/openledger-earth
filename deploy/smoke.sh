#!/usr/bin/env bash
# Used by CI: a batch halted on one node must end up halted on all three.
# Creates .env and volumes, needs curl and jq.
set -euo pipefail
cd "$(dirname "$0")/.."
batch=AT-TIMBER-2026-01

./deploy/init.sh
issuer=$(docker compose run --rm --no-deps -T wien openledger keygen --out /data/issuer.key)
[[ $issuer =~ ^[0-9a-f]{64}$ ]] || { echo "Unerwartete Ausgabe von keygen: $issuer" >&2; exit 1; }
printf 'TRUSTED_ISSUERS=%s\nSYNC_INTERVAL_SECS=2\n' "$issuer" >> .env
docker compose up -d --wait

halted() {
    curl -fsS "http://127.0.0.1:$1/api/v1/batches/$batch" | jq -e '.status.state == "Halted"' >/dev/null
}
await_halt() {
    for _ in $(seq 30); do
        if halted "$1"; then return 0; fi
        sleep 1
    done
    echo "Port $1: kein Halt übernommen" >&2
    return 1
}

previous=$(curl -fsS "http://127.0.0.1:8081/api/v1/batches/$batch" | jq -r '.events[-1].event_hash')
# 5000 kg is above the step limit of the guardian rules, so Wien halts.
docker compose exec -T wien openledger sign-event --key /data/issuer.key \
    --batch "$batch" --step-index 4 --step-name Test --location Wien \
    --previous-hash "$previous" --co2-kg 5000 --true-cost-cents 500000 \
    --sensor METER:SMOKE-01 >event.json
if docker compose exec -T wien openledger submit --event - <event.json; then
    echo "Das Event hätte abgelehnt werden müssen" >&2
    exit 1
fi
rm event.json

for port in 8081 8082 8083; do await_halt "$port"; done
# Without its peers, so that only its own database can bring the halt back.
docker compose stop wien graz
docker compose restart linz
docker compose up -d --wait --no-deps linz
halted 8082
docker compose up -d --wait
echo "Alle drei Nodes haben den Halt, Linz auch nach einem Neustart ohne Peers."
