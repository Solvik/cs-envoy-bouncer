#!/bin/sh
set -eu
cd "$(dirname "$0")/../integration"
project="envoy-crowdsec-bench-$$"
mkdir -p ../../.build
export TEST_ENVOY_CONFIG="$PWD/../../.build/$project.yaml"
python3 render.py benchmark > "$TEST_ENVOY_CONFIG"
compose() { docker compose -p "$project" -f compose.yaml -f ../benchmark/compose.yaml "$@"; }
cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        compose logs --tail 12 apache envoy crowdsec
    fi
    compose down -v
    rm -f "$TEST_ENVOY_CONFIG"
    exit "$status"
}
trap cleanup EXIT
compose up --build -d
compose exec -T backend python -u /bench.py wait
ip=$(compose exec -T backend python /check.py ip)
compose exec -T crowdsec cscli decisions add --type ban --ip "$ip" --duration 3m
compose exec -T backend python -u /bench.py ban
compose exec -T crowdsec cscli decisions delete --ip "$ip"
compose exec -T backend python -u /bench.py wait
compose exec -T backend python -u /bench.py run
