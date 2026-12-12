#!/bin/sh
set -eu
cd "$(dirname "$0")"
project="envoy-crowdsec-it-$$"
mode=${1:-stream}
if [ "$mode" != stream ]; then
    mkdir -p ../../.build
    export TEST_ENVOY_CONFIG="$PWD/../../.build/$project.yaml"
    python3 render.py "$mode" > "$TEST_ENVOY_CONFIG"
fi
compose() { docker compose -p "$project" -f compose.yaml "$@"; }
check() { compose exec -T backend python -u /check.py "$@"; }
decisions() { compose exec -T crowdsec cscli decisions "$@"; }
cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        compose logs --tail 35 envoy crowdsec
    fi
    compose down -v
    if [ "$mode" != stream ]; then
        rm -f "$TEST_ENVOY_CONFIG"
    fi
    exit "$status"
}
trap cleanup EXIT
compose up --build -d
check allowed
if [ "$mode" = timeouts ]; then
    check timeouts
    compose stop crowdsec
    compose restart envoy
    check startup
    exit 0
fi
if [ "$mode" = challenge ]; then
    check challenge
    compose stop crowdsec
    check challenge-unavailable
    exit 0
fi
ip=$(check ip)
if [ "$mode" = captcha ]; then
    decisions add --ip "$ip" --duration 3m --type captcha
    check captcha
    decisions delete --ip "$ip"
    decisions add --ip "$ip" --duration 3m --type ban
    check captcha-ban
    exit 0
fi
decisions add --ip "$ip" --duration 3m --type ban
check banned
if [ "$mode" = metrics ]; then
    attempts=0
    until compose exec -T crowdsec cscli metrics show bouncers | grep -E 'cscli .*\| +1 +\| +[1-9][0-9]* +\|'; do
        attempts=$((attempts+1))
        [ "$attempts" -lt 12 ] || exit 1
        sleep 1
    done
    compose logs crowdsec | grep -E 'usage-metrics.* 201 .*envoy-crowdsec'
    check metrics
    exit 0
fi
decisions delete --ip "$ip"
check allowed
range=$(check range "$ip")
decisions add --range "$range" --duration 3m --type ban
check banned
# Verify cold startup from an already populated LAPI as well as deltas.
compose restart envoy
check banned
decisions delete --range "$range"
check allowed
if [ "$mode" = live ]; then
    check live
fi
check appsec "${REQUESTS:-24}" "${WORKERS:-4}"
compose stop crowdsec
check unavailable
