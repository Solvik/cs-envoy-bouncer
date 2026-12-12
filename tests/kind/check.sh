#!/bin/sh
set -eu
: "${KUBECONFIG:?expected isolated kubeconfig}" "${CLUSTER:?expected test cluster}"
test "$(kubectl config current-context)" = "kind-$CLUSTER"
label='gateway.envoyproxy.io/owning-gateway-name=ingress'
proxy() { kubectl -n envoy-gateway-system "$@"; }
proxy wait --for=create pod -l "$label" --timeout=120s
proxy wait --for=condition=Ready pod -l "$label" --timeout=120s
host=$(proxy get service -l "$label" -o 'jsonpath={.items[0].metadata.name}').envoy-gateway-system.svc
check() { kubectl -n protected exec backend -- env ENVOY_HOST="$host" ENVOY_PORT=80 python -u /test/check.py "$@"; }
decisions() { kubectl -n protected exec crowdsec -- cscli decisions "$@"; }
check allowed
ip=$(check ip)
decisions add --ip "$ip" --duration 3m --type ban
check banned
decisions delete --ip "$ip"
check allowed
if [ "${MODE:-live}" = live ]; then check live; fi
check appsec "${REQUESTS:-24}" "${WORKERS:-4}"
