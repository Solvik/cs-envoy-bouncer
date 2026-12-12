#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
: "${KUBECONFIG:?expected isolated kubeconfig}" "${CLUSTER:?expected test cluster}"
test "$(kubectl config current-context)" = "kind-$CLUSTER"
kubectl -n protected patch envoyextensionpolicy crowdsec --type=json --patch-file examples/gateway/stream-patch.yaml
# A stream must actually start. The preceding live tests could otherwise
# still pass while a bad xDS update was rejected by Envoy.
attempt=0
until kubectl -n protected logs crowdsec --since=30s | grep 'decisions/stream?startup=true.* 200 '; do
    attempt=$((attempt+1))
    [ "$attempt" -lt 30 ] || exit 1
    sleep 1
done
MODE=stream ./tests/kind/check.sh
