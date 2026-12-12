#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
: "${KUBECONFIG:?expected isolated kubeconfig}" "${CLUSTER:?expected test cluster}"
test "$(kubectl config current-context)" = "kind-$CLUSTER"
sed 's/^    extensionApis: {}/    extensionApis: {enableExtensionBackends: true}/' \
    poc-dynmod/k8s/eg-install-v1.10.1.yaml | kubectl apply --server-side -f -
kubectl -n envoy-gateway-system rollout status deployment/envoy-gateway --timeout=150s
kubectl create namespace protected
kubectl -n envoy-gateway-system create secret generic crowdsec-key --from-file=tests/integration/bouncer_key
kubectl -n protected create secret generic bouncer --from-file=bouncer_key_envoy=tests/integration/bouncer_key
kubectl -n protected create configmap fixtures \
    --from-file=tests/integration/acquis.yaml --from-file=tests/integration/appsec.yaml \
    --from-file=tests/integration/rule.yaml --from-file=tests/integration/check.py \
    --from-file=tests/integration/backend.py
kubectl -n protected apply -f tests/kind/fixtures.yaml
kubectl apply --dry-run=server -f examples/gateway/backend.yaml
kubectl apply -f examples/gateway/gateway.yaml
kubectl -n protected wait --for=condition=Ready pod --all --timeout=120s
