#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
KIND=${KIND:-kind}
mkdir -p .build
work=$(mktemp -d "$PWD/.build/kind.XXXXXXXX")
export KUBECONFIG="$work/kubeconfig" CLUSTER="bouncer-$$"
cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        kubectl -n protected get envoyextensionpolicy -o yaml || true
        kubectl -n envoy-gateway-system get events --sort-by=.lastTimestamp | tail -25 || true
    fi
    "$KIND" delete cluster --name "$CLUSTER"
    exit "$status"
}
docker build -t envoy-crowdsec-bouncer:dev .
"$KIND" create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" --wait 120s
trap cleanup EXIT
for image in envoyproxy/gateway:v1.10.1 envoyproxy/envoy:distroless-v1.40.2 python:3.13-alpine crowdsecurity/crowdsec:v1.8.3; do
    docker image inspect "$image" >/dev/null 2>&1 || docker pull "$image"
done
# Docker Desktop can keep a multi-platform index without all of its manifests.
# Export only the platform used by the local kind node.
docker image save --platform "linux/$(kubectl get nodes -o 'jsonpath={.items[0].status.nodeInfo.architecture}')" \
    -o "$work/images.tar" envoyproxy/gateway:v1.10.1 \
    envoyproxy/envoy:distroless-v1.40.2 python:3.13-alpine crowdsecurity/crowdsec:v1.8.3 envoy-crowdsec-bouncer:dev
"$KIND" load image-archive --name "$CLUSTER" "$work/images.tar"
rm -f "$work/images.tar"
./tests/kind/deploy.sh
./tests/kind/check.sh
./tests/kind/stream.sh
