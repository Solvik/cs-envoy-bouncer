#!/bin/sh
# Build the four native Linux artifacts and ask each stock proxy to load it.
set -eu
cd "$(dirname "$0")/.."
for minor in 1.40 1.38; do
    case "$minor" in
        1.40) out=dist; tag=1.40.2 ;;
        1.38) out=dist/envoy-1.38; tag=1.38.9 ;;
    esac
    for arch in arm64 amd64; do
        directory="$out/linux-$arch"
        mkdir -p "$directory"
        docker build --platform "linux/$arch" --build-arg "ENVOY_MINOR=$minor" --target artifact \
            --output "type=local,dest=$directory" .
        docker run --rm --platform "linux/$arch" --network none \
            -v "$PWD/$directory:/dynamic-modules:ro" \
            -v "$PWD/examples/standalone/envoy.yaml:/etc/envoy/envoy.yaml:ro" \
            -v "$PWD/tests/integration/bouncer_key:/run/secrets/bouncer_key:ro" \
            -e ENVOY_DYNAMIC_MODULES_SEARCH_PATH=/dynamic-modules \
            --entrypoint /usr/local/bin/envoy "envoyproxy/envoy:distroless-v$tag" \
            --mode validate -c /etc/envoy/envoy.yaml --concurrency 2
        echo "Validated $tag $arch"
    done
done
cd dist
shasum -a 256 linux-*/libcrowdsec.so envoy-1.38/linux-*/libcrowdsec.so > SHA256SUMS
shasum -a 256 -c SHA256SUMS
