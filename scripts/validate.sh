#!/bin/sh
# Usage: validate.sh MODULE_DIR ENVOY_IMAGE [PLATFORM]
# Ask Envoy to load the module and validate the standalone example. An image
# that already ships the module is checked with an empty MODULE_DIR ("").
set -eu
cd "$(dirname "$0")/.."
dir=$1 image=$2 platform=${3:-}
set -- --rm --network none \
    -v "$PWD/examples/standalone/envoy.yaml:/etc/envoy/envoy.yaml:ro" \
    -v "$PWD/tests/integration/bouncer_key:/run/secrets/bouncer_key:ro"
if [ -n "$dir" ]; then
    # Envoy runs as UID 65532: buildx creates its output directory as 0700.
    chmod a+rx "$dir" && chmod a+r "$dir"/*.so
    set -- "$@" -v "$(cd "$dir" && pwd):/dynamic-modules:ro" -e ENVOY_DYNAMIC_MODULES_SEARCH_PATH=/dynamic-modules
fi
if [ -n "$platform" ]; then set -- "$@" --platform "$platform"; fi
docker run "$@" --entrypoint /usr/local/bin/envoy "$image" \
    --mode validate -c /etc/envoy/envoy.yaml --concurrency 2
