#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
docker run --rm -v "$PWD:/src" -v envoy-crowdsec-registry:/usr/local/cargo/registry \
    -v envoy-crowdsec-target:/src/target envoy-crowdsec-toolchain:dev cargo "$@"
