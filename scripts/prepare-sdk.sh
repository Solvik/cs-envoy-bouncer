#!/bin/sh
# The SDK shipped with Envoy 1.40.2 discards the Envoy argument to the
# scheduled config callback. Forward it on a private copy, never on the POC.
set -eu
cd "$(dirname "$0")/.."
sdk=poc-dynmod/module/envoy-sdk
test "$(cat "$sdk/VERSION.txt")" = 1.40.2
modules=$sdk/source/extensions/dynamic_modules
dest=.build/envoy-sdk
mkdir -p "$dest/abi"
cp -R "$modules/sdk/rust/src" "$dest/"
cp "$modules/sdk/rust/Cargo.toml" "$modules/sdk/rust/build.rs" "$dest/"
cp "$modules/abi/abi.h" "$dest/abi/"
patch -s -d "$dest" -p1 < scripts/envoy-1.40.2.patch
