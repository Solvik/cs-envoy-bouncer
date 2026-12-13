#!/bin/sh
# Fetch the Rust SDK from the Envoy 1.40.2 release sources. That SDK discards
# the Envoy argument to the scheduled config callback; the patch forwards it.
set -eu
cd "$(dirname "$0")/.."
version=1.40.2
archive=.build/envoy-$version.tar.gz
mkdir -p .build
if [ ! -f "$archive" ]; then
    curl -fsSL --retry 3 "https://codeload.github.com/envoyproxy/envoy/tar.gz/refs/tags/v$version" -o "$archive"
fi
sum=5238e7c8accea26de78c89169945fd47478555852e4e1ae043ab7d13575ffa81
if command -v sha256sum >/dev/null; then
    echo "$sum  $archive" | sha256sum -c -
else
    echo "$sum  $archive" | shasum -a 256 -c -
fi
modules=envoy-$version/source/extensions/dynamic_modules
tar -xzf "$archive" -C .build "$modules/sdk/rust" "$modules/abi/abi.h"
dest=.build/envoy-sdk
rm -rf "$dest"
mkdir -p "$dest/abi"
cp -R ".build/$modules/sdk/rust/src" "$dest/"
cp ".build/$modules/sdk/rust/Cargo.toml" ".build/$modules/sdk/rust/build.rs" "$dest/"
cp ".build/$modules/abi/abi.h" "$dest/abi/"
patch -s -d "$dest" -p1 < scripts/envoy-$version.patch
