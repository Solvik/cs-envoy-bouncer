#!/bin/sh
# Usage: prepare-sdk.sh [MINOR]   (default 1.40)
# Fetch the Rust SDK of the Envoy release pinned in envoy-versions.txt,
# check its checksum and adapt it with scripts/sdk/MINOR.sh into .build/envoy-sdk.
# Outside Docker only 1.40 is supported: other minors need GNU sed and their
# scripts/Cargo-MINOR.lock (the Dockerfile handles both).
set -eu
cd "$(dirname "$0")/.."
minor=${1:-1.40}
line=$(awk -v m="$minor" '$1 == m {print $2, $3}' envoy-versions.txt)
[ -n "$line" ] || { echo "Envoy $minor is not in envoy-versions.txt" >&2; exit 1; }
set -- $line
version=$1 sum=$2
archive=.build/envoy-$version.tar.gz
mkdir -p .build
if [ ! -f "$archive" ]; then
    curl -fsSL --retry 3 "https://codeload.github.com/envoyproxy/envoy/tar.gz/refs/tags/v$version" -o "$archive"
fi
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
scripts=$PWD/scripts/sdk
(cd "$dest" && "$scripts/$minor.sh")
