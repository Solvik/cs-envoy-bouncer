#!/bin/sh
# Bump each supported minor in envoy-versions.txt to its latest Envoy patch
# release, with the checksum of the new source archive. Needs git, curl, awk.
# Prints "bump MINOR OLD NEW" per change and "minor NEW_MINOR" when Envoy has
# released a minor newer than every supported one (that needs code changes).
set -eu
cd "$(dirname "$0")/.."
# Final release tags only: the strict pattern drops release candidates.
refs=$(git ls-remote --tags --refs https://github.com/envoyproxy/envoy 'v*')
tags=$(printf '%s\n' "$refs" | sed -n 's|.*refs/tags/v\([0-9]*\.[0-9]*\.[0-9]*\)$|\1|p')
[ -n "$tags" ] || { echo "No Envoy release tags found" >&2; exit 1; }
newest=$(awk '!/^#/ && NF {print $1}' envoy-versions.txt | sort -t. -k1,1n -k2,2n | tail -1)
awk '!/^#/ && NF {print $1, $2}' envoy-versions.txt | while read -r minor pinned; do
    latest=$(printf '%s\n' "$tags" | grep -E "^${minor%.*}\.${minor#*.}\.[0-9]+$" | sort -t. -k3,3n | tail -1)
    if [ -z "$latest" ] || [ "$latest" = "$pinned" ]; then continue; fi
    # Never go backwards: the pinned patch must be older.
    if [ "$(printf '%s\n%s\n' "$pinned" "$latest" | sort -t. -k3,3n | tail -1)" != "$latest" ]; then continue; fi
    archive=$(mktemp)
    curl -fsSL --retry 3 "https://codeload.github.com/envoyproxy/envoy/tar.gz/refs/tags/v$latest" -o "$archive"
    if command -v sha256sum >/dev/null; then sum=$(sha256sum "$archive" | cut -d' ' -f1); else sum=$(shasum -a 256 "$archive" | cut -d' ' -f1); fi
    rm -f "$archive"
    awk -v m="$minor" -v v="$latest" -v s="$sum" '$1 == m && !/^#/ {$2 = v; $3 = s} {print}' envoy-versions.txt > envoy-versions.tmp
    mv envoy-versions.tmp envoy-versions.txt
    echo "bump $minor $pinned $latest"
done
top=$(printf '%s\n' "$tags" | cut -d. -f1,2 | sort -t. -k1,1n -k2,2n | tail -1)
if [ "$(printf '%s\n%s\n' "$newest" "$top" | sort -t. -k1,1n -k2,2n | tail -1)" != "$newest" ]; then
    echo "minor $top"
fi
