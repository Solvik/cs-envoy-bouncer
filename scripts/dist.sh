#!/bin/sh
# Build every module in envoy-versions.txt for both Linux architectures and
# ask the matching stock Envoy to load it. Output: dist/envoy-MINOR/linux-ARCH/.
set -eu
cd "$(dirname "$0")/.."
awk '!/^#/ && NF {print $1, $2}' envoy-versions.txt | while read -r minor version; do
    for arch in amd64 arm64; do
        directory="dist/envoy-$minor/linux-$arch"
        mkdir -p "$directory"
        docker build --platform "linux/$arch" --build-arg "ENVOY_MINOR=$minor" --target artifact \
            --output "type=local,dest=$directory" .
        ./scripts/validate.sh "$directory" "envoyproxy/envoy:distroless-v$version" "linux/$arch"
        echo "Validated Envoy $version $arch"
    done
done
cd dist
shasum -a 256 envoy-*/linux-*/libcrowdsec.so > SHA256SUMS
shasum -a 256 -c SHA256SUMS
