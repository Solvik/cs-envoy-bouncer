#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p .build
# Default: every minor in envoy-versions.txt. The newest one runs every mode.
latest=$(awk '!/^#/ && NF {print $1}' envoy-versions.txt | sort -t. -k1,1n -k2,2n | tail -1)
if [ "$#" -eq 0 ]; then set -- $(awk '!/^#/ && NF {print $1}' envoy-versions.txt); fi
for minor in "$@"; do
    version=$(awk -v m="$minor" '$1 == m {print $2}' envoy-versions.txt)
    [ -n "$version" ] || { echo "Unsupported Envoy minor $minor" >&2; exit 1; }
    export ENVOY_MINOR="$minor" MODULE_TAG="dev-$minor" ENVOY_IMAGE="envoyproxy/envoy:distroless-v$version"
    if [ "$minor" = "$latest" ]; then
        modes="stream challenge metrics captcha hcaptcha recaptcha timeouts live"
    else
        modes="stream challenge metrics live"
    fi
    docker build --build-arg ENVOY_MINOR="$minor" --target test . > ".build/unit-$minor.log" 2>&1 || { tail -18 ".build/unit-$minor.log"; exit 1; }
    echo "Unit $minor OK"
    for job in $modes; do
        mode=$job
        export CAPTCHA_PROVIDER=turnstile REQUESTS=24 WORKERS=4
        case "$job" in
            stream) if [ "$minor" = "$latest" ]; then export REQUESTS=400 WORKERS=32; fi ;;
            hcaptcha|recaptcha) mode=captcha; export CAPTCHA_PROVIDER=$job ;;
        esac
        log=".build/test-$minor-$job.log"
        ./tests/integration/run.sh "$mode" > "$log" 2>&1 || { grep -E "OK  |Error|error:|failed|unexpected|invalid" "$log" |tail -8 |cut -c1-180; exit 1; }
        echo "Test $minor $job OK"
        grep "^OK " "$log"
    done
done
