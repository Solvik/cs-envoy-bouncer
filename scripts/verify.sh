#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p .build
if [ "$#" -eq 0 ]; then set -- 1.40 1.38; fi
for minor in "$@"; do
    if [ "$minor" = "1.40" ]; then
        export ENVOY_MINOR=1.40 MODULE_TAG=dev ENVOY_IMAGE=envoyproxy/envoy:distroless-v1.40.2
        modes="stream metrics captcha hcaptcha recaptcha timeouts live"
    elif [ "$minor" = 1.38 ]; then
        export ENVOY_MINOR=1.38 MODULE_TAG=dev-138 ENVOY_IMAGE=envoyproxy/envoy:v1.38.9
        modes="stream metrics live"
    else
        echo "Unsupported Envoy minor $minor" >&2
        exit 1
    fi
    docker build --build-arg ENVOY_MINOR="$minor" --target test . > ".build/unit-$minor.log" 2>&1 || { tail -18 ".build/unit-$minor.log"; exit 1; }
    echo "Unit $minor OK"
    for job in $modes; do
        mode=$job
        export CAPTCHA_PROVIDER=turnstile REQUESTS=24 WORKERS=4
        case "$job" in
            stream) if [ "$minor" = 1.40 ]; then export REQUESTS=400 WORKERS=32; fi ;;
            hcaptcha|recaptcha) mode=captcha; export CAPTCHA_PROVIDER=$job ;;
        esac
        log=".build/test-$minor-$job.log"
        ./tests/integration/run.sh "$mode" > "$log" 2>&1 || { grep -E "OK  |Error|error:|failed|unexpected|invalid" "$log" |tail -8 |cut -c1-180; exit 1; }
        echo "Test $minor $job OK"
        grep "^OK " "$log"
    done
done
