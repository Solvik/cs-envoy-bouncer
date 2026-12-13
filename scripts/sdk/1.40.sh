#!/bin/sh
# Adapt the Envoy 1.40 SDK. Runs inside the SDK copy.
set -eu
patch -s -p1 < "$(dirname "$0")/1.40.patch"
