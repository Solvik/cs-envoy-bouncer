#!/bin/sh
# Adapt the Envoy 1.38 SDK. Runs inside the SDK copy. GNU sed.
set -eu
sed -i 's|../../abi/abi.h|abi/abi.h|g' build.rs
"$(dirname "$0")/shared-receivers.sh"
# Match the upstream 1.40 factory macro on current Rust compilers.
sed -i 's/if \*\$static.get().unwrap() != new_val {/if !::std::ptr::fn_addr_eq(*$static.get().unwrap(), new_val) {/' src/lib.rs
grep -q 'fn_addr_eq' src/lib.rs
! grep -q '../../abi/abi.h' build.rs
