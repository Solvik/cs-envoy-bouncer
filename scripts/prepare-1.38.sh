#!/bin/sh
# Run only in a dedicated 1.38 build directory, separate from the 1.40 SDK.
set -eu
mkdir -p .build/envoy-sdk/abi
archive=.build/envoy-1.38.9.tar.gz
if [ ! -f "$archive" ]; then
    curl -fsSL --retry 3 https://codeload.github.com/envoyproxy/envoy/tar.gz/refs/tags/v1.38.9 -o "$archive"
fi
echo "2a165caef8f2cbc2262211b95574721a9f9dff841239459fa3f6918b133544e2  $archive" | sha256sum -c -
base=envoy-1.38.9/source/extensions/dynamic_modules
tar -xzf "$archive" -C .build "$base/sdk/rust" "$base/abi/abi.h"
cp -R ".build/$base/sdk/rust/." .build/envoy-sdk/
cp ".build/$base/abi/abi.h" .build/envoy-sdk/abi/
cd .build/envoy-sdk
sed -i 's|../../abi/abi.h|abi/abi.h|g' build.rs
# Backport config scheduler context and shared filter receivers. A synchronous
# HTTP reset can re-enter a filter, so no callback may hold exclusive &mut Self.
sed -i '
  s/fn on_scheduled(\&self, _event_id/fn on_scheduled(\&self, _envoy_config: \&mut EnvoyHttpFilterConfigImpl, _event_id/
  s/config.on_scheduled(event_id);/config.on_scheduled(\&mut EnvoyHttpFilterConfigImpl { raw_ptr: _envoy_ptr }, event_id);/
  /^pub trait HttpFilter</,/^}/s/\&mut self/\&self/g
  s/let filter = \&mut \*\*filter;/let filter = \&**filter;/
' src/http.rs
# The optional 1.38 CatchUnwind wrapper assumes exclusive receivers. This
# module does not use it. Exclude it from this private SDK build.
sed -i '/^pub mod catch_unwind;/d; /^pub use catch_unwind::\*;/d' src/lib.rs
# Match the upstream 1.40 factory macro on current Rust compilers.
sed -i 's/if \*\$static.get().unwrap() != new_val {/if !::std::ptr::fn_addr_eq(*$static.get().unwrap(), new_val) {/' src/lib.rs
