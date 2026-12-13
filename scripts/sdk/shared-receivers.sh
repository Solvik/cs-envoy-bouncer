#!/bin/sh
# Envoy 1.38 and 1.39: backport the config scheduler context and shared filter
# receivers from 1.40. A synchronous HTTP reset can re-enter a filter, so no
# callback may hold exclusive &mut Self.
set -eu
sed -i '
  s/fn on_scheduled(\&self, _event_id/fn on_scheduled(\&self, _envoy_config: \&mut EnvoyHttpFilterConfigImpl, _event_id/
  s/config.on_scheduled(event_id);/config.on_scheduled(\&mut EnvoyHttpFilterConfigImpl { raw_ptr: _envoy_ptr }, event_id);/
  /^pub trait HttpFilter</,/^}/s/\&mut self/\&self/g
  s/let filter = \&mut \*\*filter;/let filter = \&**filter;/
' src/http.rs
# The optional CatchUnwind wrapper assumes exclusive receivers. This module
# does not use it. Exclude it from this private SDK build.
sed -i '/^pub mod catch_unwind;/d; /^pub use catch_unwind::\*;/d' src/lib.rs
# sed never fails on a missed pattern: check that every edit landed.
grep -q 'fn on_scheduled(&self, _envoy_config: &mut EnvoyHttpFilterConfigImpl' src/http.rs
grep -q 'config.on_scheduled(&mut EnvoyHttpFilterConfigImpl' src/http.rs
! awk '/^pub trait HttpFilter</,/^}/' src/http.rs | grep -q '&mut self'
! grep -q 'let filter = &mut \*\*filter;' src/http.rs
! grep -q '^pub mod catch_unwind;' src/lib.rs
