use envoy_proxy_dynamic_modules_rust_sdk::EnvoyHttpFilter;

use crate::config::Ban;

pub fn deny(envoy: &mut impl EnvoyHttpFilter, status: u32, details: &str) {
    envoy.send_response(
        status,
        &[("cache-control", b"no-store")],
        None,
        Some(details),
    );
}

pub fn ban(envoy: &mut impl EnvoyHttpFilter, ban: &Ban) {
    if let Some(location) = &ban.redirect_location {
        envoy.send_response(
            302,
            &[
                ("location", location.as_bytes()),
                ("cache-control", b"no-store"),
            ],
            None,
            Some("crowdsec_redirect"),
        );
    } else {
        envoy.send_response(
            ban.status_code,
            &[
                ("content-type", b"text/html; charset=utf-8"),
                ("cache-control", b"no-store"),
            ],
            Some(ban.html.as_bytes()),
            Some("crowdsec_ban"),
        );
    }
}
