use envoy_proxy_dynamic_modules_rust_sdk::EnvoyHttpFilter;

use crate::{appsec::Page, config::Ban};

pub fn deny(envoy: &mut impl EnvoyHttpFilter, status: u32, details: &str) {
    envoy.send_response(
        status,
        &[("cache-control", b"no-store")],
        None,
        Some(details),
    );
}

pub fn ban(envoy: &mut impl EnvoyHttpFilter, ban: &Ban, status: Option<u32>) {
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
            ban_code(ban, status),
            &[
                ("content-type", b"text/html; charset=utf-8"),
                ("cache-control", b"no-store"),
            ],
            Some(ban.html.as_bytes()),
            Some("crowdsec_ban"),
        );
    }
}

fn ban_code(ban: &Ban, status: Option<u32>) -> u32 {
    status.unwrap_or(ban.status_code)
}

fn challenge_headers(page: &Page) -> Vec<(&str, &[u8])> {
    let mut headers: Vec<_> = page
        .headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    if !headers.iter().any(|(k, _)| *k == "cache-control") {
        headers.push(("cache-control", b"no-store"));
    }
    headers
}

pub fn challenge(envoy: &mut impl EnvoyHttpFilter, page: &Page) {
    envoy.send_response(
        page.status,
        &challenge_headers(page),
        Some(&page.body),
        Some("crowdsec_challenge"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ban_status_falls_back_to_configured_code() {
        let ban = Ban {
            status_code: 403,
            html: String::new(),
            redirect_location: None,
        };
        assert_eq!(ban_code(&ban, None), 403);
        assert_eq!(ban_code(&ban, Some(429)), 429);
    }

    #[test]
    fn challenge_response_headers_are_relayed_once() {
        let page = Page {
            status: 307,
            headers: vec![
                ("content-security-policy".into(), b"a".to_vec()),
                ("set-cookie".into(), b"x=1".to_vec()),
                ("set-cookie".into(), b"y=2".to_vec()),
                ("location".into(), b"/".to_vec()),
                ("content-type".into(), b"text/html; charset=utf-8".to_vec()),
            ],
            body: b"b".to_vec(),
        };
        let h = challenge_headers(&page);
        assert_eq!(
            h.iter()
                .filter(|(k, _)| *k == "content-security-policy")
                .count(),
            1
        );
        assert_eq!(h.iter().filter(|(k, _)| *k == "set-cookie").count(), 2);
        assert_eq!(h.iter().filter(|(k, _)| *k == "cache-control").count(), 1);
    }

    #[test]
    fn engine_cache_control_is_kept() {
        let page = Page {
            status: 200,
            headers: vec![("cache-control".into(), b"private".to_vec())],
            body: b"b".to_vec(),
        };
        let h = challenge_headers(&page);
        assert_eq!(h, vec![("cache-control", &b"private"[..])]);
    }
}
