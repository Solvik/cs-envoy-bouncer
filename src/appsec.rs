use std::net::IpAddr;

use envoy_proxy_dynamic_modules_rust_sdk::{
    abi::{
        envoy_dynamic_module_type_attribute_id as Attribute,
        envoy_dynamic_module_type_http_callout_init_result as Init,
    },
    EnvoyHttpFilter,
};
use serde::Deserialize;

use crate::config::{Action, AppSec};

const MAX_VERDICT: usize = 16 * 1024;

fn copy_header(name: &str) -> bool {
    !name.starts_with(':')
        && !name.starts_with("x-crowdsec-appsec-")
        && !matches!(
            name,
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "transfer-encoding"
                | "trailer"
                | "te"
                | "upgrade"
                | "expect"
                | "user-agent"
        )
}

fn request_headers(
    envoy: &impl EnvoyHttpFilter,
    settings: &AppSec,
    ip: IpAddr,
    end: bool,
) -> Vec<(String, Vec<u8>)> {
    let get = |name| {
        envoy
            .get_request_header_value(name)
            .map(|b| b.as_slice().to_vec())
            .unwrap_or_default()
    };
    let protocol: &[u8] = match envoy
        .get_attribute_string(Attribute::RequestProtocol)
        .as_ref()
        .map(|b| b.as_slice())
    {
        Some(b"HTTP/1.0") => b"10",
        Some(b"HTTP/2" | b"HTTP/2.0") => b"20",
        Some(b"HTTP/3" | b"HTTP/3.0") => b"30",
        _ => b"11",
    };
    let mut headers: Vec<_> = envoy
        .get_request_headers()
        .iter()
        .filter_map(|(name, value)| {
            let name = std::str::from_utf8(name.as_slice())
                .ok()?
                .to_ascii_lowercase();
            copy_header(&name).then(|| (name, value.as_slice().to_vec()))
        })
        .collect();
    headers.extend([
        (
            ":method".into(),
            if end {
                b"GET".to_vec()
            } else {
                b"POST".to_vec()
            },
        ),
        (":path".into(), settings.path.as_bytes().to_vec()),
        ("host".into(), b"crowdsec-appsec".to_vec()),
        ("x-crowdsec-appsec-ip".into(), ip.to_string().into_bytes()),
        ("x-crowdsec-appsec-uri".into(), get(":path")),
        ("x-crowdsec-appsec-host".into(), get(":authority")),
        ("x-crowdsec-appsec-verb".into(), get(":method")),
        ("x-crowdsec-appsec-user-agent".into(), get("user-agent")),
        ("x-crowdsec-appsec-http-version".into(), protocol.to_vec()),
        (
            "x-crowdsec-appsec-api-key".into(),
            settings.key.as_bytes().to_vec(),
        ),
    ]);
    let id = get("x-request-id");
    if !id.is_empty() && id.len() <= 128 && id.iter().all(u8::is_ascii_graphic) {
        headers.push(("x-crowdsec-appsec-transaction-id".into(), id));
    }
    headers
}

pub fn start(
    envoy: &mut impl EnvoyHttpFilter,
    settings: &AppSec,
    ip: IpAddr,
    end: bool,
) -> Result<u64, &'static str> {
    let cluster = settings.backend.resolve(envoy)?;
    let owned = request_headers(envoy, settings, ip, end);
    let headers: Vec<_> = owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    let (result, handle) =
        envoy.start_http_stream(&cluster, &headers, None, end, settings.timeout_ms);
    (result == Init::Success)
        .then_some(handle)
        .ok_or("cannot open stream")
}

#[derive(Default)]
pub struct Response {
    status: u16,
    pub premature: bool,
    body: Vec<u8>,
    oversized: bool,
}

#[derive(Deserialize)]
struct Verdict {
    action: String,
}

impl Response {
    pub fn headers(&mut self, status: u16, upload_complete: bool) {
        self.status = status;
        // Check when the response *starts*. Its final frame can arrive
        // after the client has finished sending the rest of the upload.
        self.premature |= status == 200 && !upload_complete;
    }

    pub fn append(&mut self, data: &[u8]) {
        if data.len() > MAX_VERDICT - self.body.len() {
            self.oversized = true;
        } else if !self.oversized {
            self.body.extend_from_slice(data);
        }
    }

    pub fn verdict(&self, fallback: Action) -> Result<Option<Action>, &'static str> {
        let parsed = (!self.oversized)
            .then(|| serde_json::from_slice::<Verdict>(&self.body).ok())
            .flatten();
        let action = parsed.as_ref().map(|v| v.action.as_str());
        match (self.status, action) {
            (403, Some("captcha")) => Ok(Some(Action::Captcha)),
            (403, Some("ban") | Some("allow") | None) => Ok(Some(Action::Ban)),
            (403, _) => Ok(Some(fallback)),
            (200, _) if self.premature => Err("premature AppSec response"),
            (200, Some("allow")) => Ok(None),
            (200, Some("ban")) => Ok(Some(Action::Ban)),
            (200, Some("captcha")) => Ok(Some(Action::Captcha)),
            (200, Some(kind)) if !kind.is_empty() => Ok(Some(fallback)),
            _ => Err("invalid or premature AppSec response"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_explicit_allow_can_pass() {
        let mut r = Response::default();
        r.headers(200, true);
        r.append(br#"{"action":"al"#);
        assert!(r.verdict(Action::Ban).is_err());
        r.append(br#"low"}"#);
        assert_eq!(r.verdict(Action::Ban), Ok(None));
        r.status = 403;
        assert_eq!(r.verdict(Action::Ban), Ok(Some(Action::Ban)));
        r.status = 200;
        r.append(&vec![0; MAX_VERDICT]);
        assert!(r.verdict(Action::Ban).is_err());
    }

    #[test]
    fn response_started_before_last_upload_frame_cannot_authorize() {
        let mut r = Response::default();
        r.headers(200, false);
        r.append(br#"{"action":"allow"}"#);
        assert!(r.verdict(Action::Ban).is_err());
    }

    #[test]
    fn known_and_custom_remediations() {
        for (kind, expected) in [
            ("ban", Action::Ban),
            ("captcha", Action::Captcha),
            ("custom", Action::Captcha),
            ("challenge", Action::Captcha),
        ] {
            let mut r = Response::default();
            r.headers(403, true);
            r.append(serde_json::json!({"action": kind}).to_string().as_bytes());
            assert_eq!(r.verdict(Action::Captcha), Ok(Some(expected)));
            r.headers(200, true);
            assert_eq!(r.verdict(Action::Captcha), Ok(Some(expected)));
        }
    }

    #[test]
    fn untrusted_protocol_headers_are_never_copied() {
        assert!(!copy_header("x-crowdsec-appsec-ip"));
        assert!(!copy_header("x-crowdsec-appsec-api-key"));
        assert!(!copy_header("x-crowdsec-appsec-verb"));
        assert!(!copy_header("transfer-encoding"));
        assert!(copy_header("content-type"));
        assert!(copy_header("cookie"));
    }
}
