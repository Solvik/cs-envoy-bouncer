use std::{collections::HashMap, net::IpAddr};

use envoy_proxy_dynamic_modules_rust_sdk::{
    abi::{
        envoy_dynamic_module_type_attribute_id as Attribute,
        envoy_dynamic_module_type_http_callout_init_result as Init,
    },
    EnvoyHttpFilter,
};
use serde::Deserialize;

use crate::config::{Action, AppSec};

const MAX_VERDICT: usize = 2 * 1024 * 1024;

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
    http_status: Option<i64>,
    user_body_content: Option<String>,
    user_headers: Option<HashMap<String, Vec<String>>>,
    user_cookies: Option<Vec<String>>,
}

#[derive(Debug, PartialEq)]
pub struct Page {
    pub status: u32,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Allow,
    Act(Action),
    Challenge(Page),
}

// Same limits as the Apache bouncer (crowdsec_verdict.h).
const MAX_PAGE_HEADERS: usize = 32;
const MAX_PAGE_HEADER_VALUES: usize = 8;
const MAX_PAGE_COOKIES: usize = 8;
const MAX_PAGE_VALUE: usize = 4096;

// RFC 9110 token.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

// Envoy release builds do not check what we pass to send_response, and its
// HTTP/1 codec writes it verbatim: a CR or LF here would split the response.
fn valid_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_PAGE_VALUE
        && value
            .bytes()
            .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

fn dropped_header(name: &str) -> bool {
    matches!(
        name,
        "content-length"
            | "content-encoding"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "upgrade"
            | "te"
            | "trailer"
            | "set-cookie"
    )
}

impl Verdict {
    fn page(self) -> Result<Outcome, &'static str> {
        let body = self.user_body_content.unwrap_or_default();
        if body.is_empty() {
            return Ok(Outcome::Act(Action::Ban));
        }
        let status = self
            .http_status
            .filter(|s| (100..=599).contains(s))
            .ok_or("invalid challenge status")? as u32;
        let user_headers = self.user_headers.unwrap_or_default();
        if user_headers.len() > MAX_PAGE_HEADERS {
            return Err("too many challenge headers");
        }
        // Sorted so that case-duplicate names merge in a stable order.
        let mut user_headers: Vec<_> = user_headers.into_iter().collect();
        user_headers.sort();
        let mut merged: Vec<(String, Vec<String>)> = Vec::new();
        for (name, values) in user_headers {
            if !valid_name(&name) {
                return Err("invalid challenge header name");
            }
            let name = name.to_ascii_lowercase();
            if dropped_header(&name) {
                continue;
            }
            if !values.iter().all(|v| valid_value(v)) {
                return Err("invalid challenge header value");
            }
            match merged.iter_mut().find(|(n, _)| *n == name) {
                Some((_, existing)) => existing.extend(values),
                None => merged.push((name, values)),
            }
        }
        let mut headers = Vec::new();
        for (name, values) in merged {
            if values.len() > MAX_PAGE_HEADER_VALUES {
                return Err("too many challenge header values");
            }
            headers.extend(values.into_iter().map(|v| (name.clone(), v.into_bytes())));
        }
        let cookies = self.user_cookies.unwrap_or_default();
        if cookies.len() > MAX_PAGE_COOKIES || !cookies.iter().all(|c| valid_value(c)) {
            return Err("invalid challenge cookies");
        }
        headers.extend(
            cookies
                .into_iter()
                .map(|c| ("set-cookie".to_string(), c.into_bytes())),
        );
        if !headers.iter().any(|(k, _)| k == "content-type") {
            headers.push(("content-type".into(), b"text/html; charset=utf-8".to_vec()));
        }
        Ok(Outcome::Challenge(Page {
            status,
            headers,
            body: body.into_bytes(),
        }))
    }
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

    pub fn ban_status(&self) -> Option<u32> {
        if self.oversized || !matches!(self.status, 200 | 403) {
            return None;
        }
        let verdict = serde_json::from_slice::<Verdict>(&self.body).ok()?;
        if verdict.action != "ban" {
            return None;
        }
        verdict
            .http_status
            .filter(|s| (400..=599).contains(s))
            .map(|s| s as u32)
    }

    pub fn verdict(&self, fallback: Action) -> Result<Outcome, &'static str> {
        if matches!(self.status, 401 | 404 | 500..) {
            return Err("AppSec engine error");
        }
        if self.status == 200 && self.premature {
            return Err("premature AppSec response");
        }
        let parsed = (!self.oversized)
            .then(|| serde_json::from_slice::<Verdict>(&self.body).ok())
            .flatten();
        let Some(verdict) = parsed else {
            return match self.status {
                403 => Ok(Outcome::Act(Action::Ban)),
                _ => Err("invalid or premature AppSec response"),
            };
        };
        if !matches!(self.status, 200 | 403) {
            return Err("invalid or premature AppSec response");
        }
        let outcome = match verdict.action.as_str() {
            "allow" if self.status == 200 => Ok(Outcome::Allow),
            "allow" | "ban" => Ok(Outcome::Act(Action::Ban)),
            "captcha" => Ok(Outcome::Act(Action::Captcha)),
            "challenge" => verdict.page(),
            "" => Err("invalid or premature AppSec response"),
            _ => Ok(Outcome::Act(fallback)),
        };
        // An unreadable 403 is a ban, never a failure that could pass.
        match outcome {
            Err(_) if self.status == 403 => Ok(Outcome::Act(Action::Ban)),
            outcome => outcome,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ban_status_of(status: u16, body: &str) -> Option<u32> {
        let mut r = Response::default();
        r.headers(status, true);
        r.append(body.as_bytes());
        r.ban_status()
    }

    #[test]
    fn appsec_ban_status_bounds() {
        assert_eq!(
            ban_status_of(403, r#"{"action":"ban","http_status":429}"#),
            Some(429)
        );
        assert_eq!(
            ban_status_of(403, r#"{"action":"ban","http_status":400}"#),
            Some(400)
        );
        assert_eq!(
            ban_status_of(403, r#"{"action":"ban","http_status":599}"#),
            Some(599)
        );
        for v in ["200", "302", "0", "600", "-1", "4294967729"] {
            let body = format!(r#"{{"action":"ban","http_status":{v}}}"#);
            assert_eq!(ban_status_of(403, &body), None, "{v}");
        }
        assert_eq!(ban_status_of(403, r#"{"action":"ban"}"#), None);
        assert_eq!(
            ban_status_of(403, r#"{"action":"captcha","http_status":429}"#),
            None
        );
        assert_eq!(
            ban_status_of(200, r#"{"action":"allow","http_status":429}"#),
            None
        );
        assert_eq!(ban_status_of(403, "not json"), None);
    }

    #[test]
    fn only_a_complete_explicit_allow_can_pass() {
        let mut r = Response::default();
        r.headers(200, true);
        r.append(br#"{"action":"al"#);
        assert!(r.verdict(Action::Ban).is_err());
        r.append(br#"low"}"#);
        assert_eq!(r.verdict(Action::Ban), Ok(Outcome::Allow));
        r.status = 403;
        assert_eq!(r.verdict(Action::Ban), Ok(Outcome::Act(Action::Ban)));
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
        ] {
            let mut r = Response::default();
            r.headers(403, true);
            r.append(serde_json::json!({"action": kind}).to_string().as_bytes());
            assert_eq!(r.verdict(Action::Captcha), Ok(Outcome::Act(expected)));
            r.headers(200, true);
            assert_eq!(r.verdict(Action::Captcha), Ok(Outcome::Act(expected)));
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

    #[test]
    fn challenge_on_200_and_403() {
        for status in [200, 403] {
            let mut r = Response::default();
            r.headers(status, true);
            r.append(serde_json::json!({
                "action": "challenge", "http_status": 200,
                "user_body_content": "<html>c</html>",
                "user_headers": {"Content-Security-Policy": ["default-src 'self'"], "Content-Length": ["9"]},
                "user_cookies": ["a=1; Path=/", "b=2; Path=/"]
            }).to_string().as_bytes());
            let Ok(Outcome::Challenge(page)) = r.verdict(Action::Ban) else {
                panic!()
            };
            assert_eq!(page.status, 200);
            assert_eq!(page.body, b"<html>c</html>");
            let cookies: Vec<_> = page
                .headers
                .iter()
                .filter(|(k, _)| k == "set-cookie")
                .collect();
            assert_eq!(cookies.len(), 2);
            assert!(page
                .headers
                .iter()
                .any(|(k, v)| k == "content-security-policy" && v == b"default-src 'self'"));
            assert!(page
                .headers
                .iter()
                .any(|(k, v)| k == "content-type" && v == b"text/html; charset=utf-8"));
            assert!(!page.headers.iter().any(|(k, _)| k == "content-length"));
        }
    }

    #[test]
    fn challenge_without_body_or_valid_status_fails_closed() {
        let mut r = Response::default();
        r.headers(403, true);
        r.append(br#"{"action":"challenge","http_status":200}"#);
        assert_eq!(r.verdict(Action::Captcha), Ok(Outcome::Act(Action::Ban)));
        let mut r = Response::default();
        r.headers(200, true);
        r.append(br#"{"action":"challenge","http_status":4294967496,"user_body_content":"x"}"#);
        assert!(r.verdict(Action::Ban).is_err());
    }

    #[test]
    fn engine_errors_are_failures_and_unreadable_403_is_ban() {
        for status in [401, 404, 500, 502] {
            let mut r = Response::default();
            r.headers(status, true);
            r.append(br#"{"action":"ban","http_status":403}"#);
            assert!(r.verdict(Action::Ban).is_err(), "{status}");
        }
        let mut r = Response::default();
        r.headers(403, true);
        r.append(b"not json");
        assert_eq!(r.verdict(Action::Captcha), Ok(Outcome::Act(Action::Ban)));
    }

    #[test]
    fn verdict_up_to_two_mebibytes_is_accepted() {
        let body = "x".repeat(1_900_000);
        let mut r = Response::default();
        r.headers(200, true);
        r.append(
            serde_json::json!({"action":"challenge","http_status":200,"user_body_content":body})
                .to_string()
                .as_bytes(),
        );
        assert!(matches!(r.verdict(Action::Ban), Ok(Outcome::Challenge(_))));
    }

    fn challenge_page(user: serde_json::Value) -> Result<Outcome, &'static str> {
        let mut r = Response::default();
        r.headers(200, true);
        r.append(user.to_string().as_bytes());
        r.verdict(Action::Ban)
    }

    #[test]
    fn page_headers_are_sanitised() {
        let Ok(Outcome::Challenge(page)) = challenge_page(serde_json::json!({
            "action": "challenge", "http_status": 200, "user_body_content": "b",
            "user_headers": {
                "Set-Cookie": ["evil=1"], "Transfer-Encoding": ["chunked"],
                "Connection": ["close"], "Keep-Alive": ["x"], "Proxy-Connection": ["x"],
                "Upgrade": ["x"], "TE": ["x"], "Trailer": ["x"],
                "X-Multi": ["a", "b"], "Content-Type": ["text/plain"]
            },
            "user_cookies": ["good=1"]
        })) else {
            panic!()
        };
        let cookies: Vec<_> = page
            .headers
            .iter()
            .filter(|(k, _)| k == "set-cookie")
            .collect();
        assert_eq!(cookies.len(), 1);
        assert_eq!(cookies[0].1, b"good=1");
        for bad in [
            "transfer-encoding",
            "connection",
            "keep-alive",
            "proxy-connection",
            "upgrade",
            "te",
            "trailer",
        ] {
            assert!(!page.headers.iter().any(|(k, _)| k == bad), "{bad}");
        }
        assert_eq!(
            page.headers.iter().filter(|(k, _)| k == "x-multi").count(),
            2
        );
        let types: Vec<_> = page
            .headers
            .iter()
            .filter(|(k, _)| k == "content-type")
            .collect();
        assert_eq!(types.len(), 1);
        assert_eq!(types[0].1, b"text/plain");
    }

    #[test]
    fn invalid_challenge_status_is_an_error() {
        for status in [None, Some(99), Some(600), Some(-1)] {
            let mut v = serde_json::json!({"action":"challenge","user_body_content":"b"});
            if let Some(s) = status {
                v["http_status"] = s.into();
            }
            assert!(challenge_page(v).is_err(), "{status:?}");
        }
    }

    #[test]
    fn challenge_with_empty_body_on_200_is_a_ban() {
        assert_eq!(
            challenge_page(serde_json::json!({"action":"challenge","http_status":200})),
            Ok(Outcome::Act(Action::Ban))
        );
    }

    fn verdict_403(user: serde_json::Value) -> Result<Outcome, &'static str> {
        let mut r = Response::default();
        r.headers(403, true);
        r.append(user.to_string().as_bytes());
        r.verdict(Action::Captcha)
    }

    #[test]
    fn unusable_403_verdict_is_a_ban() {
        let bad_header = serde_json::json!({
            "action": "challenge", "http_status": 200, "user_body_content": "b",
            "user_headers": {"X-A": ["a\r\nSet-Cookie: x"]}
        });
        for v in [
            serde_json::json!({"action": ""}),
            serde_json::json!({"action": "challenge", "user_body_content": "b"}),
            serde_json::json!({"action": "challenge", "http_status": 99, "user_body_content": "b"}),
            bad_header.clone(),
        ] {
            assert_eq!(verdict_403(v.clone()), Ok(Outcome::Act(Action::Ban)), "{v}");
        }
        assert!(challenge_page(serde_json::json!({"action": ""})).is_err());
        assert!(challenge_page(bad_header).is_err());
    }

    fn page_with(
        headers: serde_json::Value,
        cookies: serde_json::Value,
    ) -> Result<Outcome, &'static str> {
        challenge_page(serde_json::json!({
            "action": "challenge", "http_status": 200, "user_body_content": "b",
            "user_headers": headers, "user_cookies": cookies
        }))
    }

    #[test]
    fn invalid_page_headers_make_the_verdict_unusable() {
        let none = serde_json::json!([]);
        for headers in [
            serde_json::json!({"X-A": ["a\r\nSet-Cookie: x"]}),
            serde_json::json!({"X-A": ["a\nb"]}),
            serde_json::json!({"X-A": ["a\u{0}b"]}),
            serde_json::json!({"X-A": ["a\u{1}b"]}),
            serde_json::json!({"X-A": ["a\u{7f}b"]}),
            serde_json::json!({"X-A": [""]}),
            serde_json::json!({"X-A": ["x".repeat(4097)]}),
            serde_json::json!({"Bad Name": ["x"]}),
            serde_json::json!({"Bad:Name": ["x"]}),
            serde_json::json!({":x": ["x"]}),
            serde_json::json!({"": ["x"]}),
            serde_json::json!({"X-\u{e9}": ["x"]}),
            serde_json::json!({"X-A": vec!["v"; 9]}),
            serde_json::json!({"X-A": vec!["v"; 5], "x-a": vec!["v"; 4]}),
            serde_json::Value::Object(
                (0..33)
                    .map(|i| (format!("x-{i}"), serde_json::json!(["v"])))
                    .collect(),
            ),
        ] {
            assert!(
                page_with(headers.clone(), none.clone()).is_err(),
                "{headers}"
            );
        }
        for cookies in [
            serde_json::json!(["a=1\nb=2"]),
            serde_json::json!(["a=1\r"]),
            serde_json::json!([""]),
            serde_json::json!(["x".repeat(4097)]),
            serde_json::json!(vec!["a=1"; 9]),
        ] {
            assert!(
                page_with(serde_json::json!({}), cookies.clone()).is_err(),
                "{cookies}"
            );
        }
    }

    #[test]
    fn page_header_limits_are_inclusive() {
        let names: serde_json::Map<_, _> = (0..32)
            .map(|i| (format!("x-{i}"), serde_json::json!(vec!["v\tw"; 8])))
            .collect();
        let Ok(Outcome::Challenge(page)) = page_with(
            serde_json::Value::Object(names),
            serde_json::json!(vec!["x".repeat(4096); 8]),
        ) else {
            panic!()
        };
        assert_eq!(
            page.headers
                .iter()
                .filter(|(k, _)| k == "set-cookie")
                .count(),
            8
        );
        assert_eq!(page.headers.iter().filter(|(k, _)| k == "x-0").count(), 8);
        assert!(page_with(serde_json::json!({"x": ["\u{e9}"]}), serde_json::json!([])).is_ok());
    }

    #[test]
    fn case_duplicate_names_are_one_name() {
        let Ok(Outcome::Challenge(page)) = page_with(
            serde_json::json!({"Content-Type": ["text/plain"], "content-type": ["text/plain"]}),
            serde_json::json!([]),
        ) else {
            panic!()
        };
        let types: Vec<_> = page
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .collect();
        assert!(types
            .iter()
            .all(|(k, v)| k == "content-type" && v == b"text/plain"));
        assert!(!types.iter().any(|(_, v)| v.starts_with(b"text/html")));
        assert!(page_with(
            serde_json::json!({"Content-Type": vec!["a"; 4], "content-type": vec!["a"; 4]}),
            serde_json::json!([]),
        )
        .is_ok());
    }

    #[test]
    fn content_encoding_is_dropped() {
        let Ok(Outcome::Challenge(page)) = page_with(
            serde_json::json!({"Content-Encoding": ["gzip"]}),
            serde_json::json!([]),
        ) else {
            panic!()
        };
        assert!(!page.headers.iter().any(|(k, _)| k == "content-encoding"));
    }

    #[test]
    fn verdict_size_guard_is_exact() {
        let prefix = br#"{"action":"allow"}"#;
        let mut exact = prefix.to_vec();
        exact.resize(MAX_VERDICT, b' ');
        let mut r = Response::default();
        r.headers(200, true);
        r.append(&exact);
        assert!(!r.oversized);
        assert_eq!(r.verdict(Action::Ban), Ok(Outcome::Allow));
        let mut r = Response::default();
        r.headers(200, true);
        exact.push(b' ');
        r.append(&exact);
        assert!(r.oversized);
        assert!(r.verdict(Action::Ban).is_err());
    }
}
