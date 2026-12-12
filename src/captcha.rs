//! Captcha forms are posted to the same route. A short-lived authenticated
//! ticket preserves the original URL without storing pending forms per IP.
use std::{
    fs,
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};

use envoy_proxy_dynamic_modules_rust_sdk::{
    abi::envoy_dynamic_module_type_http_callout_init_result as Init, EnvoyHttpFilter,
};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;

use crate::config::Backend;

const COOKIE: &str = "__Host-crowdsec_captcha";
const QUERY: &str = "__crowdsec_captcha=1";
pub const MAX_FORM: usize = 32768;
type Signer = Hmac<Sha256>;

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Provider {
    Recaptcha,
    Hcaptcha,
    Turnstile,
}

struct Endpoint {
    script: &'static str,
    widget: &'static str,
    field: &'static str,
    host: &'static str,
    path: &'static str,
}

impl Provider {
    fn endpoint(self) -> Endpoint {
        match self {
            Self::Recaptcha => Endpoint {
                script: "https://www.google.com/recaptcha/api.js",
                widget: "g-recaptcha",
                field: "g-recaptcha-response",
                host: "www.google.com",
                path: "/recaptcha/api/siteverify",
            },
            Self::Hcaptcha => Endpoint {
                script: "https://js.hcaptcha.com/1/api.js",
                widget: "h-captcha",
                field: "h-captcha-response",
                host: "api.hcaptcha.com",
                path: "/siteverify",
            },
            Self::Turnstile => Endpoint {
                script: "https://challenges.cloudflare.com/turnstile/v0/api.js",
                widget: "cf-turnstile",
                field: "cf-turnstile-response",
                host: "challenges.cloudflare.com",
                path: "/turnstile/v0/siteverify",
            },
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawCaptcha {
    provider: Provider,
    cluster: Option<String>,
    backend_alias: Option<String>,
    secret_key: Option<String>,
    secret_key_file: Option<String>,
    cookie_secret: Option<String>,
    cookie_secret_file: Option<String>,
    site_key: String,
    timeout_ms: Option<u32>,
    expiration: Option<u32>,
    template: Option<String>,
}

fn secret(name: &str, inline: Option<String>, file: Option<String>) -> Result<String, String> {
    let v = match (inline, file) {
        (Some(v), None) => v,
        (None, Some(path)) => fs::read_to_string(path)
            .map_err(|_| format!("cannot read captcha.{name}_file"))?
            .trim_end_matches(['\r', '\n'])
            .to_string(),
        _ => {
            return Err(format!(
                "captcha: specify exactly one of {name} and {name}_file"
            ))
        }
    };
    if v.is_empty() || v.chars().any(char::is_control) {
        return Err(format!("invalid captcha.{name}"));
    }
    Ok(v)
}

impl RawCaptcha {
    pub fn validate(self) -> Result<Captcha, String> {
        let backend = Backend::from_options("captcha", self.cluster, self.backend_alias)?;
        let key = secret("cookie_secret", self.cookie_secret, self.cookie_secret_file)?;
        let secret_key = secret("secret_key", self.secret_key, self.secret_key_file)?;
        if key.len() < 32 || key == secret_key {
            return Err("captcha.cookie_secret must be independent and at least 32 bytes".into());
        }
        if self.site_key.is_empty()
            || !self
                .site_key
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        {
            return Err("invalid captcha.site_key".into());
        }
        let template = match self.template {
            Some(path) => fs::read_to_string(path).map_err(|_| "cannot read captcha.template")?,
            None => include_str!("captcha.html").to_string(),
        };
        if template.matches("{{form}}").count() != 1 {
            return Err("captcha.template must include {{form}} once".into());
        }
        let expiration = self.expiration.unwrap_or(3600);
        let timeout = self.timeout_ms.unwrap_or(3000);
        if timeout == 0 || expiration == 0 {
            return Err("captcha timeout_ms and expiration must be positive".into());
        }
        let signer =
            Signer::new_from_slice(key.as_bytes()).map_err(|_| "invalid captcha.cookie_secret")?;
        Ok(Captcha {
            backend,
            signer,
            secret_key,
            site_key: self.site_key,
            template,
            provider: self.provider,
            expiration: expiration.into(),
            timeout: timeout.into(),
        })
    }
}

pub struct Captcha {
    backend: Backend,
    signer: Signer,
    secret_key: String,
    site_key: String,
    template: String,
    provider: Provider,
    expiration: u64,
    timeout: u64,
}

pub struct Request {
    ip: IpAddr,
    host: String,
    uri: String,
    pub submission: bool,
    pub solved: bool,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn local_path(uri: &str) -> bool {
    uri.starts_with('/')
        && !uri.starts_with("//")
        && !uri.contains(['\\', '#'])
        && uri.bytes().all(|c| c.is_ascii_graphic())
}

impl Captcha {
    pub fn request(&self, envoy: &impl EnvoyHttpFilter, ip: IpAddr) -> Request {
        let read = |key| {
            envoy
                .get_request_header_value(key)
                .and_then(|b| std::str::from_utf8(b.as_slice()).ok().map(str::to_owned))
                .unwrap_or_default()
        };
        let uri = read(":path");
        let submission = read(":method") == "POST"
            && uri.split_once('?').is_some_and(|(_, query)| query == QUERY);
        let mut req = Request {
            ip,
            host: read(":authority").to_ascii_lowercase(),
            uri,
            submission,
            solved: false,
        };
        let time = now();
        req.solved = envoy.get_request_header_values("cookie").iter().any(|b| {
            std::str::from_utf8(b.as_slice())
                .unwrap_or_default()
                .split(';')
                .filter_map(|s| s.trim().split_once('='))
                .any(|(name, token)| name == COOKIE && self.valid(&req, "", token, time))
        });
        req
    }

    // An empty path denotes a clearance cookie. A form ticket always covers
    // a nonempty local path, so it cannot be replayed as a clearance.
    fn mac(&self, req: &Request, path: &str, expiry: u64) -> Signer {
        let mut mac = self.signer.clone();
        let input = format!(
            "v1\0{}\0{}\0{}\0{}\0{}\0{}",
            self.provider.endpoint().widget,
            self.site_key,
            req.host,
            req.ip,
            expiry,
            path
        );
        mac.update(input.as_bytes());
        mac
    }

    fn sign(&self, req: &Request, path: &str, expiry: u64) -> String {
        let tag = self.mac(req, path, expiry).finalize().into_bytes();
        format!("{}.{}", expiry, hex::encode(tag))
    }

    fn valid(&self, req: &Request, path: &str, value: &str, time: u64) -> bool {
        let Some((timestamp, tag)) = value.split_once('.') else {
            return false;
        };
        let (Ok(expiry), Ok(bytes)) = (
            timestamp.parse::<u64>(),
            <[u8; 32] as hex::FromHex>::from_hex(tag),
        ) else {
            return false;
        };
        expiry > time
            && expiry - time
                <= if path.is_empty() {
                    self.expiration
                } else {
                    300
                }
            && self.mac(req, path, expiry).verify_slice(&bytes).is_ok()
    }

    fn ticket(&self, req: &Request, path: &str, time: u64) -> String {
        format!(
            "{}.{}",
            hex::encode(path),
            self.sign(req, path, time.saturating_add(300))
        )
    }

    pub fn page(&self, envoy: &mut impl EnvoyHttpFilter, req: &Request, path: Option<&str>) {
        let uri = path.unwrap_or(&req.uri);
        if !local_path(uri) || req.host.is_empty() {
            return crate::remediation::deny(envoy, 403, "crowdsec_captcha_bad_path");
        }
        let endpoint = self.provider.endpoint();
        let form = format!(
            r#"<form method="post" action="?{QUERY}">
<input type="hidden" name="ticket" value="{}">
<div class="{}" data-sitekey="{}"></div>
<button type="submit">Continue</button>
</form>
<script src="{}" async defer></script>"#,
            self.ticket(req, uri, now()),
            endpoint.widget,
            self.site_key,
            endpoint.script
        );
        let html = self.template.replace("{{form}}", &form);
        envoy.send_response(
            403,
            &[
                ("content-type", b"text/html; charset=utf-8"),
                ("cache-control", b"no-store"),
                ("referrer-policy", b"no-referrer"),
            ],
            Some(html.as_bytes()),
            Some("crowdsec_captcha"),
        );
    }

    pub fn parse_form(&self, req: &Request, body: &[u8], time: u64) -> Option<(String, String)> {
        let mut ticket = None;
        let mut token = None;
        let field = self.provider.endpoint().field;
        for (k, v) in form_urlencoded::parse(body) {
            match k.as_ref() {
                "ticket" if ticket.is_none() => ticket = Some(v),
                name if name == field && token.is_none() => token = Some(v),
                name if name == field || name == "ticket" => return None,
                _ => {}
            }
        }
        let ticket = ticket?;
        let (target, sig) = ticket.split_once('.')?;
        let path = String::from_utf8(hex::decode(target).ok()?).ok()?;
        if !local_path(&path)
            || path.split('?').next() != req.uri.split('?').next()
            || !self.valid(req, &path, sig, time)
        {
            return None;
        }
        Some((path, token.unwrap_or_default().into_owned()))
    }

    pub fn verify(
        &self,
        envoy: &mut impl EnvoyHttpFilter,
        req: &Request,
        token: &str,
    ) -> Option<u64> {
        let cluster = self.backend.resolve(envoy).ok()?;
        let endpoint = self.provider.endpoint();
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("secret", &self.secret_key)
            .append_pair("response", token)
            .append_pair("remoteip", &req.ip.to_string());
        if matches!(self.provider, Provider::Hcaptcha) {
            form.append_pair("sitekey", &self.site_key);
        }
        let data = form.finish();
        let headers: &[(&str, &[u8])] = &[
            (":method", b"POST"),
            (":path", endpoint.path.as_bytes()),
            ("host", endpoint.host.as_bytes()),
            ("content-type", b"application/x-www-form-urlencoded"),
        ];
        let (result, id) =
            envoy.send_http_callout(&cluster, headers, Some(data.as_bytes()), self.timeout);
        (result == Init::Success).then_some(id)
    }

    pub fn accepted(&self, req: &Request, body: &[u8]) -> Result<bool, ()> {
        #[derive(Deserialize)]
        struct Answer {
            success: bool,
            hostname: Option<String>,
        }
        let response = serde_json::from_slice::<Answer>(body).map_err(|_| ())?;
        let host = req.host.split(':').next().unwrap_or_default();
        Ok(response.success
            && !host.is_empty()
            && response
                .hostname
                .is_some_and(|s| s.eq_ignore_ascii_case(host)))
    }

    pub fn success(&self, envoy: &mut impl EnvoyHttpFilter, req: &Request, path: &str) {
        let signed = self.sign(req, "", now().saturating_add(self.expiration));
        let cookie = format!(
            "{COOKIE}={signed}; Max-Age={}; Path=/; HttpOnly; Secure; SameSite=Lax",
            self.expiration
        );
        envoy.send_response(
            303,
            &[
                ("location", path.as_bytes()),
                ("set-cookie", cookie.as_bytes()),
                ("cache-control", b"no-store"),
            ],
            None,
            Some("crowdsec_captcha_solved"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(provider: Provider) -> (Captcha, Request) {
        let cfg = RawCaptcha {
            provider,
            cluster: Some("test".into()),
            backend_alias: None,
            secret_key: Some("secret".into()),
            secret_key_file: None,
            cookie_secret: Some("only-for-tests".repeat(4)),
            cookie_secret_file: None,
            site_key: "test".into(),
            timeout_ms: None,
            expiration: Some(60),
            template: None,
        }
        .validate()
        .unwrap();
        let req = Request {
            ip: "2001:db8::1".parse().unwrap(),
            host: "site.test:8443".into(),
            uri: "/app?__crowdsec_captcha=1".into(),
            solved: false,
            submission: true,
        };
        (cfg, req)
    }

    #[test]
    fn clearance_bound_to_address_host_and_expiry() {
        let (cfg, mut r) = setup(Provider::Turnstile);
        let tag = cfg.sign(&r, "", 160);
        assert!(cfg.valid(&r, "", &tag, 100));
        assert!(!cfg.valid(&r, "", &tag, 160));
        assert!(!cfg.valid(&r, "", &tag.replace("160.", "159."), 100));
        assert!(!cfg.valid(&r, "", &cfg.sign(&r, "/app", 160), 100));
        r.host = "other.test".into();
        assert!(!cfg.valid(&r, "", &tag, 100));
        r.host = "site.test:8443".into();
        r.ip = "2001:db8::2".parse().unwrap();
        assert!(!cfg.valid(&r, "", &tag, 100));
    }

    #[test]
    fn provider_fields_and_signed_redirect() {
        for (provider, field) in [
            (Provider::Recaptcha, "g-recaptcha-response"),
            (Provider::Hcaptcha, "h-captcha-response"),
            (Provider::Turnstile, "cf-turnstile-response"),
        ] {
            let (cfg, req) = setup(provider);
            let form = |path| format!("ticket={}&{field}=a%2B%26", cfg.ticket(&req, path, 100));
            let original = "/app?a=1&b=2";
            assert_eq!(
                cfg.parse_form(&req, form(original).as_bytes(), 101),
                Some((original.into(), "a+&".into()))
            );
            assert!(cfg
                .parse_form(&req, form(original).as_bytes(), 400)
                .is_none());
            for path in ["//evil.test", "/\\evil.test", "/app\nX: y", "/other"] {
                assert!(cfg.parse_form(&req, form(path).as_bytes(), 101).is_none());
            }
            assert!(cfg
                .accepted(&req, br#"{"success":true,"hostname":"site.test"}"#)
                .unwrap());
            assert!(!cfg
                .accepted(&req, br#"{"success":true,"hostname":"other.test"}"#)
                .unwrap());
            assert!(!cfg.accepted(&req, br#"{"success":true}"#).unwrap());
        }
    }
}
