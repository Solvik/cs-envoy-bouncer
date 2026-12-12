use std::{fs, sync::Arc, time::Duration};

use crate::decisions::live::LiveCache;
use envoy_proxy_dynamic_modules_rust_sdk::{
    abi::envoy_dynamic_module_type_metadata_source as Metadata, EnvoyHttpFilter,
};
use serde::{de::DeserializeOwned, Deserialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    #[default]
    Ban,
    Captcha,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Failure {
    Passthrough,
    Deny,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Startup {
    #[default]
    Passthrough,
    Deny,
    Wait,
}

pub struct Config {
    pub access_metadata: bool,
    pub timer: Option<crate::deadlines::Timer>,
    pub lapi: Option<Lapi>,
    pub appsec: Option<AppSec>,
    pub ban: Ban,
    pub metrics: crate::metrics::Settings,
    pub captcha: Option<crate::captcha::Captcha>,
    pub fallback_remediation: Action,
    excluded_locations: Vec<String>,
}

pub enum Lapi {
    Stream(Stream),
    Live(Live),
}

impl Lapi {
    fn key(&self) -> &Arc<str> {
        match self {
            Self::Stream(s) => &s.key,
            Self::Live(l) => &l.key,
        }
    }
}

#[derive(Clone)]
pub struct Stream {
    pub cluster: Arc<str>,
    pub key: Arc<str>,
    pub update_frequency: Duration,
    pub timeout_ms: u64,
    pub startup_action: Startup,
    pub startup_timeout: Duration,
    pub failure_action: Failure,
}

pub struct Live {
    pub backend: Backend,
    pub key: Arc<str>,
    pub timeout_ms: u64,
    pub expiration: Expiration,
    pub failure_action: Failure,
    pub cache: Arc<LiveCache>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Expiration {
    Both(u32),
    Separate { allow: u32, deny: u32 },
}

impl Expiration {
    pub fn ttl(self, denied: bool) -> Duration {
        let seconds = match self {
            Self::Both(value) => value,
            Self::Separate { allow, deny } => {
                if denied {
                    deny
                } else {
                    allow
                }
            }
        };
        Duration::from_secs(seconds.into())
    }
}

#[derive(Clone, Hash, Eq, PartialEq)]
pub enum Backend {
    Cluster(Arc<str>),
    Alias(String),
}

impl Backend {
    pub fn from_options(
        section: &str,
        cluster: Option<String>,
        alias: Option<String>,
    ) -> Result<Self, String> {
        match (cluster, alias) {
            (Some(name), None) if valid_name(&name) => Ok(Self::Cluster(name.into())),
            (None, Some(name)) if valid_name(&name) => Ok(Self::Alias(name)),
            _ => Err(format!(
                "{section}: specify exactly one of cluster and backend_alias"
            )),
        }
    }

    pub fn resolve(&self, envoy: &impl EnvoyHttpFilter) -> Result<Arc<str>, &'static str> {
        match self {
            Self::Cluster(name) => Ok(name.clone()),
            Self::Alias(alias) => envoy
                .get_metadata_string(
                    Metadata::Route,
                    "gateway.envoyproxy.io/extension-backends",
                    alias,
                )
                .and_then(|b| {
                    std::str::from_utf8(b.as_slice())
                        .ok()
                        .filter(|s| valid_name(s))
                        .map(Arc::from)
                })
                .ok_or("missing route backend"),
        }
    }
}

pub struct AppSec {
    pub path: String,
    pub internal_path: String,
    pub reserve_internal_path: bool,
    pub backend: Backend,
    pub key: Arc<str>,
    pub max_body_bytes: u64,
    pub timeout_ms: u64,
    pub send_timeout: Option<Duration>,
    pub process_timeout: Option<Duration>,
    pub always_send: bool,
    pub failure_action: Failure,
}

pub struct Ban {
    pub status_code: u32,
    pub html: String,
    pub redirect_location: Option<String>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Route {
    pub enabled: bool,
    pub lapi: bool,
    pub appsec: bool,
    pub reserve_internal_path: bool,
}

impl Default for Route {
    fn default() -> Self {
        Self {
            enabled: true,
            lapi: true,
            appsec: true,
            reserve_internal_path: true,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct RawConfig {
    access_metadata: bool,
    lapi: Option<RawLapi>,
    appsec: Option<RawAppSec>,
    ban: RawBan,
    metrics: crate::metrics::Settings,
    captcha: Option<crate::captcha::RawCaptcha>,
    fallback_remediation: Action,
    excluded_locations: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLapi {
    cluster: Option<String>,
    backend_alias: Option<String>,
    cache_expiration: Option<Expiration>,
    api_key: Option<String>,
    api_key_file: Option<String>,
    mode: Option<String>,
    update_frequency: Option<u32>,
    timeout_ms: Option<u32>,
    startup_action: Option<Startup>,
    startup_timeout_ms: Option<u32>,
    failure_action: Option<Failure>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAppSec {
    path: Option<String>,
    internal_path: Option<String>,
    reserve_internal_path: Option<bool>,
    cluster: Option<String>,
    backend_alias: Option<String>,
    api_key: Option<String>,
    api_key_file: Option<String>,
    max_body_bytes: Option<u32>,
    timeout_ms: Option<u32>,
    send_timeout_ms: Option<u32>,
    process_timeout_ms: Option<u32>,
    always_send: Option<bool>,
    failure_action: Option<Failure>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawBan {
    status_code: Option<u32>,
    template: Option<String>,
    redirect_location: Option<String>,
}

// Do not include serde's raw error: type mismatches can echo secret values.
pub fn parse_json<T: DeserializeOwned>(input: &[u8]) -> Result<T, String> {
    let mut de = serde_json::Deserializer::from_slice(input);
    let value = serde_path_to_error::deserialize(&mut de).map_err(|e| {
        format!(
            "invalid configuration at {} (line {}, column {})",
            e.path(),
            e.inner().line(),
            e.inner().column()
        )
    })?;
    de.end()
        .map_err(|_| "unexpected data after configuration")?;
    Ok(value)
}

fn key(
    section: &str,
    inline: Option<String>,
    file: Option<String>,
    inherited: Option<&Lapi>,
) -> Result<Arc<str>, String> {
    let value = match (inline, file) {
        (None, None) => {
            return inherited
                .map(|l| l.key().clone())
                .ok_or_else(|| format!("{section}: missing api_key or api_key_file"))
        }
        (Some(value), None) => value,
        (None, Some(path)) => fs::read_to_string(path)
            .map_err(|_| format!("{section}: cannot read api_key_file"))?
            .trim_end_matches(['\r', '\n'])
            .to_owned(),
        _ => {
            return Err(format!(
                "{section}: specify exactly one of api_key and api_key_file"
            ))
        }
    };
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("{section}: invalid API key"));
    }
    Ok(value.into())
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic())
}

impl RawLapi {
    fn validate(self) -> Result<Lapi, String> {
        let backend = Backend::from_options("lapi", self.cluster, self.backend_alias)?;
        let key = key("lapi", self.api_key, self.api_key_file, None)?;
        let failure_action = self.failure_action.unwrap_or(Failure::Passthrough);
        match self.mode.as_deref().unwrap_or("stream") {
            "live" => {
                if self.update_frequency.is_some()
                    || self.startup_action.is_some()
                    || self.startup_timeout_ms.is_some()
                {
                    return Err(
                        "lapi.update_frequency and startup_action apply only to stream mode".into(),
                    );
                }
                let timeout = self.timeout_ms.unwrap_or(200);
                if timeout == 0 {
                    return Err("lapi.timeout_ms must be positive".into());
                }
                return Ok(Lapi::Live(Live {
                    cache: LiveCache::shared(&backend, &key),
                    backend,
                    key,
                    timeout_ms: timeout.into(),
                    expiration: self.cache_expiration.unwrap_or(Expiration::Both(1)),
                    failure_action,
                }));
            }
            "stream" => {}
            _ => return Err("lapi.mode must be stream or live".into()),
        }
        let Backend::Cluster(cluster) = backend else {
            return Err("lapi.cluster is required in stream mode".into());
        };
        if self.cache_expiration.is_some() {
            return Err("lapi.cache_expiration applies only to live mode".into());
        }
        let frequency = self.update_frequency.unwrap_or(10);
        if self.startup_timeout_ms.is_some()
            && (self.startup_action != Some(Startup::Wait) || self.startup_timeout_ms == Some(0))
        {
            return Err(
                "lapi.startup_timeout_ms requires startup_action=wait and a positive value".into(),
            );
        }
        let timeout = self.timeout_ms.unwrap_or(30_000);
        if frequency == 0 || timeout == 0 {
            return Err("lapi.update_frequency and lapi.timeout_ms must be positive".into());
        }
        Ok(Lapi::Stream(Stream {
            cluster,
            key,
            update_frequency: Duration::from_secs(frequency.into()),
            timeout_ms: timeout.into(),
            startup_action: self.startup_action.unwrap_or_default(),
            startup_timeout: Duration::from_millis(self.startup_timeout_ms.unwrap_or(1000).into()),
            failure_action,
        }))
    }
}

impl RawAppSec {
    fn validate(self, lapi: Option<&Lapi>) -> Result<AppSec, String> {
        let backend = Backend::from_options("appsec", self.cluster, self.backend_alias)?;
        let path = self.path.unwrap_or_else(|| "/".into());
        if !valid_name(&path)
            || !path.starts_with('/')
            || path.starts_with("//")
            || path.contains(['?', '#', '\\'])
        {
            return Err("appsec.path must be an absolute path without a query".into());
        }
        let limit = self.max_body_bytes.unwrap_or(64 * 1024 * 1024);
        let timeout = self.timeout_ms.unwrap_or(30_000);
        if limit == 0 || timeout == 0 {
            return Err("appsec.max_body_bytes and appsec.timeout_ms must be positive".into());
        }
        if self.send_timeout_ms == Some(0) || self.process_timeout_ms == Some(0) {
            return Err("AppSec phase timeouts must be positive".into());
        }
        let internal_path = self
            .internal_path
            .unwrap_or_else(|| "/crowdsec-internal/challenge/".into());
        if internal_path.len() < 2
            || !internal_path.starts_with('/')
            || !internal_path.ends_with('/')
        {
            return Err("appsec.internal_path must start and end with '/' and not be '/'".into());
        }
        Ok(AppSec {
            path,
            internal_path,
            reserve_internal_path: self.reserve_internal_path.unwrap_or(true),
            backend,
            key: key("appsec", self.api_key, self.api_key_file, lapi)?,
            max_body_bytes: limit.into(),
            timeout_ms: timeout.into(),
            send_timeout: self
                .send_timeout_ms
                .map(|n| Duration::from_millis(n.into())),
            process_timeout: self
                .process_timeout_ms
                .map(|n| Duration::from_millis(n.into())),
            always_send: self.always_send.unwrap_or(false),
            failure_action: self.failure_action.unwrap_or(Failure::Deny),
        })
    }
}

impl Config {
    pub fn parse(input: &[u8]) -> Result<Self, String> {
        let raw: RawConfig = parse_json(input)?;
        let lapi = raw.lapi.map(RawLapi::validate).transpose()?;
        let appsec = raw.appsec.map(|s| s.validate(lapi.as_ref())).transpose()?;
        if lapi.is_none() && appsec.is_none() {
            return Err("configure lapi, appsec or both".into());
        }
        if raw
            .excluded_locations
            .iter()
            .any(|s| !s.starts_with('/') || s.contains(['?', '#']))
        {
            return Err("excluded_locations must contain absolute paths without queries".into());
        }
        let status_code = raw.ban.status_code.unwrap_or(403);
        if !(400..=599).contains(&status_code) {
            return Err("ban.status_code must be between 400 and 599".into());
        }
        if let Some(location) = &raw.ban.redirect_location {
            if !valid_name(location)
                || !(location.starts_with('/')
                    || location.starts_with("https://")
                    || location.starts_with("http://"))
            {
                return Err("invalid ban.redirect_location".into());
            }
        }
        let html = match raw.ban.template {
            Some(path) => fs::read_to_string(path).map_err(|_| "cannot read ban.template")?,
            None => include_str!("ban.html").to_owned(),
        };
        let timed = matches!(&lapi, Some(Lapi::Stream(s)) if s.startup_action == Startup::Wait)
            || appsec
                .as_ref()
                .is_some_and(|a| a.send_timeout.is_some() || a.process_timeout.is_some());
        Ok(Self {
            access_metadata: raw.access_metadata,
            timer: timed.then(crate::deadlines::Timer::new).transpose()?,
            lapi,
            appsec,
            captcha: raw.captcha.map(|c| c.validate()).transpose()?,
            metrics: raw.metrics,
            ban: Ban {
                status_code,
                html,
                redirect_location: raw.ban.redirect_location,
            },
            fallback_remediation: raw.fallback_remediation,
            excluded_locations: raw.excluded_locations,
        })
    }

    pub fn internal(&self, uri: &[u8]) -> bool {
        let path = uri.split(|&b| b == b'?').next().unwrap_or_default();
        self.appsec
            .as_ref()
            .is_some_and(|a| path.starts_with(a.internal_path.as_bytes()))
    }

    pub fn excluded(&self, uri: &[u8]) -> bool {
        let path = uri.split(|&b| b == b'?').next().unwrap_or_default();
        self.excluded_locations.iter().any(|s| s.as_bytes() == path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserve_internal_path_defaults_true() {
        let c = Config::parse(br#"{"appsec":{"cluster":"a","api_key":"k"}}"#).unwrap();
        assert!(c.appsec.unwrap().reserve_internal_path);
        let c = Config::parse(
            br#"{"appsec":{"cluster":"a","api_key":"k","reserve_internal_path":false}}"#,
        )
        .unwrap();
        assert!(!c.appsec.unwrap().reserve_internal_path);
        assert!(parse_json::<Route>(b"{}").unwrap().reserve_internal_path);
        let r = parse_json::<Route>(br#"{"reserve_internal_path":false}"#).unwrap();
        assert!(!r.reserve_internal_path && r.enabled && r.lapi && r.appsec);
    }

    #[test]
    fn internal_path_prefix_matching() {
        let c = Config::parse(br#"{"appsec":{"cluster":"a","api_key":"k"}}"#).unwrap();
        assert!(c.internal(b"/crowdsec-internal/challenge/challenge.js?v=3"));
        assert!(c.internal(b"/crowdsec-internal/challenge/submit"));
        assert!(!c.internal(b"/crowdsec-internal/challengeX"));
        assert!(!c.internal(b"/app/crowdsec-internal/challenge/x"));
        let lapi_only = Config::parse(br#"{"lapi":{"cluster":"l","api_key":"k"}}"#).unwrap();
        assert!(!lapi_only.internal(b"/crowdsec-internal/challenge/submit"));
        for bad in ["nope", "nope/", "/", "/nope"] {
            let raw =
                format!(r#"{{"appsec":{{"cluster":"a","api_key":"k","internal_path":"{bad}"}}}}"#);
            assert!(Config::parse(raw.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn sensible_defaults_and_shared_key() {
        let c = Config::parse(
            br#"{"lapi":{"cluster":"l","api_key":"test"},"appsec":{"backend_alias":"a"}}"#,
        )
        .unwrap();
        let Some(Lapi::Stream(l)) = c.lapi else {
            panic!("expected stream mode")
        };
        let a = c.appsec.unwrap();
        assert_eq!(l.update_frequency, Duration::from_secs(10));
        assert_eq!(l.startup_action, Startup::Passthrough);
        assert!(Arc::ptr_eq(&a.key, &l.key));
        assert_eq!(a.failure_action, Failure::Deny);
        assert_eq!(c.ban.status_code, 403);
    }

    #[test]
    fn invalid_config_never_echoes_a_key() {
        for input in [
            r#"{}"#,
            r#"{"lapi":{"api_key":"secret","cluster":"a","mode":"liv"}}"#,
            r#"{"lapi":{"api_key":"secret","cluster":"a","mode":"live","timeout_ms":0}}"#,
            r#"{"lapi":{"api_key":"secret","cluster":"a","mode":"live","cache_expiration":{"allow":3}}}"#,
            r#"{"lapi":{"api_key":"secret","backend_alias":"a"}}"#,
            r#"{"lapi":{"api_key":"secret","cluster":"a","mode":"live","update_frequency":1}}"#,
            r#"{"lapi":{"api_key":"secret","cluster":"a","update_frequency":0}}"#,
            r#"{"appsec":{"api_key":"secret","cluster":"c","backend_alias":"a"}}"#,
            r#"{"appsec":{"api_key":"secret","cluster":"c","max_body_bytes":"secret"}}"#,
            r#"{"appsec":{"api_key":"secret","cluster":"c","fail_open":true}}"#,
            r#"{"appsec":{"api_key":"secret","cluster":"c","path":"//other/"}}"#,
            r#"{"appsec":{"api_key":"secret","cluster":"c","send_timeout_ms":0}}"#,
            r#"{"lapi":{"api_key":"secret","cluster":"a","startup_action":"wait","startup_timeout_ms":0}}"#,
            r#"{"appsec":{"api_key":"secret\n","cluster":"c"}}"#,
            r#"{"appsec":{"cluster":"c"}}"#,
            r#"{"appsec":{"cluster":"c","api_key":"secret"},"ban":{"status_code":200}}"#,
            r#"{"lapi":{"api_key":"secret","cluster":"c"}} {}"#,
        ] {
            let err = Config::parse(input.as_bytes()).err().unwrap();
            assert!(!err.contains("secret"));
        }
    }

    #[test]
    fn exclusions_are_exact_and_ignore_query() {
        let c = Config::parse(
            br#"{"appsec":{"api_key":"test","cluster":"appsec"},"excluded_locations":["/health"]}"#,
        )
        .unwrap();
        assert!(c.excluded(b"/health?probe=1"));
        assert!(!c.excluded(b"/health/private"));
        assert!(!c.excluded(b"/healthy"));
    }
}
