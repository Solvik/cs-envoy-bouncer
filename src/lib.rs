//! CrowdSec HTTP filter for Envoy dynamic modules.
mod appsec;
mod captcha;
mod config;
mod deadlines;
mod decisions;
mod filter;
mod metrics;
mod remediation;
mod shared;

use std::{any::Any, sync::Arc};

use envoy_proxy_dynamic_modules_rust_sdk::*;

use config::{Config, Lapi, Route};
use decisions::Subscription;

declare_init_functions!(init, new_config, new_route);

fn init() -> bool {
    true
}

fn new_route(_: &str, bytes: &[u8]) -> Option<Box<dyn Any>> {
    match config::parse_json::<Route>(bytes) {
        Ok(route) => Some(Box::new(route)),
        Err(reason) => {
            envoy_log_error!("crowdsec: invalid route configuration: {}", reason);
            None
        }
    }
}

fn new_config<C: EnvoyHttpFilterConfig, E: EnvoyHttpFilter>(
    envoy: &mut C,
    _: &str,
    bytes: &[u8],
) -> Option<Box<dyn HttpFilterConfig<E>>> {
    let config = Config::parse(bytes)
        .map_err(|reason| {
            envoy_log_error!("crowdsec: {}", reason);
        })
        .ok()?;
    let subscription = match &config.lapi {
        Some(Lapi::Stream(settings)) => Some(
            Subscription::register(settings, envoy.new_scheduler())
                .map_err(|reason| {
                    envoy_log_error!("crowdsec: {}", reason);
                })
                .ok()?,
        ),
        _ => None,
    };
    let reporter = metrics::Reporter::new(envoy, &config)
        .map_err(|why| {
            envoy_log_error!("crowdsec: {}", why);
        })
        .ok()?;
    let counters = metrics::Counters::new(envoy, reporter.as_ref()).or_else(|| {
        envoy_log_error!("crowdsec: failed to define Envoy counters");
        None
    })?;
    Some(Box::new(FilterConfig {
        reporter,
        counters,
        config: Arc::new(config),
        subscription,
    }))
}

fn status(headers: &[(EnvoyBuffer, EnvoyBuffer)]) -> u16 {
    headers
        .iter()
        .find(|(k, _)| k.as_slice() == b":status")
        .and_then(|(_, v)| std::str::from_utf8(v.as_slice()).ok()?.parse().ok())
        .unwrap_or_default()
}

struct FilterConfig {
    reporter: Option<metrics::Reporter>,
    counters: metrics::Counters,
    config: Arc<Config>,
    subscription: Option<Subscription>,
}

impl<E: EnvoyHttpFilter> HttpFilterConfig<E> for FilterConfig {
    fn new_http_filter(&self, _: &mut E) -> Box<dyn HttpFilter<E>> {
        Box::new(filter::Filter::new(
            self.config.clone(),
            self.counters.clone(),
            self.subscription.as_ref().map(|s| s.cache.clone()),
        ))
    }

    fn on_scheduled(&self, envoy: &mut EnvoyHttpFilterConfigImpl, event: u64) {
        if event == metrics::EVENT {
            if let Some(r) = &self.reporter {
                r.send(
                    envoy,
                    &self.config,
                    self.subscription.as_ref().map(|s| s.cache.as_ref()),
                );
            }
        } else if let Some(s) = &self.subscription {
            s.poll(envoy);
        }
    }

    fn on_http_callout_done(
        &self,
        envoy: &mut EnvoyHttpFilterConfigImpl,
        id: u64,
        result: abi::envoy_dynamic_module_type_http_callout_result,
        headers: Option<&[(EnvoyBuffer, EnvoyBuffer)]>,
        _: Option<&[EnvoyBuffer]>,
    ) {
        if let Some(r) = &self.reporter {
            let success = result == abi::envoy_dynamic_module_type_http_callout_result::Success
                && headers.is_some_and(|h| (200..300).contains(&status(h)));
            if !success {
                self.counters.config_error(envoy, "metrics");
            }
            r.complete(id, success);
        }
    }

    fn on_http_stream_headers(
        &self,
        _: &mut EnvoyHttpFilterConfigImpl,
        handle: u64,
        headers: &[(EnvoyBuffer, EnvoyBuffer)],
        _: bool,
    ) {
        if let Some(s) = &self.subscription {
            s.headers(handle, status(headers));
        }
    }

    fn on_http_stream_data(
        &self,
        _: &mut EnvoyHttpFilterConfigImpl,
        handle: u64,
        data: &[EnvoyBuffer],
        _: bool,
    ) {
        if let Some(s) = &self.subscription {
            s.data(handle, data);
        }
    }

    fn on_http_stream_complete(&self, envoy: &mut EnvoyHttpFilterConfigImpl, handle: u64) {
        if let Some(s) = &self.subscription {
            s.finish(handle, false);
            if s.cache.failed() {
                self.counters.config_error(envoy, "lapi");
            }
        }
    }

    fn on_http_stream_reset(
        &self,
        envoy: &mut EnvoyHttpFilterConfigImpl,
        handle: u64,
        _: abi::envoy_dynamic_module_type_http_stream_reset_reason,
    ) {
        if let Some(s) = &self.subscription {
            s.finish(handle, true);
            self.counters.config_error(envoy, "lapi");
        }
    }
}

fn callout_body(chunks: &[EnvoyBuffer], limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut body = Vec::new();
    for chunk in chunks {
        if chunk.as_slice().len() > limit - body.len() {
            return Err("callout response too large");
        }
        body.extend_from_slice(chunk.as_slice());
    }
    Ok(body)
}
