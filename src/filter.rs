use std::cell::{Cell, OnceCell, RefCell};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use envoy_proxy_dynamic_modules_rust_sdk::{
    abi::{
        envoy_dynamic_module_type_attribute_id as Attribute,
        envoy_dynamic_module_type_http_callout_result as Callout,
        envoy_dynamic_module_type_http_stream_reset_reason as ResetReason,
        envoy_dynamic_module_type_on_http_filter_request_body_status as Body,
        envoy_dynamic_module_type_on_http_filter_request_headers_status as Headers,
        envoy_dynamic_module_type_on_http_filter_request_trailers_status as Trailers,
    },
    envoy_log_debug, envoy_log_warn, EnvoyBuffer, EnvoyHttpFilter, HttpFilter,
};

use crate::{
    appsec::{self, Outcome, Page},
    captcha,
    config::{Action, Config, Failure, Lapi, Route, Startup},
    decisions::{live::Query, Cache, Decision},
    remediation, status,
};

fn client_ip(raw: &[u8]) -> Option<IpAddr> {
    let source = std::str::from_utf8(raw).ok()?;
    // An IPv6 zone id (`%eth0`, or `%25eth0` URL-encoded) runs up to the closing
    // bracket, or to the end of an unbracketed address. It is only valid on IPv6.
    let (cleaned, zoned) = match source.find('%') {
        Some(at) => {
            let end = source[at..].find(']').map_or(source.len(), |i| at + i);
            (format!("{}{}", &source[..at], &source[end..]), true)
        }
        None => (source.to_owned(), false),
    };
    let ip = cleaned
        .parse::<IpAddr>()
        .or_else(|_| cleaned.parse::<SocketAddr>().map(|a| a.ip()))
        .ok()?;
    if zoned && !ip.is_ipv6() {
        return None;
    }
    Some(ip.to_canonical())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Remedy {
    Allow,
    Captcha,
    Challenge,
    Ban,
}

/// The challenge prefix is reserved only when the path matches and neither the
/// filter-level nor the route-level `reserve_internal_path` switch is off.
fn reserved(internal: bool, filter: bool, route: bool) -> bool {
    internal && filter && route
}

// Only the interstitial served to a visitor counts as dropped. A challenge
// answered under the reserved prefix is engine traffic (assets, submit).
fn counts_as_dropped(remedy: Remedy, internal: bool) -> bool {
    !(remedy == Remedy::Challenge && internal)
}

// The AppSec status applies only when the LAPI did not itself ban.
fn ban_status(lapi: Option<Action>, appsec_status: Option<u32>) -> Option<u32> {
    match lapi {
        Some(Action::Ban) => None,
        _ => appsec_status,
    }
}

fn combine(lapi: Option<Action>, appsec: &Outcome, captcha_solved: bool) -> Remedy {
    let rank = |r| match r {
        Remedy::Allow => 0,
        Remedy::Captcha => 1,
        Remedy::Challenge => 2,
        Remedy::Ban => 3,
    };
    let from_action = |a| match a {
        Action::Ban => Remedy::Ban,
        Action::Captcha => Remedy::Captcha,
    };
    let lapi = lapi.map_or(Remedy::Allow, from_action);
    let appsec = match appsec {
        Outcome::Allow => Remedy::Allow,
        Outcome::Act(a) => from_action(*a),
        Outcome::Challenge(_) => Remedy::Challenge,
    };
    match if rank(lapi) >= rank(appsec) {
        lapi
    } else {
        appsec
    } {
        Remedy::Captcha if captcha_solved => Remedy::Allow,
        r => r,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Pass,
    WaitingStartup,
    WaitingLive,
    CaptchaForm,
    Verifying,
    Inspecting,
    Stopped,
}

pub struct Filter {
    config: Arc<Config>,
    cache: Option<Arc<Cache>>,
    counters: crate::metrics::Counters,
    ip: Cell<Option<IpAddr>>,
    origin: OnceCell<Arc<str>>,
    state: Cell<State>,
    inspect: Cell<bool>,
    internal: Cell<bool>,
    startup_deadline: OnceCell<Instant>,
    alarm: RefCell<Option<crate::deadlines::Alarm>>,
    captcha: OnceCell<captcha::Request>,
    form: RefCell<Vec<u8>>,
    target: OnceCell<String>,
    paused: Cell<bool>,
    lapi_action: Cell<Option<Action>>,
    stream: Cell<Option<u64>>,
    live: RefCell<Option<Query>>,
    callout: Cell<Option<u64>>,
    received: Cell<u64>,
    end_seen: Cell<bool>,
    upload_complete: Cell<bool>,
    response: RefCell<appsec::Response>,
    appsec_ban_status: Cell<Option<u32>>,
    challenge: RefCell<Option<Page>>,
}

impl Filter {
    pub fn new(
        config: Arc<Config>,
        counters: crate::metrics::Counters,
        cache: Option<Arc<Cache>>,
    ) -> Self {
        Self {
            config,
            cache,
            counters,
            ip: Cell::new(None),
            origin: OnceCell::new(),
            state: Cell::new(State::Pass),
            inspect: Cell::new(false),
            internal: Cell::new(false),
            startup_deadline: OnceCell::new(),
            alarm: RefCell::default(),
            captcha: OnceCell::new(),
            form: RefCell::default(),
            target: OnceCell::new(),
            paused: Cell::new(false),
            lapi_action: Cell::new(None),
            stream: Cell::new(None),
            live: RefCell::default(),
            callout: Cell::new(None),
            received: Cell::new(0),
            end_seen: Cell::new(false),
            upload_complete: Cell::new(false),
            response: RefCell::default(),
            appsec_ban_status: Cell::new(None),
            challenge: RefCell::default(),
        }
    }

    fn accepts(&self, handle: u64) -> bool {
        self.state.get() == State::Inspecting && self.stream.get().is_none_or(|id| id == handle)
    }

    fn metadata(&self, envoy: &mut impl EnvoyHttpFilter, key: &str, value: &str) {
        if self.config.access_metadata {
            envoy.set_dynamic_metadata_string("crowdsec", key, value);
        }
    }

    fn appsec(&self) -> Option<&crate::config::AppSec> {
        self.config.appsec.as_ref().filter(|_| self.inspect.get())
    }

    fn cancel(&self, envoy: &mut impl EnvoyHttpFilter) {
        self.alarm.take();
        if let Some(handle) = self.stream.take() {
            // SAFETY: take the active handle before a possible synchronous reset.
            // Terminal callbacks clear it before taking any other action.
            unsafe { envoy.reset_http_stream(handle) };
        }
    }

    fn reject(&self, envoy: &mut impl EnvoyHttpFilter, code: u32, details: &str) {
        self.metadata(envoy, "result", details);
        self.state.set(State::Stopped);
        self.cancel(envoy);
        remediation::deny(envoy, code, details);
    }

    fn decide(&self, envoy: &mut impl EnvoyHttpFilter, outcome: Outcome) {
        self.alarm.take();
        let solved = self.captcha.get().is_some_and(|r| r.solved);
        let remedy = combine(self.lapi_action.get(), &outcome, solved);
        if let Outcome::Challenge(page) = outcome {
            *self.challenge.borrow_mut() = Some(page);
        }
        if remedy == Remedy::Allow && self.internal.get() {
            envoy_log_debug!("crowdsec: internal challenge path allowed, answering 404");
            self.state.set(State::Stopped);
            self.reject(envoy, 404, "crowdsec_challenge_not_found");
            return;
        }
        if remedy == Remedy::Allow {
            self.metadata(envoy, "result", "allow");
            self.state.set(State::Pass);
            if self.paused.replace(false) {
                envoy.continue_decoding();
            }
            return;
        }
        self.state.set(State::Stopped);
        if let Some(ip) = self.ip.get() {
            let lapi_remedy = match self.lapi_action.get() {
                Some(Action::Ban) => Remedy::Ban,
                Some(Action::Captcha) => Remedy::Captcha,
                None => Remedy::Allow,
            };
            let origin = if lapi_remedy == remedy {
                self.origin.get().map(AsRef::as_ref).unwrap_or("unknown")
            } else {
                "appsec"
            };
            let kind = match remedy {
                Remedy::Captcha if self.config.captcha.is_some() => "captcha",
                Remedy::Challenge => "challenge",
                _ => "ban",
            };
            if counts_as_dropped(remedy, self.internal.get()) {
                self.counters.dropped(envoy, ip, origin, kind);
            }
            self.metadata(envoy, "origin", origin);
            self.metadata(envoy, "result", kind);
        }
        let status = ban_status(self.lapi_action.get(), self.appsec_ban_status.get());
        match (remedy, &self.config.captcha, self.captcha.get()) {
            (Remedy::Challenge, _, _) => match self.challenge.take() {
                Some(page) => remediation::challenge(envoy, &page),
                None => remediation::ban(envoy, &self.config.ban, status),
            },
            (Remedy::Captcha, Some(cfg), Some(req)) => cfg.page(envoy, req, None),
            _ => remediation::ban(envoy, &self.config.ban, status),
        }
    }

    fn submission(&self) -> bool {
        self.captcha.get().is_some_and(|req| req.submission)
    }

    fn verify_form(&self, envoy: &mut impl EnvoyHttpFilter) {
        let (Some(cfg), Some(req)) = (&self.config.captcha, self.captcha.get()) else {
            return self.reject(envoy, 403, "crowdsec_no_captcha");
        };
        let Some((path, token)) = cfg.parse_form(req, &self.form.take(), captcha::now()) else {
            return self.reject(envoy, 403, "crowdsec_invalid_ticket");
        };
        if token.is_empty() {
            self.state.set(State::Stopped);
            return cfg.page(envoy, req, Some(&path));
        }
        self.state.set(State::Verifying);
        let _ = self.target.set(path);
        match cfg.verify(envoy, req, &token) {
            Some(id) if self.state.get() == State::Verifying => self.callout.set(Some(id)),
            None if self.state.get() == State::Verifying => {
                self.reject(envoy, 503, "crowdsec_captcha_error")
            }
            _ => {}
        }
    }

    fn verification_result(
        &self,
        envoy: &mut impl EnvoyHttpFilter,
        ok: bool,
        chunks: &[EnvoyBuffer],
    ) {
        self.state.set(State::Stopped);
        let (Some(cfg), Some(req), Some(path)) =
            (&self.config.captcha, self.captcha.get(), self.target.get())
        else {
            return self.reject(envoy, 503, "crowdsec_captcha_error");
        };
        let accepted = if ok {
            crate::callout_body(chunks, 16384)
                .map_err(|_| ())
                .and_then(|b| cfg.accepted(req, &b))
        } else {
            Err(())
        };
        match accepted {
            Ok(true) => cfg.success(envoy, req, path),
            Ok(false) => cfg.page(envoy, req, Some(path)),
            Err(()) => self.reject(envoy, 503, "crowdsec_captcha_error"),
        }
    }

    fn failed(&self, envoy: &mut impl EnvoyHttpFilter, reason: &str) {
        if self.state.get() != State::Inspecting {
            return;
        }
        self.state.set(State::Stopped);
        self.cancel(envoy);
        self.counters.error(envoy, "appsec");
        self.metadata(envoy, "appsec", "error");
        envoy_log_warn!("crowdsec: AppSec failure ({})", reason);
        if self.lapi_action.get().is_some()
            || self
                .config
                .appsec
                .as_ref()
                .is_some_and(|a| a.failure_action == Failure::Passthrough)
        {
            self.decide(envoy, Outcome::Allow);
        } else {
            self.reject(envoy, 503, "crowdsec_appsec_error");
        }
    }

    fn arm(&self, envoy: &impl EnvoyHttpFilter, deadline: Option<Instant>) {
        self.alarm.replace(
            self.config
                .timer
                .as_ref()
                .zip(deadline)
                .map(|(timer, when)| timer.at(when, envoy.new_scheduler())),
        );
    }

    fn send(&self, envoy: &mut impl EnvoyHttpFilter, chunk: &[u8], end: bool) {
        let Some(handle) = self.stream.get() else {
            return self.failed(envoy, "no active stream");
        };
        if chunk.is_empty() && !end {
            return;
        }
        self.upload_complete.set(end);
        if end && self.config.timer.is_some() {
            self.arm(
                envoy,
                self.config
                    .appsec
                    .as_ref()
                    .and_then(|a| a.process_timeout)
                    .map(|delay| Instant::now() + delay),
            );
        }
        // SAFETY: handle was obtained from start_http_stream and is cleared by
        // both terminal callbacks. No Envoy calls occur between lookup and use.
        let ok = unsafe { envoy.send_http_stream_data(handle, chunk, end) };
        if !ok {
            self.failed(envoy, "cannot send body");
        }
    }

    fn lookup(&self, envoy: &mut impl EnvoyHttpFilter, ip: IpAddr) {
        match &self.config.lapi {
            None => self.after_lapi(envoy, ip, None),
            Some(Lapi::Stream(settings)) => {
                if self.config.access_metadata {
                    self.metadata(
                        envoy,
                        "source",
                        if self.cache.as_ref().is_some_and(|c| c.ready()) {
                            "stream"
                        } else {
                            "unprimed"
                        },
                    );
                }
                if settings.startup_action == Startup::Wait
                    && self.cache.as_ref().is_some_and(|c| !c.ready())
                {
                    let now = Instant::now();
                    let deadline = *self
                        .startup_deadline
                        .get_or_init(|| now + settings.startup_timeout);
                    if now >= deadline {
                        self.counters.error(envoy, "lapi");
                        return match settings.failure_action {
                            Failure::Deny => self.reject(envoy, 503, "crowdsec_startup_timeout"),
                            Failure::Passthrough => self.after_lapi(envoy, ip, None),
                        };
                    }
                    self.state.set(State::WaitingStartup);
                    self.arm(envoy, Some(deadline.min(now + Duration::from_millis(25))));
                    return;
                }
                match self
                    .cache
                    .as_ref()
                    .ok_or(())
                    .and_then(|c| c.lookup(ip, settings, self.config.fallback_remediation))
                {
                    Ok(decision) => self.after_lapi(envoy, ip, decision),
                    Err(()) => self.reject(envoy, 503, "crowdsec_lapi_unavailable"),
                }
            }
            Some(Lapi::Live(settings)) => {
                let query = match Query::new(envoy, settings, ip, self.config.fallback_remediation)
                {
                    Ok(q) => q,
                    Err(reason) => return self.live_failure(envoy, ip, reason),
                };
                if let Some(decision) = query.cached(settings) {
                    self.metadata(envoy, "source", "cache");
                    return self.after_lapi(envoy, ip, decision);
                }
                self.metadata(envoy, "source", "live");
                self.state.set(State::WaitingLive);
                self.live.replace(Some(query.clone()));
                match query.start(envoy, settings) {
                    Ok(id) if self.state.get() == State::WaitingLive => self.callout.set(Some(id)),
                    Err(reason) if self.state.get() == State::WaitingLive => {
                        self.live.take();
                        self.live_failure(envoy, ip, reason);
                    }
                    _ => {}
                }
            }
        }
    }

    fn live_failure(&self, envoy: &mut impl EnvoyHttpFilter, ip: IpAddr, reason: &str) {
        self.counters.error(envoy, "lapi");
        envoy_log_warn!("crowdsec: live query failed ({})", reason);
        if matches!(&self.config.lapi, Some(Lapi::Live(l)) if l.failure_action == Failure::Passthrough)
        {
            self.after_lapi(envoy, ip, None);
        } else {
            self.reject(envoy, 503, "crowdsec_lapi_unavailable");
        }
    }

    fn after_lapi(&self, envoy: &mut impl EnvoyHttpFilter, ip: IpAddr, decision: Option<Decision>) {
        if let Some(d) = decision {
            let action = d.action.unwrap_or(self.config.fallback_remediation);
            if action == Action::Ban || !self.captcha.get().is_some_and(|req| req.solved) {
                let _ = self.origin.set(d.origin);
                self.lapi_action.set(Some(action));
            }
        }
        // A form post is terminated here even if the original AppSec rule
        // does not match the submission. It can never reach the application.
        if self.submission() {
            if self.lapi_action.get() == Some(Action::Ban) {
                return self.decide(envoy, Outcome::Allow);
            }
            self.state.set(State::CaptchaForm);
            if self.end_seen.get() {
                self.verify_form(envoy);
            }
            return;
        }
        if self.lapi_action.get().is_some() && !self.appsec().is_some_and(|a| a.always_send) {
            return self.decide(envoy, Outcome::Allow);
        }
        let Some(settings) = self.appsec() else {
            return self.decide(envoy, Outcome::Allow);
        };
        // Envoy has kept any frames received during the live call. Feed that
        // prefix exactly once, ahead of future frames, without draining it.
        let prefix_size = self.received.get();
        let end = self.end_seen.get();
        let headers_only = end && prefix_size == 0;
        self.upload_complete.set(headers_only);
        self.state.set(State::Inspecting);
        let timeout = if headers_only {
            settings.process_timeout
        } else {
            settings.send_timeout
        };
        if let Some(delay) = timeout {
            self.arm(envoy, Some(Instant::now() + delay));
        }
        match appsec::start(envoy, settings, ip, headers_only) {
            Ok(id) if self.state.get() == State::Inspecting => self.stream.set(Some(id)),
            Ok(_) => return,
            Err(reason) => return self.failed(envoy, reason),
        }
        if prefix_size > 0 {
            let mut prefix = Vec::with_capacity(prefix_size as usize);
            for buf in envoy.get_buffered_request_body().unwrap_or_default() {
                prefix.extend_from_slice(buf.as_slice());
            }
            if prefix.len() as u64 != prefix_size {
                return self.reject(envoy, 503, "crowdsec_incomplete_body");
            }
            self.send(envoy, &prefix, end);
        }
    }
}

impl<E: EnvoyHttpFilter> HttpFilter<E> for Filter {
    fn on_scheduled(&self, envoy: &mut E, id: u64) {
        // A cancelled alarm may already have been posted to the dispatcher.
        if self.alarm.borrow().as_ref().is_none_or(|a| a.id() != id) {
            return;
        }
        self.alarm.take();
        match (self.state.get(), self.ip.get()) {
            (State::WaitingStartup, Some(ip)) => self.lookup(envoy, ip),
            (State::Inspecting, _) => self.failed(
                envoy,
                if self.upload_complete.get() {
                    "processing deadline exceeded"
                } else {
                    "upload deadline exceeded"
                },
            ),
            _ => {}
        }
    }

    fn on_request_headers(&self, envoy: &mut E, end: bool) -> Headers {
        let route = envoy
            .get_most_specific_route_config()
            .as_ref()
            .and_then(|c| c.downcast_ref::<Route>())
            .copied()
            .unwrap_or_default();
        let path = envoy.get_request_header_value(":path");
        let internal = path.as_ref().is_some_and(|p| {
            reserved(
                self.config.internal(p.as_slice()),
                self.config
                    .appsec
                    .as_ref()
                    .is_some_and(|a| a.reserve_internal_path),
                route.reserve_internal_path,
            )
        });
        self.internal.set(internal);
        let lookup = route.enabled && route.lapi && self.config.lapi.is_some();
        self.inspect
            .set(internal || (route.appsec && self.config.appsec.is_some()));
        if !internal
            && (!route.enabled
                || (!lookup && !self.inspect.get())
                || path
                    .as_ref()
                    .is_some_and(|p| self.config.excluded(p.as_slice())))
        {
            return Headers::Continue;
        }
        let Some(ip) = envoy
            .get_attribute_string(Attribute::SourceAddress)
            .and_then(|s| client_ip(s.as_slice()))
        else {
            self.reject(envoy, 503, "crowdsec_missing_source_address");
            return Headers::StopIteration;
        };
        self.ip.set(Some(ip));
        if !internal {
            self.counters.processed(envoy, ip);
        }
        if let Some(cfg) = &self.config.captcha {
            let _ = self.captcha.set(cfg.request(envoy, ip));
        }
        if let Some(settings) = self.appsec().filter(|_| !end) {
            if envoy
                .get_request_header_value("content-length")
                .and_then(|b| std::str::from_utf8(b.as_slice()).ok()?.parse::<u64>().ok())
                .is_some_and(|n| n > settings.max_body_bytes)
            {
                self.reject(envoy, 413, "crowdsec_body_too_large");
                return Headers::StopIteration;
            }
            if settings.max_body_bytes > envoy.get_buffer_limit() {
                envoy.set_buffer_limit(settings.max_body_bytes);
            }
        }
        self.end_seen.set(end);
        if lookup {
            self.lookup(envoy, ip);
        } else {
            self.after_lapi(envoy, ip, None);
        }
        self.paused.set(self.state.get() != State::Pass);
        match self.state.get() {
            State::Pass => Headers::Continue,
            State::WaitingStartup | State::WaitingLive
                if !self.inspect.get() && !self.submission() =>
            {
                Headers::StopAllIterationAndWatermark
            }
            _ => Headers::StopIteration,
        }
    }

    fn on_request_body(&self, envoy: &mut E, end: bool) -> Body {
        // During a decode hook its return value resumes iteration. Only
        // callbacks outside these hooks should call continue_decoding.
        self.paused.set(false);
        self.end_seen.set(end);
        if matches!(
            self.state.get(),
            State::WaitingStartup | State::WaitingLive | State::CaptchaForm | State::Inspecting
        ) {
            let size = envoy.get_received_request_body_size();
            let total = self.received.get().saturating_add(size as u64);
            self.received.set(total);
            if self.appsec().is_some_and(|a| total > a.max_body_bytes) {
                self.reject(envoy, 413, "crowdsec_body_too_large");
            } else if self.submission() && total > captcha::MAX_FORM as u64 {
                self.reject(envoy, 413, "crowdsec_form_too_large");
            } else if self.state.get() == State::Inspecting || self.submission() {
                let mut chunk = Vec::with_capacity(size);
                for buf in envoy.get_received_request_body().unwrap_or_default() {
                    chunk.extend_from_slice(buf.as_slice());
                }
                if chunk.len() != size {
                    self.reject(envoy, 503, "crowdsec_incomplete_body");
                } else if self.submission() {
                    self.form.borrow_mut().extend_from_slice(&chunk);
                    if end && self.state.get() == State::CaptchaForm {
                        self.verify_form(envoy);
                    }
                } else {
                    self.send(envoy, &chunk, end);
                }
            }
        }
        self.paused.set(self.state.get() != State::Pass);
        match self.state.get() {
            State::Pass => Body::Continue,
            State::WaitingStartup | State::WaitingLive | State::Inspecting => {
                Body::StopIterationAndBuffer
            }
            State::CaptchaForm | State::Verifying => Body::StopIterationNoBuffer,
            State::Stopped => Body::StopIterationNoBuffer,
        }
    }

    fn on_request_trailers(&self, envoy: &mut E) -> Trailers {
        self.paused.set(false);
        self.end_seen.set(true);
        if self.state.get() == State::CaptchaForm {
            self.verify_form(envoy);
        } else if self.state.get() == State::Inspecting && !self.upload_complete.get() {
            self.send(envoy, &[], true);
        }
        self.paused.set(self.state.get() != State::Pass);
        if self.state.get() == State::Pass {
            Trailers::Continue
        } else {
            Trailers::StopIteration
        }
    }

    fn on_http_callout_done(
        &self,
        envoy: &mut E,
        id: u64,
        result: Callout,
        headers: Option<&[(EnvoyBuffer, EnvoyBuffer)]>,
        body: Option<&[EnvoyBuffer]>,
    ) {
        if self.callout.get().is_some_and(|h| h != id) {
            return;
        }
        self.callout.set(None);
        if self.state.get() == State::Verifying {
            return self.verification_result(
                envoy,
                result == Callout::Success && headers.map(status) == Some(200),
                body.unwrap_or_default(),
            );
        }
        if self.state.get() != State::WaitingLive {
            return;
        }
        let (Some(query), Some(Lapi::Live(settings))) = (self.live.take(), &self.config.lapi)
        else {
            return self.reject(envoy, 503, "crowdsec_invalid_live_state");
        };
        let ip = query.ip;
        if result != Callout::Success || headers.map(status) != Some(200) {
            return self.live_failure(envoy, ip, "unsuccessful LAPI response");
        }
        match query.finish(settings, body.unwrap_or_default()) {
            Ok(decision) => self.after_lapi(envoy, ip, decision),
            Err(reason) => self.live_failure(envoy, ip, reason),
        }
    }

    fn on_http_stream_headers(
        &self,
        _: &mut E,
        handle: u64,
        headers: &[(EnvoyBuffer, EnvoyBuffer)],
        _: bool,
    ) {
        if self.accepts(handle) {
            self.response
                .borrow_mut()
                .headers(status(headers), self.upload_complete.get());
        }
    }

    fn on_http_stream_data(&self, _: &mut E, handle: u64, data: &[EnvoyBuffer], _: bool) {
        if self.accepts(handle) {
            let mut response = self.response.borrow_mut();
            for buf in data {
                response.append(buf.as_slice());
            }
        }
    }

    fn on_http_stream_complete(&self, envoy: &mut E, handle: u64) {
        if !self.accepts(handle) {
            return;
        }
        self.stream.set(None);
        let response = self.response.take();
        if response.premature {
            return self.reject(envoy, 503, "crowdsec_premature_verdict");
        }
        self.appsec_ban_status.set(response.ban_status());
        match response.verdict(self.config.fallback_remediation) {
            Ok(outcome) => {
                self.metadata(
                    envoy,
                    "appsec",
                    match &outcome {
                        Outcome::Allow => "allow",
                        Outcome::Act(Action::Captcha) => "captcha",
                        Outcome::Act(Action::Ban) => "ban",
                        Outcome::Challenge(_) => "challenge",
                    },
                );
                self.decide(envoy, outcome)
            }
            Err(reason) => self.failed(envoy, reason),
        }
    }

    fn on_http_stream_reset(&self, envoy: &mut E, handle: u64, _: ResetReason) {
        if self.accepts(handle) {
            self.stream.set(None);
            if self.response.take().premature {
                return self.reject(envoy, 503, "crowdsec_premature_verdict");
            }
            self.failed(envoy, "stream reset");
        }
    }

    fn on_stream_complete(&self, envoy: &mut E) {
        self.state.set(State::Stopped);
        self.cancel(envoy);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservation_needs_both_flags() {
        for internal in [false, true] {
            for filter in [false, true] {
                for route in [false, true] {
                    assert_eq!(
                        reserved(internal, filter, route),
                        internal && filter && route
                    );
                }
            }
        }
    }

    #[test]
    fn source_address_preserves_ipv6_and_never_uses_a_header_list() {
        for (raw, expected) in [
            ("192.0.2.1:123", "192.0.2.1"),
            ("[2001:db8::1]:443", "2001:db8::1"),
            ("2001:db8::a", "2001:db8::a"),
            ("::ffff:192.0.2.1", "192.0.2.1"),
        ] {
            assert_eq!(client_ip(raw.as_bytes()), Some(expected.parse().unwrap()));
        }
        assert_eq!(client_ip(b"192.0.2.7, 192.0.2.2"), None);
        assert_eq!(client_ip(b"localhost:8080"), None);
        assert_eq!(client_ip(b""), None);
    }

    #[test]
    fn source_address_with_zone() {
        for (raw, expected) in [
            ("fe80::1%eth0", "fe80::1"),
            ("[fe80::1%eth0]:443", "fe80::1"),
            ("[fe80::1%25eth0]:443", "fe80::1"),
        ] {
            assert_eq!(client_ip(raw.as_bytes()), Some(expected.parse().unwrap()));
        }
        assert_eq!(client_ip(b"%eth0"), None);
        assert_eq!(client_ip(b"192.0.2.1%x:80"), None);
        assert_eq!(client_ip(b"192.0.2.1%x"), None);
    }

    #[test]
    fn only_the_challenge_page_counts_as_dropped() {
        assert!(!counts_as_dropped(Remedy::Challenge, true));
        assert!(counts_as_dropped(Remedy::Challenge, false));
        assert!(counts_as_dropped(Remedy::Ban, true));
        assert!(counts_as_dropped(Remedy::Captcha, false));
    }

    #[test]
    fn lapi_ban_keeps_configured_status() {
        assert_eq!(ban_status(Some(Action::Ban), Some(429)), None);
        assert_eq!(ban_status(None, Some(429)), Some(429));
        assert_eq!(ban_status(Some(Action::Captcha), Some(429)), Some(429));
        assert_eq!(ban_status(None, None), None);
    }

    #[test]
    fn ban_beats_challenge_and_captcha() {
        let page = || {
            Outcome::Challenge(Page {
                status: 200,
                headers: vec![],
                body: b"x".to_vec(),
            })
        };
        assert_eq!(combine(Some(Action::Ban), &page(), false), Remedy::Ban);
        assert_eq!(combine(None, &Outcome::Act(Action::Ban), true), Remedy::Ban);
        assert_eq!(
            combine(Some(Action::Captcha), &page(), false),
            Remedy::Challenge
        );
        assert_eq!(
            combine(Some(Action::Captcha), &page(), true),
            Remedy::Challenge
        );
        assert_eq!(combine(None, &page(), false), Remedy::Challenge);
        assert_eq!(
            combine(Some(Action::Captcha), &Outcome::Allow, true),
            Remedy::Allow
        );
        assert_eq!(
            combine(Some(Action::Captcha), &Outcome::Allow, false),
            Remedy::Captcha
        );
        assert_eq!(combine(None, &Outcome::Allow, false), Remedy::Allow);
    }
}
