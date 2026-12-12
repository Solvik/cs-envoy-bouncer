use crate::shared::{lock, Lease, Registry};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;

use arc_swap::ArcSwapOption;
use envoy_proxy_dynamic_modules_rust_sdk::{
    abi::envoy_dynamic_module_type_http_callout_init_result as Init, EnvoyBuffer,
    EnvoyHttpFilterConfig, EnvoyHttpFilterConfigScheduler,
};

#[cfg(not(test))]
use envoy_proxy_dynamic_modules_rust_sdk::envoy_log_warn;
#[cfg(test)]
use std::eprintln as envoy_log_warn;

use super::{decoder::Decoder, Decision, Snapshot};
use crate::config::{Action, Failure, Startup, Stream};

#[derive(Default)]
pub struct Cache {
    snapshot: ArcSwapOption<Snapshot>,
    last_full: Mutex<Option<Instant>>,
    failed: AtomicBool,
}

impl Cache {
    pub fn ready(&self) -> bool {
        self.snapshot.load().is_some()
    }

    fn needs_full(&self, now: Instant) -> bool {
        self.failed()
            || !self.ready()
            || lock(&self.last_full)
                .is_none_or(|last| now.saturating_duration_since(last).as_secs() >= 900)
    }

    pub fn active(&self, out: &mut crate::metrics::Active, now: Instant) {
        let snapshot = self.snapshot.load();
        if let Some(s) = snapshot.as_ref() {
            for (net, entries) in s
                .prefixes
                .iter()
                .flat_map(|p| p.values())
                .flat_map(|table| &table.shards)
                .flat_map(|shard| &shard.entries)
            {
                let i = usize::from(net.addr().is_ipv6());
                for d in entries.iter().filter(|d| d.until > now) {
                    *out.entry((d.origin.clone(), i)).or_default() += 1;
                }
            }
        }
    }

    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    pub fn lookup(
        &self,
        ip: IpAddr,
        settings: &Stream,
        fallback: Action,
    ) -> Result<Option<Decision>, ()> {
        let snapshot = self.snapshot.load();
        if let Some(snapshot) = snapshot.as_ref() {
            if let Some(d) = snapshot.lookup(ip, Instant::now(), fallback) {
                return Ok(Some(d.clone()));
            }
        } else if settings.startup_action == Startup::Deny {
            return Err(());
        }
        if self.failed.load(Ordering::Acquire) && settings.failure_action == Failure::Deny {
            return Err(());
        }
        Ok(None)
    }
}

static REGISTRY: Registry<Cache> = LazyLock::new(Mutex::default);
// Pending belongs to one configuration, never to the registry. Envoy owns its
// handle and cancels outstanding callouts when destroying that configuration.
struct Poll {
    handle: Option<u64>,
    startup: bool,
    started: Instant,
    decoder: Result<Decoder, &'static str>,
    success: bool,
}

impl Poll {
    fn matches(&self, handle: u64) -> bool {
        self.handle.is_none_or(|h| h == handle)
    }
}

pub struct Subscription {
    _lease: Lease<Cache>,
    settings: Stream,
    pub cache: Arc<Cache>,
    pending: Mutex<Option<Poll>>,
}

impl Subscription {
    pub fn register(
        settings: &Stream,
        scheduler: Box<dyn EnvoyHttpFilterConfigScheduler>,
    ) -> Result<Self, &'static str> {
        let lease = Lease::register(
            &REGISTRY,
            (settings.cluster.clone(), settings.key.clone()),
            scheduler,
            settings.update_frequency,
            settings.timeout_ms,
            0,
            true,
        )?;
        Ok(Self {
            settings: settings.clone(),
            cache: lease.shared.clone(),
            _lease: lease,
            pending: Mutex::default(),
        })
    }

    pub fn poll(&self, envoy: &mut impl EnvoyHttpFilterConfig) {
        // A failed response may already have advanced LAPI's cursor. Fetch
        // a complete snapshot again while continuing to serve the old one.
        let startup = self.cache.needs_full(Instant::now());
        {
            let mut slot = lock(&self.pending);
            if slot.is_some() {
                return;
            }
            *slot = Some(Poll {
                handle: None,
                startup,
                started: Instant::now(),
                decoder: Ok(Decoder::default()),
                success: false,
            });
        }
        let path: &[u8] = if startup {
            b"/v1/decisions/stream?startup=true&scopes=ip,range"
        } else {
            b"/v1/decisions/stream?startup=false&scopes=ip,range"
        };
        let headers: &[(&str, &[u8])] = &[
            (":method", b"GET"),
            (":path", path),
            ("host", b"crowdsec-lapi"),
            ("x-api-key", self.settings.key.as_bytes()),
            (
                "user-agent",
                concat!("envoy-crowdsec-bouncer/v", env!("CARGO_PKG_VERSION")).as_bytes(),
            ),
        ];
        // Never hold a mutex across a callout, as callbacks can be synchronous.
        let (result, handle) = envoy.start_http_stream(
            &self.settings.cluster,
            headers,
            None,
            true,
            self.settings.timeout_ms,
        );
        if result == Init::Success {
            if let Some(p) = lock(&self.pending).as_mut() {
                p.handle = Some(handle);
            }
        } else if lock(&self.pending).take().is_some() {
            self.error("cannot start request");
        }
    }

    pub fn headers(&self, handle: u64, status: u16) {
        if let Some(p) = lock(&self.pending).as_mut().filter(|p| p.matches(handle)) {
            p.success = status == 200;
        }
    }

    pub fn data(&self, handle: u64, data: &[EnvoyBuffer]) {
        let mut pending = lock(&self.pending);
        let Some(p) = pending.as_mut().filter(|p| p.matches(handle) && p.success) else {
            return;
        };
        if let Ok(decoder) = &mut p.decoder {
            for b in data {
                if let Err(reason) = decoder.feed(b.as_slice(), p.started) {
                    p.decoder = Err(reason);
                    break;
                }
            }
        }
    }

    pub fn finish(&self, handle: u64, reset: bool) {
        let Some(p) = lock(&self.pending).take_if(|p| p.matches(handle)) else {
            return;
        };
        if reset {
            return self.error("stream reset");
        }
        if !p.success {
            return self.error("unexpected HTTP status");
        }
        match p.decoder.and_then(Decoder::finish) {
            Ok(delta) => {
                let base = if p.startup {
                    None
                } else {
                    self.cache.snapshot.load_full()
                };
                self.cache
                    .snapshot
                    .store(Some(delta.apply(base, Instant::now())));
                if p.startup {
                    *lock(&self.cache.last_full) = Some(Instant::now());
                }
                self.cache.failed.store(false, Ordering::Release);
            }
            Err(reason) => self.error(reason),
        }
    }

    fn error(&self, reason: &str) {
        self.cache.failed.store(true, Ordering::Release);
        envoy_log_warn!(
            "crowdsec: LAPI refresh failed ({}), keeping previous decisions",
            reason
        );
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if lock(&self.pending).is_some() {
            self.cache.failed.store(true, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Action;
    use std::{sync::mpsc, time::Duration};

    struct Scheduler(mpsc::Sender<()>);

    impl EnvoyHttpFilterConfigScheduler for Scheduler {
        fn commit(&self, _: u64) {
            let _ = self.0.send(());
        }
    }

    fn attach(key: &str) -> (Subscription, mpsc::Receiver<()>) {
        let settings = Stream {
            cluster: "test".into(),
            key: key.into(),
            update_frequency: Duration::from_secs(3600),
            timeout_ms: 1000,
            startup_action: Startup::Deny,
            startup_timeout: Duration::from_secs(1),
            failure_action: Failure::Passthrough,
        };
        let (tx, rx) = mpsc::channel();
        let sub = Subscription::register(&settings, Box::new(Scheduler(tx))).unwrap();
        (sub, rx)
    }

    fn receive(sub: &Subscription, json: &[u8], reset: bool) {
        *lock(&sub.pending) = Some(Poll {
            handle: Some(12),
            startup: true,
            started: Instant::now(),
            decoder: Ok(Decoder::default()),
            success: false,
        });
        sub.headers(12, 200);
        sub.data(12, &[EnvoyBuffer::new(json)]);
        sub.finish(12, reset);
    }

    const BAN: &[u8] = br#"{"deleted":null,"new":[{"id":1,"scope":"ip","value":"192.0.2.1","duration":"5m","type":"ban"}]}"#;

    #[test]
    fn overlapping_configurations_share_one_timer_and_preserve_decisions_on_handover() {
        let (first, owner) = attach("same-key");
        owner.recv_timeout(Duration::from_secs(5)).unwrap();
        receive(&first, BAN, false);
        let (next, standby) = attach("same-key");
        let (other, _) = attach("different-key");
        assert!(Arc::ptr_eq(&first.cache, &next.cache));
        assert!(!Arc::ptr_eq(&first.cache, &other.cache));
        assert_eq!(standby.try_recv(), Err(mpsc::TryRecvError::Empty));
        drop(first);
        standby.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(owner.try_recv(), Err(mpsc::TryRecvError::Disconnected));
        let ip = "192.0.2.1".parse().unwrap();
        assert_eq!(
            next.cache
                .lookup(ip, &next.settings, Action::Ban)
                .unwrap()
                .unwrap()
                .action,
            Some(Action::Ban)
        );
        drop(next);
        assert_eq!(standby.try_recv(), Err(mpsc::TryRecvError::Disconnected));
        assert!(!lock(&REGISTRY).contains_key(&("test".into(), "same-key".into())));
    }

    #[test]
    fn startup_failure_and_resync_never_publish_partial_results() {
        let (sub, _) = attach("recovery-key");
        let ip = "192.0.2.1".parse().unwrap();
        let miss = "192.0.2.2".parse().unwrap();
        assert!(sub.cache.lookup(ip, &sub.settings, Action::Ban).is_err());
        let mut policy = sub.settings.clone();
        policy.startup_action = Startup::Passthrough;
        assert!(sub
            .cache
            .lookup(ip, &policy, Action::Ban)
            .unwrap()
            .is_none());
        receive(&sub, BAN, false);
        let last = lock(&sub.cache.last_full).unwrap();
        assert!(!sub.cache.needs_full(last + Duration::from_secs(899)));
        assert!(sub.cache.needs_full(last + Duration::from_secs(900)));
        let empty = br#"{"new":null,"deleted":null}"#;
        for (data, reset) in [(&empty[..5], false), (&empty[..], true)] {
            receive(&sub, data, reset);
            assert!(sub.cache.failed.load(Ordering::Acquire));
            assert!(sub
                .cache
                .lookup(ip, &policy, Action::Ban)
                .unwrap()
                .is_some());
            assert!(sub
                .cache
                .lookup(miss, &policy, Action::Ban)
                .unwrap()
                .is_none());
            let mut closed = policy.clone();
            closed.failure_action = Failure::Deny;
            assert!(sub.cache.lookup(miss, &closed, Action::Ban).is_err());
        }
        receive(&sub, empty, false);
        assert!(!sub.cache.failed.load(Ordering::Acquire));
        assert!(sub
            .cache
            .lookup(ip, &policy, Action::Ban)
            .unwrap()
            .is_none());
    }
}
