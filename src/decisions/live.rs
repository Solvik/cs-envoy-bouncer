//! Per-request queries use Envoy's asynchronous client. The cache holds
//! answers for exact client IPs, even when LAPI returns a matching range.
use std::{
    hash::{BuildHasher, RandomState},
    net::IpAddr,
    sync::{Arc, Mutex, Weak},
    time::Instant,
};

use arc_swap::ArcSwapOption;
use envoy_proxy_dynamic_modules_rust_sdk::{
    abi::envoy_dynamic_module_type_http_callout_init_result as Init, EnvoyBuffer, EnvoyHttpFilter,
};

use super::{network, severity, Decision, Record};
use crate::config::{Action, Backend, Expiration, Live};

const SLOTS: usize = 16_384;
static CACHES: Mutex<Vec<Weak<LiveCache>>> = Mutex::new(Vec::new());

pub struct LiveCache {
    backend: Backend,
    key: Arc<str>,
    hash: RandomState,
    entries: Box<[ArcSwapOption<Entry>]>,
}

struct Entry {
    query: Query,
    decision: Option<Decision>,
}

impl LiveCache {
    pub fn active(&self, out: &mut crate::metrics::Active, expiry: Expiration, now: Instant) {
        let mut counted = std::collections::HashSet::new();
        for slot in &self.entries {
            let item = slot.load();
            let Some(entry) = item.as_ref() else { continue };
            if let Some(d) = &entry.decision {
                if d.until > now
                    && now.saturating_duration_since(entry.query.started) < expiry.ttl(true)
                    && counted.insert(d.id)
                {
                    *out.entry((d.origin.clone(), usize::from(entry.query.ip.is_ipv6())))
                        .or_default() += 1;
                }
            }
        }
    }

    // Registration happens once per configuration. Only weak references remain
    // in the registry, so releasing the last configuration releases its key.
    pub fn shared(backend: &Backend, key: &Arc<str>) -> Arc<Self> {
        let mut caches = CACHES.lock().unwrap_or_else(|e| e.into_inner());
        caches.retain(|w| w.strong_count() > 0);
        if let Some(cache) = caches
            .iter()
            .filter_map(Weak::upgrade)
            .find(|c| c.backend == *backend && c.key == *key)
        {
            return cache;
        }
        let cache = Arc::new(Self {
            backend: backend.clone(),
            key: key.clone(),
            hash: RandomState::new(),
            entries: (0..SLOTS).map(|_| ArcSwapOption::empty()).collect(),
        });
        caches.push(Arc::downgrade(&cache));
        cache
    }

    fn slot(&self, query: &Query) -> &ArcSwapOption<Entry> {
        let index = self.hash.hash_one((&query.cluster, query.ip)) as usize % SLOTS;
        &self.entries[index]
    }

    // A collision evicts an entry and causes an extra lookup. Check the full
    // key so aliases pointing to different clusters never share answers.
    fn get(&self, query: &Query, expiration: Expiration) -> Option<Option<Decision>> {
        let entry = self.slot(query).load();
        let cached = entry.as_ref()?;
        let ttl = expiration.ttl(cached.decision.is_some());
        if !cached.query.same_target(query)
            || query
                .started
                .saturating_duration_since(cached.query.started)
                >= ttl
            || cached
                .decision
                .as_ref()
                .is_some_and(|d| d.until <= query.started)
        {
            return None;
        }
        Some(cached.decision.clone())
    }

    fn store(&self, query: Query, decision: Option<Decision>) {
        let slot = self.slot(&query);
        let entry = Arc::new(Entry { query, decision });
        slot.rcu(|existing| {
            if existing.as_ref().is_some_and(|e| {
                e.query.same_target(&entry.query) && e.query.started > entry.query.started
            }) {
                existing.clone()
            } else {
                Some(entry.clone())
            }
        });
    }
}

#[derive(Clone)]
pub struct Query {
    pub ip: IpAddr,
    cluster: Arc<str>,
    fallback: Action,
    started: Instant,
}

impl Query {
    pub fn new(
        envoy: &impl EnvoyHttpFilter,
        settings: &Live,
        ip: IpAddr,
        fallback: Action,
    ) -> Result<Self, &'static str> {
        Ok(Self {
            ip,
            fallback,
            cluster: settings.backend.resolve(envoy)?,
            started: Instant::now(),
        })
    }

    fn same_target(&self, other: &Self) -> bool {
        self.ip == other.ip && self.cluster == other.cluster && self.fallback == other.fallback
    }

    pub fn cached(&self, settings: &Live) -> Option<Option<Decision>> {
        settings.cache.get(self, settings.expiration)
    }

    pub fn start(
        &self,
        envoy: &mut impl EnvoyHttpFilter,
        settings: &Live,
    ) -> Result<u64, &'static str> {
        let path = format!("/v1/decisions?ip={}", self.ip);
        let headers: &[(&str, &[u8])] = &[
            (":method", b"GET"),
            (":path", path.as_bytes()),
            ("host", b"crowdsec-lapi"),
            ("x-api-key", settings.key.as_bytes()),
            (
                "user-agent",
                concat!("envoy-crowdsec-bouncer/v", env!("CARGO_PKG_VERSION")).as_bytes(),
            ),
        ];
        let (result, handle) =
            envoy.send_http_callout(&self.cluster, headers, None, settings.timeout_ms);
        (result == Init::Success)
            .then_some(handle)
            .ok_or("cannot open live query")
    }

    pub fn finish(
        self,
        settings: &Live,
        chunks: &[EnvoyBuffer],
    ) -> Result<Option<Decision>, &'static str> {
        let body = crate::callout_body(chunks, 1024 * 1024)?;
        let decision = parse(&body, self.ip, self.started, Instant::now(), self.fallback)?;
        if !settings.expiration.ttl(decision.is_some()).is_zero() {
            settings.cache.store(self, decision.clone());
        }
        Ok(decision)
    }
}

fn parse(
    body: &[u8],
    ip: IpAddr,
    started: Instant,
    now: Instant,
    fallback: Action,
) -> Result<Option<Decision>, &'static str> {
    let records: Option<Vec<Record>> =
        serde_json::from_slice(body).map_err(|_| "invalid live response")?;
    // The most severe decision wins; ties keep response order, as nginx does,
    // even when a range appears before an exact IP. Ignore decisions that
    // expired during the call.
    let mut best: Option<(u8, Decision)> = None;
    for record in records.into_iter().flatten() {
        if !(record.scope.eq_ignore_ascii_case("ip") || record.scope.eq_ignore_ascii_case("range"))
            || !network(&record.value)?.contains(&ip)
        {
            return Err("unrelated live decision");
        }
        if let Some(d) = record.decision(started)?.filter(|d| d.until > now) {
            let rank = severity(d.action, fallback);
            if best.as_ref().is_none_or(|(b, _)| rank > *b) {
                best = Some((rank, d));
            }
        }
    }
    Ok(best.map(|(_, d)| d))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Lapi};
    use std::time::Duration;

    fn query() -> Query {
        Query {
            ip: "2001:db8::17".parse().unwrap(),
            cluster: "gateway-a".into(),
            fallback: Action::Ban,
            started: Instant::now(),
        }
    }

    fn settings() -> Live {
        let c = Config::parse(br#"{"lapi":{"mode":"live","backend_alias":"lapi","api_key":"test-live","cache_expiration":{"allow":1,"deny":5}}}"#).unwrap();
        let Some(Lapi::Live(l)) = c.lapi else {
            panic!("expected live")
        };
        l
    }

    const DATA: &[u8] = br#"[
        {"scope":"Range","value":"2001:db8::/32","type":"captcha","id":7,"duration":"3s","origin":"CAPI"},
        {"scope":"Ip","value":"2001:db8::17","type":"ban","id":8,"duration":"1h"}
    ]"#;

    // A short ban listed first, then a long captcha: the ban wins until it
    // expires, then the captcha applies.
    const SHORT_BAN: &[u8] = br#"[
        {"scope":"Range","value":"2001:db8::/32","type":"ban","id":7,"duration":"3s","origin":"CAPI"},
        {"scope":"Ip","value":"2001:db8::17","type":"captcha","id":8,"duration":"1h"}
    ]"#;

    #[test]
    fn most_severe_active_record_wins_until_its_own_expiration() {
        let q = query();
        let at = |seconds| {
            parse(
                SHORT_BAN,
                q.ip,
                q.started,
                q.started + Duration::from_secs(seconds),
                Action::Ban,
            )
            .unwrap()
            .unwrap()
        };
        assert_eq!((at(0).id, at(0).action), (7, Some(Action::Ban)));
        assert_eq!((at(3).id, at(3).action), (8, Some(Action::Captcha)));
        assert!(parse(
            SHORT_BAN,
            "192.0.2.1".parse().unwrap(),
            q.started,
            q.started,
            Action::Ban
        )
        .is_err());
    }

    #[test]
    fn live_prefers_ban_over_earlier_captcha() {
        let q = query();
        let d = parse(DATA, q.ip, q.started, q.started, Action::Captcha)
            .unwrap()
            .unwrap();
        assert_eq!((d.id, d.action), (8, Some(Action::Ban)));
        // An unknown type ranks as the fallback; ties keep response order.
        let body = br#"[
            {"scope":"Ip","value":"2001:db8::17","type":"captcha","id":1,"duration":"1h"},
            {"scope":"Ip","value":"2001:db8::17","type":"custom","id":2,"duration":"1h"},
            {"scope":"Ip","value":"2001:db8::17","type":"captcha","id":3,"duration":"1h"}
        ]"#;
        let pick = |fallback| {
            parse(body, q.ip, q.started, q.started, fallback)
                .unwrap()
                .unwrap()
                .id
        };
        assert_eq!(pick(Action::Captcha), 1);
        assert_eq!(pick(Action::Ban), 2);
    }

    #[test]
    fn cache_expiration_and_out_of_order_responses() {
        let config = settings();
        let initial = query();
        // Keep this test isolated from other configurations sharing the alias.
        let mut current = Query {
            cluster: "expiry".into(),
            ..initial
        };
        let stale = current.clone();
        let cache = &config.cache;
        cache.store(stale.clone(), None);
        assert!(matches!(current.cached(&config), Some(None)));
        current.started += Duration::from_secs(1);
        assert!(current.cached(&config).is_none());
        let d = parse(
            SHORT_BAN,
            current.ip,
            current.started,
            current.started,
            Action::Ban,
        )
        .unwrap();
        cache.store(current.clone(), d);
        cache.store(stale, None);
        current.started += Duration::from_secs(2);
        assert_eq!(current.cached(&config).flatten().unwrap().id, 7);
        current.started += Duration::from_secs(1);
        assert!(current.cached(&config).is_none());
        let long = parse(
            SHORT_BAN,
            current.ip,
            current.started - Duration::from_secs(4),
            current.started,
            Action::Ban,
        )
        .unwrap();
        cache.store(current.clone(), long);
        current.started += Duration::from_secs(5);
        assert!(current.cached(&config).is_none());
    }

    #[test]
    fn null_empty_and_malformed_are_distinct() {
        let mut config = settings();
        config.expiration = Expiration::Both(0);
        let q = query();
        for empty in [b"null".as_slice(), b"[]"] {
            assert!(q
                .clone()
                .finish(&config, &[EnvoyBuffer::new(empty)])
                .unwrap()
                .is_none());
            assert!(q.cached(&config).is_none());
        }
        for invalid in [b"".as_slice(), b"[", b"{}", b"null true", b"[{}]"] {
            assert!(q
                .clone()
                .finish(&config, &[EnvoyBuffer::new(invalid)])
                .is_err());
        }
    }

    #[test]
    fn caches_are_shared_but_credentials_and_resolved_clusters_are_isolated() {
        let settings = settings();
        let copy = LiveCache::shared(&settings.backend, &settings.key);
        let different = LiveCache::shared(&settings.backend, &Arc::from("other-key"));
        assert!(Arc::ptr_eq(&copy, &settings.cache));
        let q = query();
        q.clone()
            .finish(
                &settings,
                &[EnvoyBuffer::new(&DATA[..21]), EnvoyBuffer::new(&DATA[21..])],
            )
            .unwrap();
        assert!(different.get(&q, settings.expiration).is_none());
        let other_route = Query {
            cluster: "gateway-b".into(),
            ..q.clone()
        };
        assert!(other_route.cached(&settings).is_none());
        assert_eq!(q.cached(&settings).flatten().unwrap().id, 8);
    }

    // A pick made over an unknown type depends on the configured fallback, so
    // another configuration with a different fallback must not reuse it.
    #[test]
    fn cached_pick_is_not_served_under_another_fallback() {
        let config = settings();
        let body = br#"[
            {"scope":"Ip","value":"2001:db8::17","type":"captcha","id":1,"duration":"1h"},
            {"scope":"Ip","value":"2001:db8::17","type":"custom","id":2,"duration":"1h"}
        ]"#;
        let a = Query {
            cluster: "fallback-mix".into(),
            fallback: Action::Captcha,
            ..query()
        };
        let b = Query {
            fallback: Action::Ban,
            ..a.clone()
        };
        let picked = a.clone().finish(&config, &[EnvoyBuffer::new(body)]);
        assert_eq!(picked.unwrap().unwrap().id, 1);
        assert_eq!(a.cached(&config).flatten().unwrap().id, 1);
        assert!(b.cached(&config).is_none());
        let picked = b.clone().finish(&config, &[EnvoyBuffer::new(body)]);
        assert_eq!(picked.unwrap().unwrap().id, 2);
        assert_eq!(b.cached(&config).flatten().unwrap().id, 2);
    }
}
