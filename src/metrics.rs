use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicU64, Ordering::Relaxed},
    Arc, LazyLock, Mutex,
};
use std::time::{Duration, Instant};

use envoy_proxy_dynamic_modules_rust_sdk::{
    abi::envoy_dynamic_module_type_http_callout_init_result as Init, envoy_log_warn,
    EnvoyCounterVecId, EnvoyHttpFilter, EnvoyHttpFilterConfig,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    config::{Backend, Config, Lapi},
    decisions::Cache,
    shared::{lock, Lease, Registry},
};

pub const EVENT: u64 = 1;
const IP: [&str; 2] = ["ipv4", "ipv6"];
type Drops = BTreeMap<(Arc<str>, usize, &'static str), u64>;
pub type Active = BTreeMap<(Arc<str>, usize), u64>;
static REPORTS: Registry<Totals> = LazyLock::new(Mutex::default);

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub enabled: Option<bool>,
    pub interval: Option<u32>,
}

#[derive(Clone)]
pub struct Counters {
    // Envoy 1.38 exposes increments only on worker callbacks.
    #[cfg(feature = "envoy138")]
    pending: Arc<[AtomicU64; 2]>,
    processed: EnvoyCounterVecId,
    dropped: EnvoyCounterVecId,
    errors: EnvoyCounterVecId,
    totals: Option<Arc<Totals>>,
}

impl Counters {
    pub fn new(
        envoy: &mut impl EnvoyHttpFilterConfig,
        reporter: Option<&Reporter>,
    ) -> Option<Self> {
        Some(Self {
            #[cfg(feature = "envoy138")]
            pending: Arc::default(),
            processed: envoy
                .define_counter_vec("crowdsec_processed", &["ip_type"])
                .ok()?,
            dropped: envoy
                .define_counter_vec("crowdsec_dropped", &["origin", "ip_type", "remediation"])
                .ok()?,
            errors: envoy
                .define_counter_vec("crowdsec_errors", &["component"])
                .ok()?,
            totals: reporter.map(|r| r.lease.shared.clone()),
        })
    }

    pub fn processed(&self, envoy: &impl EnvoyHttpFilter, ip: IpAddr) {
        #[cfg(feature = "envoy138")]
        for (i, label) in ["lapi", "metrics"].iter().enumerate() {
            if self.pending[i].load(Relaxed) != 0 {
                let count = self.pending[i].swap(0, Relaxed);
                let _ = envoy.increment_counter_vec(self.errors, &[label], count);
            }
        }
        let i = usize::from(ip.is_ipv6());
        let _ = envoy.increment_counter_vec(self.processed, &[IP[i]], 1);
        if let Some(t) = &self.totals {
            t.processed[i].fetch_add(1, Relaxed);
        }
    }

    pub fn dropped(
        &self,
        envoy: &impl EnvoyHttpFilter,
        ip: IpAddr,
        origin: &str,
        action: &'static str,
    ) {
        let i = usize::from(ip.is_ipv6());
        let _ = envoy.increment_counter_vec(self.dropped, &[origin, IP[i], action], 1);
        if let Some(t) = &self.totals {
            *lock(&t.drops)
                .entry((origin.into(), i, action))
                .or_default() += 1;
        }
    }

    pub fn error(&self, envoy: &impl EnvoyHttpFilter, component: &str) {
        let _ = envoy.increment_counter_vec(self.errors, &[component], 1);
    }

    #[cfg(not(feature = "envoy138"))]
    pub fn config_error(&self, envoy: &impl EnvoyHttpFilterConfig, component: &str) {
        let _ = envoy.increment_counter_vec(self.errors, &[component], 1);
    }

    #[cfg(feature = "envoy138")]
    pub fn config_error(&self, _: &impl EnvoyHttpFilterConfig, component: &str) {
        self.pending[usize::from(component == "metrics")].fetch_add(1, Relaxed);
    }
}

struct Totals {
    startup: u64,
    since: AtomicU64,
    processed: [AtomicU64; 2],
    drops: Mutex<Drops>,
    previous_active: Mutex<Active>,
}

impl Default for Totals {
    fn default() -> Self {
        let startup = crate::captcha::now();
        Self {
            startup,
            since: AtomicU64::new(startup),
            processed: Default::default(),
            drops: Mutex::default(),
            previous_active: Mutex::default(),
        }
    }
}

struct Batch {
    handle: Option<u64>,
    time: u64,
    counts: [u64; 2],
    drops: Drops,
    active: Active,
}

impl Totals {
    fn take(&self, time: u64) -> Batch {
        Batch {
            handle: None,
            time,
            counts: self.processed.each_ref().map(|n| n.swap(0, Relaxed)),
            drops: std::mem::take(&mut *lock(&self.drops)),
            active: Active::new(),
        }
    }

    fn finish(&self, batch: Batch, success: bool) {
        if success {
            *lock(&self.previous_active) = batch.active;
            self.since.store(batch.time, Relaxed);
        } else {
            for (p, n) in self.processed.iter().zip(batch.counts) {
                p.fetch_add(n, Relaxed);
            }
            let mut drops = lock(&self.drops);
            for (k, v) in batch.drops {
                *drops.entry(k).or_default() += v;
            }
        }
    }

    fn encode(&self, batch: &mut Batch, mut active: Active) -> String {
        // A missing series leaves the last gauge value visible in LAPI.
        // Send one explicit zero when an origin disappears, retrying on failure.
        batch.active = active.clone();
        for label in lock(&self.previous_active).keys() {
            active.entry(label.clone()).or_default();
        }
        let mut items = Vec::new();
        for (ip_type, value) in IP.into_iter().zip(batch.counts) {
            items.push(json!({"name":"processed","value":value,"unit":"request","labels":{"ip_type":ip_type}}));
        }
        for ((origin, i, action), value) in &batch.drops {
            items.push(json!({"name":"dropped","value":value,"unit":"request",
                "labels":{"origin":origin.as_ref(),"ip_type":IP[*i],"remediation":action}}));
        }
        for ((origin, i), value) in active {
            items.push(json!({"name":"active_decisions","value":value,"unit":"ip",
                "labels":{"origin":origin.as_ref(),"ip_type":IP[i]}}));
        }
        let window = batch.time.saturating_sub(self.since.load(Relaxed)).max(1);
        json!({"remediation_components":[{
            "name":env!("CARGO_PKG_NAME"),"type":env!("CARGO_PKG_NAME"),"version":env!("CARGO_PKG_VERSION"),
            "os":{"name":std::env::consts::OS,"version":std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim()},
            "feature_flags":[], "utc_startup_timestamp":self.startup,
            "metrics":[{"meta":{"utc_now_timestamp":batch.time,"window_size_seconds":window},"items":items}]
        }]}).to_string()
    }
}

pub struct Reporter {
    lease: Lease<Totals>,
    cluster: Arc<str>,
    key: Arc<str>,
    pending: Mutex<Option<Batch>>,
}

impl Reporter {
    pub fn new(
        envoy: &impl EnvoyHttpFilterConfig,
        config: &Config,
    ) -> Result<Option<Self>, &'static str> {
        let target = match &config.lapi {
            Some(Lapi::Stream(s)) => Some((s.cluster.clone(), s.key.clone())),
            Some(Lapi::Live(l)) => match &l.backend {
                Backend::Cluster(cluster) => Some((cluster.clone(), l.key.clone())),
                Backend::Alias(_) => None,
            },
            None => None,
        };
        let interval = config.metrics.interval.unwrap_or(1800);
        if interval == 0 || !config.metrics.enabled.unwrap_or(target.is_some()) {
            return Ok(None);
        }
        let (cluster, key) = target.ok_or("usage metrics require an explicit LAPI cluster")?;
        let lease = Lease::register(
            &REPORTS,
            (cluster.clone(), key.clone()),
            envoy.new_scheduler(),
            Duration::from_secs(interval.into()),
            5000,
            EVENT,
            false,
        )?;
        Ok(Some(Self {
            lease,
            cluster,
            key,
            pending: Mutex::default(),
        }))
    }

    pub fn send(
        &self,
        envoy: &mut impl EnvoyHttpFilterConfig,
        config: &Config,
        cache: Option<&Cache>,
    ) {
        if lock(&self.pending).is_some() {
            return;
        }
        let mut active = Active::new();
        let now = Instant::now();
        if let Some(c) = cache {
            c.active(&mut active, now);
        }
        if let Some(Lapi::Live(l)) = &config.lapi {
            l.cache.active(&mut active, l.expiration, now);
        }
        let mut batch = self.lease.shared.take(crate::captcha::now());
        let body = self.lease.shared.encode(&mut batch, active);
        *lock(&self.pending) = Some(batch);
        let headers: &[(&str, &[u8])] = &[
            (":method", b"POST"),
            (":path", b"/v1/usage-metrics"),
            ("host", b"crowdsec-lapi"),
            ("x-api-key", self.key.as_bytes()),
            ("content-type", b"application/json"),
            (
                "user-agent",
                concat!("envoy-crowdsec-bouncer/v", env!("CARGO_PKG_VERSION")).as_bytes(),
            ),
        ];
        let (result, id) =
            envoy.send_http_callout(&self.cluster, headers, Some(body.as_bytes()), 5000);
        if result == Init::Success {
            if let Some(b) = lock(&self.pending).as_mut() {
                b.handle = Some(id);
            }
        } else {
            self.complete(id, false);
        }
    }

    pub fn complete(&self, id: u64, ok: bool) {
        let batch = lock(&self.pending).take_if(|b| b.handle.is_none_or(|h| h == id));
        if let Some(batch) = batch {
            self.lease.shared.finish(batch, ok);
            if !ok {
                envoy_log_warn!("crowdsec: metrics rejected, retaining counts for next report");
            }
        }
    }
}

impl Drop for Reporter {
    fn drop(&mut self) {
        if let Some(batch) = lock(&self.pending).take() {
            self.lease.shared.finish(batch, false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejected_batches_restore_increments_and_active_is_a_gauge() {
        let totals = Totals::default();
        totals.processed[0].store(3, Relaxed);
        lock(&totals.drops).insert(("appsec".into(), 0, "ban"), 1);
        let mut batch = totals.take(totals.startup + 10);
        let payload = totals.encode(&mut batch, Active::from([(("CAPI".into(), 1), 12)]));
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        let report = &parsed["remediation_components"][0]["metrics"][0];
        assert_eq!(report["meta"]["window_size_seconds"], 10);
        assert_eq!(report["items"][3]["value"], 12);
        totals.processed[0].fetch_add(2, Relaxed);
        totals.finish(batch, false);
        let mut next = totals.take(totals.startup + 20);
        assert_eq!(next.counts, [5, 0]);
        assert_eq!(next.drops.len(), 1);
        totals.encode(&mut next, Active::from([(("CAPI".into(), 1), 4)]));
        totals.finish(next, true);
        let mut empty = totals.take(totals.startup + 30);
        assert_eq!(empty.counts, [0, 0]);
        assert!(empty.drops.is_empty());
        let payload = totals.encode(&mut empty, Active::new());
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        let item = &parsed["remediation_components"][0]["metrics"][0]["items"][2];
        assert_eq!(item["name"], "active_decisions");
        assert_eq!(item["value"], 0);
    }
}
