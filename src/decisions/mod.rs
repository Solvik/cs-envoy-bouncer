mod decoder;
pub mod live;
mod stream;

pub use stream::{Cache, Subscription};

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use ipnet::IpNet;
use serde::Deserialize;

use crate::config::Action;

#[derive(Clone, Debug)]
pub struct Decision {
    id: u64,
    pub action: Option<Action>,
    pub origin: Arc<str>,
    until: Instant,
}

// Each family probes only populated lengths, longest first. Cloning a
// published snapshot shares all tables. A small delta copies only the
// changed shards, even when the host list has hundreds of thousands of IPs.
#[derive(Clone, Default)]
struct Snapshot {
    prefixes: [BTreeMap<Reverse<u8>, Arc<Table>>; 2],
    next_expiry: Option<Instant>,
}

#[derive(Clone, Default)]
struct Shard {
    keys: Keys,
    entries: Vec<Decision>,
    next_expiry: Option<Instant>,
}

// The table already encodes family and prefix length. Keep only the address
// in the searchable array. The same index in entries holds the full decision.
#[derive(Clone)]
enum Keys {
    V4(Vec<u32>),
    V6(Vec<u128>),
}

impl Default for Keys {
    fn default() -> Self {
        Self::V4(Vec::new())
    }
}

fn bounds<T: Ord>(keys: &[T], addr: T) -> std::ops::Range<usize> {
    let end = keys.partition_point(|k| k <= &addr);
    let mut start = end;
    while start > 0 && keys[start - 1] == addr {
        start -= 1;
    }
    start..end
}

impl Keys {
    fn range(&self, prefix: IpNet) -> std::ops::Range<usize> {
        match (self, prefix.addr()) {
            (Keys::V4(v), IpAddr::V4(addr)) => bounds(v, addr.to_bits()),
            (Keys::V6(v), IpAddr::V6(addr)) => bounds(v, addr.to_bits()),
            _ => 0..0,
        }
    }

    fn remove(&mut self, index: usize) {
        match self {
            Self::V4(v) => {
                v.remove(index);
            }
            Self::V6(v) => {
                v.remove(index);
            }
        }
    }

    fn retain_active(&mut self, entries: &[Decision], now: Instant) {
        let mut active = entries.iter().map(|d| d.until > now);
        match self {
            Self::V4(v) => v.retain(|_| active.next() == Some(true)),
            Self::V6(v) => v.retain(|_| active.next() == Some(true)),
        }
    }
}

#[derive(Clone)]
struct Table {
    shards: Vec<Arc<Shard>>,
}

impl Default for Table {
    fn default() -> Self {
        Self {
            shards: vec![Arc::default(); 256],
        }
    }
}

// Mix all address bytes, including the high bytes of short CIDR prefixes.
// This only selects a shard. Lookups compare the entire prefix.
fn shard_index(net: IpNet) -> usize {
    let n = match net.addr() {
        IpAddr::V4(v) => u64::from(v.to_bits()),
        IpAddr::V6(v) => {
            let bits = v.to_bits();
            (bits as u64) ^ ((bits >> 64) as u64).rotate_left(17)
        }
    };
    (n.wrapping_mul(0x9e3779b97f4a7c15) >> 56) as usize
}

fn earliest(current: Option<Instant>, when: Instant) -> Option<Instant> {
    Some(current.map_or(when, |t| t.min(when)))
}

const BAN: u8 = 2;

// Ban outranks captcha. An unknown type ranks as the fallback remediation.
fn severity(action: Option<Action>, fallback: Action) -> u8 {
    match action.unwrap_or(fallback) {
        Action::Ban => BAN,
        Action::Captcha => 1,
    }
}

impl Shard {
    fn remove(&mut self, index: usize) {
        self.entries.remove(index);
        self.keys.remove(index);
    }

    fn insert(&mut self, prefix: IpNet, decision: Decision) {
        let range = self.keys.range(prefix);
        let mut end = range.end;
        if let Some(old) = range.rev().find(|&i| self.entries[i].id == decision.id) {
            self.remove(old);
            end -= 1;
        }
        match (&mut self.keys, prefix.addr()) {
            (Keys::V4(keys), IpAddr::V4(addr)) => keys.insert(end, addr.to_bits()),
            (Keys::V6(keys), IpAddr::V6(addr)) => keys.insert(end, addr.to_bits()),
            // A shard holds one family: only an empty default shard switches.
            (Keys::V4(_), IpAddr::V6(addr)) => {
                debug_assert!(self.entries.is_empty());
                self.keys = Keys::V6(vec![addr.to_bits()]);
            }
            (Keys::V6(_), IpAddr::V4(addr)) => {
                debug_assert!(self.entries.is_empty());
                self.keys = Keys::V4(vec![addr.to_bits()]);
            }
        }
        self.entries.insert(end, decision);
    }

    // Full builds append in arrival order and sort once at the end. Sorted
    // inserts would shift the arrays on every record (quadratic at startup).
    fn push_unsorted(&mut self, prefix: IpNet, decision: Decision) {
        match (&mut self.keys, prefix.addr()) {
            (Keys::V4(keys), IpAddr::V4(addr)) => keys.push(addr.to_bits()),
            (Keys::V6(keys), IpAddr::V6(addr)) => keys.push(addr.to_bits()),
            (Keys::V4(_), IpAddr::V6(addr)) => {
                debug_assert!(self.entries.is_empty());
                self.keys = Keys::V6(vec![addr.to_bits()]);
            }
            (Keys::V6(_), IpAddr::V4(addr)) => {
                debug_assert!(self.entries.is_empty());
                self.keys = Keys::V4(vec![addr.to_bits()]);
            }
        }
        self.entries.push(decision);
    }

    fn sort(&mut self) {
        match &mut self.keys {
            Keys::V4(keys) => sort_pairs(keys, &mut self.entries),
            Keys::V6(keys) => sort_pairs(keys, &mut self.entries),
        }
    }
}

// Stable sort by address, so decisions on one prefix keep arrival order
// (latest last). A repeated id on the same prefix keeps only its last
// occurrence, as an incremental insert would. Output is exactly sized.
fn sort_pairs<T: Ord + Copy>(keys: &mut Vec<T>, entries: &mut Vec<Decision>) {
    let mut order: Vec<usize> = (0..keys.len()).collect();
    order.sort_by_key(|&i| keys[i]);
    let mut keep = vec![true; order.len()];
    let mut start = 0;
    while start < order.len() {
        let mut end = start + 1;
        while end < order.len() && keys[order[end]] == keys[order[start]] {
            end += 1;
        }
        for a in start..end {
            if (a + 1..end).any(|b| entries[order[b]].id == entries[order[a]].id) {
                keep[a] = false;
            }
        }
        start = end;
    }
    let kept = keep.iter().filter(|&&k| k).count();
    let mut old: Vec<Option<Decision>> = std::mem::take(entries).into_iter().map(Some).collect();
    let old_keys = std::mem::take(keys);
    keys.reserve_exact(kept);
    entries.reserve_exact(kept);
    for (j, &i) in order.iter().enumerate() {
        if keep[j] {
            keys.push(old_keys[i]);
            entries.extend(old[i].take());
        }
    }
}

impl Snapshot {
    // The most severe active decision wins. Ties go to the longest prefix,
    // then to the latest update. Tables are ordered longest first, so the
    // first ban found is final.
    fn lookup(&self, ip: IpAddr, now: Instant, fallback: Action) -> Option<&Decision> {
        let mut best: Option<(u8, &Decision)> = None;
        for (&Reverse(bits), table) in &self.prefixes[usize::from(ip.is_ipv6())] {
            let Ok(net) = IpNet::new(ip, bits) else {
                continue;
            };
            let prefix = net.trunc();
            let shard = &table.shards[shard_index(prefix)];
            for d in shard.entries[shard.keys.range(prefix)]
                .iter()
                .rev()
                .filter(|d| d.until > now)
            {
                let rank = severity(d.action, fallback);
                if rank == BAN {
                    return Some(d);
                }
                if best.is_none_or(|(b, _)| rank > b) {
                    best = Some((rank, d));
                }
            }
        }
        best.map(|(_, d)| d)
    }

    fn remove(&mut self, prefix: IpNet, id: u64) {
        let tables = &mut self.prefixes[usize::from(prefix.addr().is_ipv6())];
        let key = Reverse(prefix.prefix_len());
        let Some(table) = tables.get_mut(&key) else {
            return;
        };
        let idx = shard_index(prefix);
        let shard = &table.shards[idx];
        let Some(old) = shard
            .keys
            .range(prefix)
            .rev()
            .find(|&i| shard.entries[i].id == id)
        else {
            return;
        };
        let shard = Arc::make_mut(&mut Arc::make_mut(table).shards[idx]);
        shard.remove(old);
        if shard.entries.is_empty() && table.shards.iter().all(|s| s.entries.is_empty()) {
            tables.remove(&key);
        }
    }

    fn insert(&mut self, prefix: IpNet, decision: Decision) {
        let table = self.prefixes[usize::from(prefix.addr().is_ipv6())]
            .entry(Reverse(prefix.prefix_len()))
            .or_default();
        let shard = Arc::make_mut(&mut Arc::make_mut(table).shards[shard_index(prefix)]);
        self.next_expiry = earliest(self.next_expiry, decision.until);
        shard.next_expiry = earliest(shard.next_expiry, decision.until);
        shard.insert(prefix, decision);
    }

    fn append(&mut self, prefix: IpNet, decision: Decision) {
        let table = self.prefixes[usize::from(prefix.addr().is_ipv6())]
            .entry(Reverse(prefix.prefix_len()))
            .or_default();
        let shard = Arc::make_mut(&mut Arc::make_mut(table).shards[shard_index(prefix)]);
        self.next_expiry = earliest(self.next_expiry, decision.until);
        shard.next_expiry = earliest(shard.next_expiry, decision.until);
        shard.push_unsorted(prefix, decision);
    }

    // Completes a build made with append(). The snapshot is still private,
    // so make_mut never copies.
    fn finish_build(&mut self) {
        for tables in &mut self.prefixes {
            for table in tables.values_mut() {
                for shard in &mut Arc::make_mut(table).shards {
                    if !shard.entries.is_empty() {
                        Arc::make_mut(shard).sort();
                    }
                }
            }
        }
    }

    fn prune(&mut self, now: Instant) {
        self.next_expiry = None;
        for tables in &mut self.prefixes {
            tables.retain(|_, table| {
                for index in 0..table.shards.len() {
                    let Some(t) = table.shards[index].next_expiry else {
                        continue;
                    };
                    if t > now {
                        self.next_expiry = earliest(self.next_expiry, t);
                        continue;
                    }
                    let shard = Arc::make_mut(&mut Arc::make_mut(table).shards[index]);
                    shard.next_expiry = None;
                    shard.keys.retain_active(&shard.entries, now);
                    shard.entries.retain(|d| {
                        if d.until <= now {
                            return false;
                        }
                        shard.next_expiry = earliest(shard.next_expiry, d.until);
                        true
                    });
                    if let Some(next) = shard.next_expiry {
                        self.next_expiry = earliest(self.next_expiry, next);
                    }
                }
                table.shards.iter().any(|s| !s.entries.is_empty())
            });
        }
    }
}

#[derive(Deserialize)]
struct Record {
    id: u64,
    scope: String,
    value: String,
    #[serde(rename = "type")]
    kind: Option<String>,
    duration: Option<String>,
    origin: Option<String>,
    scenario: Option<String>,
}

impl Record {
    fn decision(self, now: Instant) -> Result<Option<Decision>, &'static str> {
        let duration = self.duration.ok_or("missing duration")?;
        let ttl = humantime::parse_duration(duration.strip_prefix('-').unwrap_or(&duration))
            .map_err(|_| "invalid duration")?;
        if duration.starts_with('-') || ttl.is_zero() {
            return Ok(None);
        }
        let until = now.checked_add(ttl).ok_or("duration overflow")?;
        let action = match self.kind.as_deref().ok_or("missing type")? {
            "ban" => Some(Action::Ban),
            "captcha" => Some(Action::Captcha),
            // A LAPI challenge has no page to relay.
            "challenge" => Some(Action::Ban),
            _ => None,
        };
        Ok(Some(Decision {
            id: self.id,
            action,
            until,
            origin: match (self.origin, self.scenario) {
                (Some(o), Some(s)) if o == "lists" => format!("lists:{s}").into(),
                (Some(o), _) => o.into(),
                _ => "unknown".into(),
            },
        }))
    }
}

// Parsed changes stay private until the HTTP stream *and* JSON document
// complete. Deletions precede additions regardless of JSON field order.
#[derive(Default)]
struct Delta {
    // At startup and during a full resync there is no previous base to update.
    // Build the replacement privately and publish only after validating the whole envelope.
    full: Option<Snapshot>,
    origins: std::collections::HashSet<Arc<str>>,
    deleted: Vec<(IpNet, u64)>,
    added: Vec<(IpNet, Decision)>,
}

fn network(value: &str) -> Result<IpNet, &'static str> {
    let net = value
        .parse::<IpNet>()
        .or_else(|_| value.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| "invalid IP or range")?
        .trunc();
    // Source addresses are canonicalized too. Treat a mapped v6 prefix
    // wholly inside ::ffff:0:0/96 as the corresponding IPv4 network.
    if let IpNet::V6(v6) = net {
        if let Some(v4) = v6.addr().to_ipv4_mapped() {
            let bits = v6
                .prefix_len()
                .checked_sub(96)
                .ok_or("invalid mapped network")?;
            return IpNet::new(v4.into(), bits).map_err(|_| "invalid mapped network");
        }
    }
    Ok(net)
}

impl Delta {
    fn push(&mut self, record: Record, deleted: bool, now: Instant) -> Result<(), &'static str> {
        if !record.scope.eq_ignore_ascii_case("ip") && !record.scope.eq_ignore_ascii_case("range") {
            return Ok(());
        }
        let prefix = network(&record.value)?;
        if deleted {
            if self.full.is_none() {
                self.deleted.push((prefix, record.id));
            }
            return Ok(());
        }
        if let Some(mut decision) = record.decision(now)? {
            if let Some(origin) = self.origins.get(&decision.origin) {
                decision.origin = Arc::clone(origin);
            } else {
                self.origins.insert(Arc::clone(&decision.origin));
            }
            if let Some(full) = &mut self.full {
                full.append(prefix, decision);
            } else {
                self.added.push((prefix, decision));
            }
        }
        Ok(())
    }

    fn apply(self, previous: Option<Arc<Snapshot>>, now: Instant) -> Arc<Snapshot> {
        if let Some(mut full) = self.full {
            full.finish_build();
            if full.next_expiry.is_some_and(|t| t <= now) {
                full.prune(now);
            }
            return Arc::new(full);
        }
        let mut next = previous.unwrap_or_default();
        if !self.deleted.is_empty() || !self.added.is_empty() {
            let snapshot = Arc::make_mut(&mut next);
            for (net, id) in self.deleted {
                snapshot.remove(net, id);
            }
            for (net, d) in self.added {
                snapshot.insert(net, d);
            }
        }
        if next.next_expiry.is_some_and(|t| t <= now) {
            Arc::make_mut(&mut next).prune(now);
        }
        next
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    use std::{hint::black_box, time::Duration};

    #[test]
    fn small_delta_shares_unchanged_shards_and_prunes_only_expired_entries() {
        let now = Instant::now();
        let a = network("192.0.2.1").unwrap();
        let b = network("192.0.2.2").unwrap();
        assert_ne!(shard_index(a), shard_index(b));
        let decision = |ttl| Decision {
            id: 1,
            action: Some(Action::Ban),
            origin: "cscli".into(),
            until: now + Duration::from_secs(ttl),
        };
        let mut initial = Snapshot::default();
        initial.insert(a, decision(1));
        initial.insert(b, decision(10));
        let before = Arc::new(initial);
        let next = Delta::default().apply(Some(before.clone()), now + Duration::from_secs(2));
        let table = |s: &Snapshot| s.prefixes[0][&Reverse(32)].clone();
        assert!(Arc::ptr_eq(
            &table(&before).shards[shard_index(b)],
            &table(&next).shards[shard_index(b)]
        ));
        assert!(before.lookup(a.addr(), now, Action::Ban).is_some());
        assert!(next.lookup(a.addr(), now, Action::Ban).is_none());
        assert_eq!(next.next_expiry, Some(now + Duration::from_secs(10)));
    }

    #[test]
    fn lapi_challenge_is_a_ban_and_unknown_types_use_the_fallback() {
        let record = |kind: &str| Record {
            id: 1,
            scope: "Ip".into(),
            value: "192.0.2.1".into(),
            kind: Some(kind.into()),
            duration: Some("1h".into()),
            origin: None,
            scenario: None,
        };
        let action = |kind| {
            record(kind)
                .decision(Instant::now())
                .unwrap()
                .unwrap()
                .action
        };
        assert_eq!(action("challenge"), Some(Action::Ban));
        assert_eq!(action("captcha"), Some(Action::Captcha));
        assert_eq!(action("custom"), None);
    }

    fn add(s: &mut Snapshot, net: &str, id: u64, action: Option<Action>, until: Instant) {
        let decision = Decision {
            id,
            action,
            origin: "cscli".into(),
            until,
        };
        s.insert(network(net).unwrap(), decision);
    }

    #[test]
    fn captcha_on_longer_prefix_does_not_hide_ban() {
        let now = Instant::now();
        let hour = now + Duration::from_secs(3600);
        let mut s = Snapshot::default();
        add(&mut s, "192.0.2.0/24", 1, Some(Action::Ban), hour);
        add(&mut s, "192.0.2.7/32", 2, Some(Action::Captcha), hour);
        let d = s
            .lookup("192.0.2.7".parse().unwrap(), now, Action::Captcha)
            .unwrap();
        assert_eq!((d.id, d.action), (1, Some(Action::Ban)));
    }

    #[test]
    fn later_captcha_does_not_hide_ban() {
        let now = Instant::now();
        let hour = now + Duration::from_secs(3600);
        let mut s = Snapshot::default();
        add(&mut s, "192.0.2.7/32", 1, Some(Action::Ban), hour);
        add(&mut s, "192.0.2.7/32", 2, Some(Action::Captcha), hour);
        let d = s
            .lookup("192.0.2.7".parse().unwrap(), now, Action::Captcha)
            .unwrap();
        assert_eq!((d.id, d.action), (1, Some(Action::Ban)));
    }

    #[test]
    fn expired_ban_does_not_outrank_active_captcha() {
        let now = Instant::now();
        let mut s = Snapshot::default();
        add(&mut s, "192.0.2.0/24", 1, Some(Action::Ban), now);
        add(
            &mut s,
            "192.0.2.7/32",
            2,
            Some(Action::Captcha),
            now + Duration::from_secs(3600),
        );
        add(&mut s, "192.0.2.7/32", 3, Some(Action::Ban), now);
        let d = s
            .lookup("192.0.2.7".parse().unwrap(), now, Action::Ban)
            .unwrap();
        assert_eq!((d.id, d.action), (2, Some(Action::Captcha)));
    }

    #[test]
    fn deleting_ban_reveals_captcha() {
        let now = Instant::now();
        let hour = now + Duration::from_secs(3600);
        let mut s = Snapshot::default();
        add(&mut s, "192.0.2.0/24", 1, Some(Action::Ban), hour);
        add(&mut s, "192.0.2.7/32", 2, Some(Action::Captcha), hour);
        s.remove(network("192.0.2.0/24").unwrap(), 1);
        let d = s
            .lookup("192.0.2.7".parse().unwrap(), now, Action::Captcha)
            .unwrap();
        assert_eq!((d.id, d.action), (2, Some(Action::Captcha)));
    }

    #[test]
    fn unknown_type_ranks_as_fallback() {
        let now = Instant::now();
        let hour = now + Duration::from_secs(3600);
        let ip = "192.0.2.7".parse().unwrap();
        // Unknown type on the shorter prefix, captcha on the longer one.
        let mut s = Snapshot::default();
        add(&mut s, "192.0.2.0/24", 1, None, hour);
        add(&mut s, "192.0.2.7/32", 2, Some(Action::Captcha), hour);
        assert_eq!(s.lookup(ip, now, Action::Ban).unwrap().id, 1);
        assert_eq!(s.lookup(ip, now, Action::Captcha).unwrap().id, 2);
        // And the reverse: the tie still goes to the longest prefix.
        let mut s = Snapshot::default();
        add(&mut s, "192.0.2.0/24", 1, Some(Action::Captcha), hour);
        add(&mut s, "192.0.2.7/32", 2, None, hour);
        assert_eq!(s.lookup(ip, now, Action::Captcha).unwrap().id, 2);
        assert_eq!(s.lookup(ip, now, Action::Ban).unwrap().id, 2);
    }

    // A startup build (append + one sort) must equal record-by-record inserts:
    // same addresses, same decision order per prefix, same dedup by id.
    #[test]
    fn full_build_matches_incremental_inserts() {
        let now = Instant::now();
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut records = vec![];
        for _ in 0..20_000 {
            let r = next();
            let net = match r % 5 {
                0 => format!("10.{}.{}.0/24", r >> 8 & 3, r >> 16 & 7),
                1 => format!("2001:db8::{:x}", r >> 8 & 63),
                2 => format!("2001:db8:{:x}::/48", r >> 8 & 7),
                _ => format!("10.{}.{}.{}", r >> 8 & 3, r >> 16 & 7, r >> 24 & 31),
            };
            let action = [Some(Action::Ban), Some(Action::Captcha), None][(r >> 32) as usize % 3];
            let ttl = Duration::from_secs(1 + (r >> 40) % 7200);
            // Few ids, so the same id often repeats on the same prefix.
            records.push((network(&net).unwrap(), (r >> 50) % 50, action, now + ttl));
        }
        let decision = |&(_, id, action, until): &(IpNet, u64, Option<Action>, Instant)| Decision {
            id,
            action,
            origin: "cscli".into(),
            until,
        };
        let mut incremental = Snapshot::default();
        let mut full = Delta {
            full: Some(Snapshot::default()),
            ..Default::default()
        };
        for r in &records {
            incremental.insert(r.0, decision(r));
            full.full.as_mut().unwrap().append(r.0, decision(r));
        }
        let full = full.apply(None, now);
        let dump = |s: &Snapshot| {
            let mut out = vec![];
            for tables in &s.prefixes {
                for (len, table) in tables {
                    for shard in &table.shards {
                        let keys: Vec<u128> = match &shard.keys {
                            Keys::V4(k) => k.iter().map(|&a| u128::from(a)).collect(),
                            Keys::V6(k) => k.clone(),
                        };
                        assert_eq!(keys.len(), shard.entries.len());
                        let ids: Vec<u64> = shard.entries.iter().map(|d| d.id).collect();
                        out.push((len.0, keys, ids));
                    }
                }
            }
            out
        };
        assert_eq!(dump(&incremental), dump(&full));
        for probe in [
            "10.1.2.3",
            "10.0.0.9",
            "2001:db8::5",
            "2001:db8:3::1",
            "192.0.2.1",
        ] {
            let ip: IpAddr = probe.parse().unwrap();
            for fallback in [Action::Ban, Action::Captcha] {
                for t in [now, now + Duration::from_secs(3600)] {
                    assert_eq!(
                        incremental.lookup(ip, t, fallback).map(|d| d.id),
                        full.lookup(ip, t, fallback).map(|d| d.id),
                    );
                }
            }
        }
    }

    // Keep an Arc to the published snapshot, as the real cache does.
    // BENCH_N sets the list size (default 250000, addresses in random order).
    #[test]
    #[ignore = "local release-mode microbenchmark, no timing threshold"]
    fn cache_costs() {
        let n: u32 = std::env::var("BENCH_N")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(250_000);
        let start = Instant::now();
        let decision = Decision {
            id: 1,
            action: Some(Action::Ban),
            origin: "CAPI".into(),
            until: start + Duration::from_secs(3600),
        };
        // Odd multiplier: a bijection on the low 24 bits, so n distinct IPs in random order.
        let ip = |i: u32| {
            IpAddr::from((0x0a00_0000 + (i.wrapping_mul(0x9e37_79b1) & 0x00ff_ffff)).to_be_bytes())
        };
        let addr = |i| IpNet::from(ip(i));
        let timer = Instant::now();
        let mut initial = Delta {
            full: Some(Snapshot::default()),
            ..Default::default()
        };
        for i in 0..n {
            initial
                .full
                .as_mut()
                .unwrap()
                .append(addr(i), decision.clone());
        }
        let mut snapshot = initial.apply(None, start);
        let build = timer.elapsed().as_millis();
        let mut changes = vec![];
        let mut hits = vec![];
        let mut misses = vec![];
        for k in 0..15 {
            let delta = Delta {
                deleted: vec![(addr(k), 1)],
                added: vec![(addr(k + n), decision.clone())],
                ..Default::default()
            };
            let now = Instant::now();
            let next = delta.apply(Some(snapshot.clone()), start);
            changes.push(now.elapsed().as_micros());
            snapshot = next;
            let now = Instant::now();
            for i in 100..200_100 {
                black_box(snapshot.lookup(black_box(ip(i % n)), start, Action::Ban));
            }
            hits.push(now.elapsed().as_nanos() / 200_000);
            let now = Instant::now();
            for i in 0..200_000u32 {
                let miss = IpAddr::from((0xc000_0000 + i).to_be_bytes());
                black_box(snapshot.lookup(black_box(miss), start, Action::Ban));
            }
            misses.push(now.elapsed().as_nanos() / 200_000);
        }
        changes.sort();
        hits.sort();
        misses.sort();
        println!(
            "{n} IPv4 random order: startup build {build} ms, median of 15: delta {} us, lookup hit {} ns, miss {} ns",
            changes[7], hits[7], misses[7]
        );
    }
}
