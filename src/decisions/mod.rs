mod decoder;
pub mod live;
mod stream;

pub use stream::{Cache, Subscription};

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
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
    entries: HashMap<IpNet, Vec<Decision>>,
    next_expiry: Option<Instant>,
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
// This only selects a shard. HashMap still hashes and compares the full key.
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
            let Some(entries) = table.shards[shard_index(prefix)].entries.get(&prefix) else {
                continue;
            };
            for d in entries.iter().rev().filter(|d| d.until > now) {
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
        if !table.shards[idx].entries.contains_key(&prefix) {
            return;
        }
        let shard = Arc::make_mut(&mut Arc::make_mut(table).shards[idx]);
        if let Some(entries) = shard.entries.get_mut(&prefix) {
            entries.retain(|d| d.id != id);
            if entries.is_empty() {
                shard.entries.remove(&prefix);
            }
        }
        if shard.entries.is_empty() && table.shards.iter().all(|s| s.entries.is_empty()) {
            tables.remove(&key);
        }
    }

    fn insert(&mut self, prefix: IpNet, decision: Decision) {
        use std::collections::hash_map::Entry;
        let table = self.prefixes[usize::from(prefix.addr().is_ipv6())]
            .entry(Reverse(prefix.prefix_len()))
            .or_default();
        let shard = Arc::make_mut(&mut Arc::make_mut(table).shards[shard_index(prefix)]);
        self.next_expiry = earliest(self.next_expiry, decision.until);
        shard.next_expiry = earliest(shard.next_expiry, decision.until);
        match shard.entries.entry(prefix) {
            Entry::Vacant(slot) => {
                slot.insert(vec![decision]);
            }
            Entry::Occupied(mut slot) => {
                let entries = slot.get_mut();
                entries.retain(|d| d.id != decision.id);
                entries.push(decision);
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
                    shard.entries.retain(|_, entries| {
                        entries.retain(|d| d.until > now);
                        for d in entries.iter() {
                            shard.next_expiry = earliest(shard.next_expiry, d.until);
                        }
                        !entries.is_empty()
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
            self.deleted.push((prefix, record.id));
            return Ok(());
        }
        if let Some(decision) = record.decision(now)? {
            self.added.push((prefix, decision));
        }
        Ok(())
    }

    fn apply(self, previous: Option<Arc<Snapshot>>, now: Instant) -> Arc<Snapshot> {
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

    // Keep an Arc to the published snapshot, as the real cache does.
    #[test]
    #[ignore = "local release-mode microbenchmark, no timing threshold"]
    fn cache_costs() {
        let start = Instant::now();
        let decision = Decision {
            id: 1,
            action: Some(Action::Ban),
            origin: "CAPI".into(),
            until: start + Duration::from_secs(3600),
        };
        let ip = |i: u32| IpAddr::from((0x0a00_0000 + i).to_be_bytes());
        let addr = |i| IpNet::from(ip(i));
        let mut snapshot = Arc::new(Snapshot::default());
        let mut initial = Delta::default();
        for i in 0..100_000 {
            initial.added.push((addr(i), decision.clone()));
        }
        snapshot = initial.apply(Some(snapshot), start);
        let mut changes = vec![];
        let mut reads = vec![];
        for k in 0..15 {
            let delta = Delta {
                deleted: vec![(addr(k), 1)],
                added: vec![(addr(k + 100_000), decision.clone())],
            };
            let now = Instant::now();
            let next = delta.apply(Some(snapshot.clone()), start);
            changes.push(now.elapsed().as_micros());
            snapshot = next;
            let now = Instant::now();
            for i in 0..200_000 {
                black_box(snapshot.lookup(black_box(ip(i)), start, Action::Ban));
            }
            reads.push(now.elapsed().as_nanos() / 200_000);
        }
        changes.sort();
        reads.sort();
        println!(
            "100k IPv4, median of 15 runs: delta {} us, lookup {} ns",
            changes[7], reads[7]
        );
    }
}
