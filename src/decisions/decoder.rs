//! Frame the two arrays incrementally; serde handles all record contents,
//! including nested values, escaping and multi-byte characters across chunks.
use std::time::Instant;

use serde::de::DeserializeOwned;

use super::Delta;

const MAX_RECORD_BYTES: usize = 64 * 1024;

#[derive(Default, Clone, Copy)]
enum State {
    #[default]
    Start,
    Key,
    Colon,
    Array,
    First,
    Record,
    AfterRecord,
    AfterArray,
    End,
}

#[derive(Default)]
pub(super) struct Decoder {
    state: State,
    seen_new: bool,
    seen_deleted: bool,
    deleting: bool,
    pending: Vec<u8>,
    delta: Delta,
}

fn value<T: DeserializeOwned>(input: &[u8]) -> Result<Option<(T, usize)>, &'static str> {
    let mut stream = serde_json::Deserializer::from_slice(input).into_iter::<T>();
    match stream.next() {
        Some(Ok(item)) if stream.byte_offset() <= MAX_RECORD_BYTES => {
            Ok(Some((item, stream.byte_offset())))
        }
        Some(Err(e)) if e.is_eof() && input.len() < MAX_RECORD_BYTES => Ok(None),
        _ => Err("invalid or oversized JSON value"),
    }
}

impl Decoder {
    pub fn new(startup: bool) -> Self {
        Self {
            delta: Delta {
                full: startup.then(super::Snapshot::default),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    pub fn feed(&mut self, data: &[u8], now: Instant) -> Result<(), &'static str> {
        use State::*;
        self.pending.extend_from_slice(data);
        let mut rest = self.pending.as_slice();
        while let Some(&byte) = rest.first() {
            if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
                rest = &rest[1..];
                continue;
            }
            let mut size = 1;
            self.state = match (self.state, byte) {
                (Start, b'{') => Key,
                (Key, b'"') => {
                    let Some((name, n)) = value::<String>(rest)? else {
                        break;
                    };
                    size = n;
                    self.deleting = match name.as_str() {
                        "deleted" if !self.seen_deleted => {
                            self.seen_deleted = true;
                            true
                        }
                        "new" if !self.seen_new => {
                            self.seen_new = true;
                            false
                        }
                        _ => return Err("unknown or duplicate stream field"),
                    };
                    Colon
                }
                (Colon, b':') => Array,
                (Array, b'n') => {
                    let Some(((), n)) = value::<()>(rest)? else {
                        break;
                    };
                    size = n;
                    AfterArray
                }
                (Array, b'[') => First,
                (First | AfterRecord, b']') => AfterArray,
                (First | Record, b'{') => {
                    let Some((record, n)) = value::<super::Record>(rest)? else {
                        break;
                    };
                    size = n;
                    self.delta.push(record, self.deleting, now)?;
                    AfterRecord
                }
                (AfterRecord, b',') => Record,
                (AfterArray, b',') => Key,
                (AfterArray, b'}') if self.seen_new && self.seen_deleted => End,
                _ => return Err("invalid decisions stream envelope"),
            };
            rest = &rest[size..];
        }
        let consumed = self.pending.len() - rest.len();
        self.pending.drain(..consumed);
        Ok(())
    }

    pub fn finish(self) -> Result<Delta, &'static str> {
        match self.state {
            State::End if self.pending.is_empty() => Ok(self.delta),
            _ => Err("incomplete decisions stream"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Action;
    use std::{sync::Arc, time::Duration};

    const INPUT: &str = r#"{
        "new":[
            {"id":1,"scope":"Range","value":"192.0.2.5/24","type":"ban","duration":"2h0m4.123456789s","origin":"CAPI","scenario":"ç } ] \""},
            {"id":2,"scope":"Ip","value":"192.0.2.7","type":"captcha","duration":"3s"},
            {"id":3,"scope":"ip","value":"2001:db8::/32","type":"ban","duration":"1h"},
            {"id":4,"scope":"ip","value":"203.0.113.1/32","type":"custom","duration":"1h"}
        ],
        "deleted":null
    }"#;

    fn decode(data: &str, now: Instant) -> Result<Delta, &'static str> {
        let mut decoder = Decoder::default();
        for part in data.as_bytes().chunks(1) {
            decoder.feed(part, now)?;
        }
        decoder.finish()
    }

    #[test]
    fn fragmented_json_and_longest_prefix() {
        let now = Instant::now();
        let snapshot = decode(INPUT, now).unwrap().apply(None, now);
        let lookup = |ip: &str| snapshot.lookup(ip.parse().unwrap(), now, Action::Ban);
        // The /24 ban outranks the /32 captcha.
        assert_eq!(lookup("192.0.2.7").unwrap().action, Some(Action::Ban));
        assert_eq!(&*lookup("192.0.2.9").unwrap().origin, "CAPI");
        assert_eq!(lookup("2001:db8::1").unwrap().id, 3);
        assert_eq!(lookup("203.0.113.1").unwrap().action, None);
        assert!(lookup("2001:dead::1").is_none());
        assert!(lookup("192.0.3.8").is_none());
        let later = now + Duration::from_secs(3);
        assert_eq!(
            snapshot
                .lookup("192.0.2.7".parse().unwrap(), later, Action::Ban)
                .unwrap()
                .id,
            1
        );
    }

    #[test]
    fn latest_active_decision_and_deletions_are_per_id() {
        let now = Instant::now();
        let ip = "192.0.2.7".parse().unwrap();
        let old = decode(INPUT, now).unwrap().apply(None, now);
        let new = decode(r#"{"new":[{"id":5,"scope":"Ip","value":"192.0.2.7","type":"ban","duration":"1m"}],"deleted":[]}"#, now)
            .unwrap().apply(Some(old.clone()), now);
        // The /24 ban (id 1) outranks the /32 captcha (id 2).
        assert_eq!(old.lookup(ip, now, Action::Ban).unwrap().id, 1);
        assert_eq!(new.lookup(ip, now, Action::Ban).unwrap().id, 5);
        let deleted = decode(
            r#"{"deleted":[{"id":5,"scope":"ip","value":"192.0.2.7/32"}],"new":null}"#,
            now,
        )
        .unwrap()
        .apply(Some(new), now);
        assert_eq!(deleted.lookup(ip, now, Action::Ban).unwrap().id, 1);
        let unbanned = decode(
            r#"{"deleted":[{"id":1,"scope":"range","value":"192.0.2.0/24"}],"new":null}"#,
            now,
        )
        .unwrap()
        .apply(Some(deleted.clone()), now);
        assert_eq!(unbanned.lookup(ip, now, Action::Ban).unwrap().id, 2);
        let empty = decode(r#"{"new":null,"deleted":null}"#, now)
            .unwrap()
            .apply(Some(deleted.clone()), now);
        assert!(Arc::ptr_eq(&empty, &deleted));
    }

    #[test]
    fn expiring_specific_ban_reveals_less_specific_one() {
        let now = Instant::now();
        let data = r#"{"deleted":[],"new":[
            {"id":1,"scope":"Range","value":"198.51.100.0/24","type":"ban","duration":"2h"},
            {"id":2,"scope":"Ip","value":"198.51.100.9","type":"ban","duration":"3s"}
        ]}"#;
        let cache = decode(data, now).unwrap().apply(None, now);
        let ip = "198.51.100.9".parse().unwrap();
        let at = |s| cache.lookup(ip, now + Duration::from_secs(s), Action::Ban);
        assert_eq!(at(2).unwrap().id, 2);
        assert_eq!(at(3).unwrap().id, 1);
    }

    #[test]
    fn mapped_cidr_and_subsecond_ttl() {
        let now = Instant::now();
        let data = r#"{"deleted":[],"new":[
            {"id":8,"scope":"Range","value":"::ffff:198.51.100.0/120","type":"ban","duration":"500µs"},
            {"id":9,"scope":"Ip","value":"198.51.100.1","type":"ban","duration":"-1s"}
        ]}"#;
        let cache = decode(data, now).unwrap().apply(None, now);
        let ip = "198.51.100.1".parse().unwrap();
        assert_eq!(cache.lookup(ip, now, Action::Ban).unwrap().id, 8);
        let later = now + Duration::from_micros(500);
        let pruned = Delta::default().apply(Some(cache), later);
        assert!(pruned.prefixes.iter().all(|p| p.is_empty()));
        assert!(pruned.lookup(ip, later, Action::Ban).is_none());
    }

    #[test]
    fn large_startup_retains_only_the_unfinished_record_as_json() {
        let mut decoder = Decoder::new(true);
        let now = Instant::now();
        decoder.feed(br#"{"deleted":null,"new":["#, now).unwrap();
        for id in 0..12_000 {
            let item = format!(
                r#"{}{{"id":{},"scope":"Ip","value":"10.1.{}.{}","type":"ban","duration":"30m","scenario":"integration"}}"#,
                if id == 0 { "" } else { "," },
                id,
                id / 256,
                id % 256
            );
            decoder.feed(item.as_bytes(), now).unwrap();
            assert!(decoder.pending.is_empty());
        }
        decoder.feed(b"]}", now).unwrap();
        let snapshot = decoder.finish().unwrap().apply(None, now);
        assert_eq!(
            snapshot
                .lookup("10.1.46.223".parse().unwrap(), now, Action::Ban)
                .unwrap()
                .id,
            11999
        );
    }

    #[test]
    fn invalid_or_truncated_payload_cannot_replace_cache() {
        for s in [
            "",
            "{}",
            r#"{"new":[]}"#,
            r#"{"new":null,"deleted":null}x"#,
            r#"{"new":[{}],"deleted":null}"#,
            r#"{"new":[{"id":1,"scope":"Ip","value":"invalid","type":"ban","duration":"1h"}],"deleted":[]}"#,
            r#"{"new":null,"deleted":null,"new":[]}"#,
            &INPUT[..INPUT.len() - 1],
        ] {
            assert!(decode(s, Instant::now()).is_err(), "{s}");
        }
    }
}
