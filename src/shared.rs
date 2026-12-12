//! One scheduler and one shared state per (cluster, key) in each registry.
#[cfg(not(test))]
use envoy_proxy_dynamic_modules_rust_sdk::envoy_log_warn;
use envoy_proxy_dynamic_modules_rust_sdk::EnvoyHttpFilterConfigScheduler;
use std::collections::{hash_map::Entry, HashMap};
#[cfg(test)]
use std::eprintln as envoy_log_warn;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, LazyLock, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;
pub type Key = (Arc<str>, Arc<str>);
pub type Registry<T> = LazyLock<Mutex<HashMap<Key, Group<T>>>>;
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

struct Member {
    id: u64,
    scheduler: Box<dyn EnvoyHttpFilterConfigScheduler>,
    frequency: Duration,
    timeout_ms: u64,
}

pub struct Group<T> {
    shared: Arc<T>,
    members: Arc<Mutex<Vec<Member>>>,
    wake: mpsc::Sender<()>,
    timer: thread::JoinHandle<()>,
}

impl<T: Default> Group<T> {
    fn new(event: u64, immediate: bool) -> Result<Self, &'static str> {
        let members = Arc::new(Mutex::new(Vec::<Member>::new()));
        let subscribers = members.clone();
        let (wake, events) = mpsc::channel();
        let timer = thread::Builder::new()
            .name("crowdsec-lapi".into())
            .spawn(move || {
                // The first wake is sent only once the owner is registered. Holding
                // this guard across commit serializes scheduler use with Drop.
                if events.recv().is_err() {
                    return;
                }
                let mut tick = immediate;
                loop {
                    let interval = {
                        let members = lock(&subscribers);
                        let Some(owner) = members.first() else { return };
                        if tick {
                            owner.scheduler.commit(event);
                        }
                        owner.frequency
                    };
                    tick = match events.recv_timeout(interval) {
                        Err(mpsc::RecvTimeoutError::Disconnected) => return,
                        Err(mpsc::RecvTimeoutError::Timeout) => true,
                        Ok(()) => immediate,
                    };
                }
            })
            .map_err(|_| "cannot start LAPI timer")?;
        Ok(Self {
            shared: Arc::default(),
            members,
            wake,
            timer,
        })
    }
}

pub struct Lease<T: 'static> {
    registry: &'static Registry<T>,
    id: u64,
    key: Key,
    pub shared: Arc<T>,
}

impl<T: Default> Lease<T> {
    pub fn register(
        store: &'static Registry<T>,
        key: Key,
        scheduler: Box<dyn EnvoyHttpFilterConfigScheduler>,
        frequency: Duration,
        timeout_ms: u64,
        event: u64,
        immediate: bool,
    ) -> Result<Self, &'static str> {
        let mut registry = lock(store);
        let group = match registry.entry(key.clone()) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => e.insert(Group::new(event, immediate)?),
        };
        let mut members = lock(&group.members);
        if members
            .first()
            .is_some_and(|m| m.frequency != frequency || m.timeout_ms != timeout_ms)
        {
            envoy_log_warn!(
                "crowdsec: shared LAPI timer uses its first active configuration's timing"
            );
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        members.push(Member {
            id,
            scheduler,
            frequency,
            timeout_ms,
        });
        if members.len() == 1 {
            let _ = group.wake.send(());
        }
        Ok(Self {
            registry: store,
            id,
            key,
            shared: group.shared.clone(),
        })
    }
}

impl<T> Drop for Lease<T> {
    fn drop(&mut self) {
        let mut registry = lock(self.registry);
        let Some(group) = registry.get(&self.key) else {
            return;
        };
        let mut members = lock(&group.members);
        let was_owner = members.first().is_some_and(|m| m.id == self.id);
        members.retain(|m| m.id != self.id);
        if members.is_empty() {
            drop(members);
            if let Some(group) = registry.remove(&self.key) {
                drop(group.wake);
                let _ = group.timer.join();
            }
        } else if was_owner {
            let _ = group.wake.send(());
        }
    }
}
