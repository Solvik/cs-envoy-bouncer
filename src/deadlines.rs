//! Optional per-phase deadlines. One sleeping thread per configuration,
//! never a thread per request. Only the worker touches an HTTP filter.
use std::{
    collections::BTreeMap,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::Instant,
};

use crate::shared::lock;
use envoy_proxy_dynamic_modules_rust_sdk::EnvoyHttpFilterScheduler;

type Key = (Instant, u64);
#[derive(Default)]
struct State {
    next_id: u64,
    events: BTreeMap<Key, Box<dyn EnvoyHttpFilterScheduler>>,
    shutdown: bool,
}

#[derive(Default)]
struct Queue {
    state: Mutex<State>,
    wake: Condvar,
}

impl Queue {
    fn run(&self) {
        let mut state = lock(&self.state);
        while !state.shutdown {
            if let Some((&(when, _), _)) = state.events.first_key_value() {
                let remaining = when.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    if let Some(((_, id), scheduler)) = state.events.pop_first() {
                        // commit only posts to the dispatcher. Serialize it with
                        // Alarm::drop so a worker can quiesce all of its events.
                        scheduler.commit(id);
                    }
                } else {
                    state = self
                        .wake
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            } else {
                state = self.wake.wait(state).unwrap_or_else(|e| e.into_inner());
            }
        }
    }
}

pub struct Timer {
    queue: Arc<Queue>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Timer {
    pub fn new() -> Result<Self, String> {
        let queue = Arc::new(Queue::default());
        let target = queue.clone();
        let worker = thread::Builder::new()
            .name("crowdsec-deadlines".into())
            .spawn(move || target.run())
            .map_err(|e| format!("cannot start timer: {e}"))?;
        Ok(Self {
            queue,
            worker: Some(worker),
        })
    }

    pub fn at(&self, when: Instant, scheduler: impl EnvoyHttpFilterScheduler + 'static) -> Alarm {
        let mut state = lock(&self.queue.state);
        state.next_id = state.next_id.wrapping_add(1);
        let key = (when, state.next_id);
        let wake = state
            .events
            .first_key_value()
            .is_none_or(|(first, _)| key < *first);
        state.events.insert(key, Box::new(scheduler));
        if wake {
            self.queue.wake.notify_one();
        }
        Alarm {
            queue: self.queue.clone(),
            key,
        }
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        lock(&self.queue.state).shutdown = true;
        self.queue.wake.notify_one();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

pub struct Alarm {
    queue: Arc<Queue>,
    key: Key,
}

impl Alarm {
    pub fn id(&self) -> u64 {
        self.key.1
    }
}

impl Drop for Alarm {
    fn drop(&mut self) {
        lock(&self.queue.state).events.remove(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};

    struct Scheduler(mpsc::Sender<u64>);
    impl EnvoyHttpFilterScheduler for Scheduler {
        fn commit(&self, id: u64) {
            let _ = self.0.send(id);
        }
    }

    #[test]
    fn deadlines_wake_early_and_cancel_on_drop() {
        let timer = Timer::new().unwrap();
        let (tx, rx) = mpsc::channel();
        let later = timer.at(
            Instant::now() + Duration::from_secs(60),
            Scheduler(tx.clone()),
        );
        let due = timer.at(Instant::now(), Scheduler(tx));
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), due.id());
        drop(later);
        assert!(lock(&timer.queue.state).events.is_empty());
    }
}
