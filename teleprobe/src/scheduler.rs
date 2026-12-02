use std::collections::HashSet;
use std::pin::pin;
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::Notify;

/// Coordinates exclusive access to sets of targets.
///
/// A job waits until every target it needs is free, then claims all of them
/// atomically. This avoids deadlocks between overlapping groups and avoids
/// holding one target idle while waiting for another.
pub struct Scheduler {
    in_use: Mutex<HashSet<String>>,
    notify: Notify,
}

impl Scheduler {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            in_use: Mutex::new(HashSet::new()),
            notify: Notify::new(),
        })
    }

    /// Waits until all `targets` are free and claims them atomically.
    /// `targets` must not contain duplicates. Dropping the future while waiting
    /// leaves no targets claimed.
    pub async fn acquire(self: &Arc<Self>, targets: Vec<String>) -> Grant {
        loop {
            // Register with `Notify` before checking `in_use` so a release
            // between the check and `.await` cannot be missed.
            let mut notified = pin!(self.notify.notified());
            notified.as_mut().enable();

            {
                let mut in_use = self.in_use.lock();
                if targets.iter().all(|t| !in_use.contains(t)) {
                    in_use.extend(targets.iter().cloned());
                    return Grant {
                        scheduler: self.clone(),
                        targets,
                    };
                }
            }

            notified.await;
        }
    }

    #[cfg(test)]
    pub(crate) fn is_in_use(&self, target: &str) -> bool {
        self.in_use.lock().contains(target)
    }
}

/// Exclusive hold on a set of targets. Dropping it releases them and wakes waiters.
pub struct Grant {
    scheduler: Arc<Scheduler>,
    targets: Vec<String>,
}

impl Drop for Grant {
    fn drop(&mut self) {
        {
            let mut in_use = self.scheduler.in_use.lock();
            for target in &self.targets {
                in_use.remove(target);
            }
        }

        self.scheduler.notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures::future::{Either, select};
    use tokio::runtime::Builder;
    use tokio::time::timeout;

    use super::Scheduler;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    fn targets(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn same_target_waits_until_released() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let first = scheduler.acquire(targets(&["a"])).await;

            let mut second = Box::pin(scheduler.acquire(targets(&["a"])));
            assert!(futures::poll!(second.as_mut()).is_pending());

            drop(first);
            let _second = timeout(TEST_TIMEOUT, second).await.unwrap();
        });
    }

    #[test]
    fn different_targets_run_together() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let _a = scheduler.acquire(targets(&["a"])).await;
            let _b = timeout(TEST_TIMEOUT, scheduler.acquire(targets(&["b"]))).await.unwrap();
        });
    }

    #[test]
    fn group_waits_without_holding_partial_targets() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let hold_b = scheduler.acquire(targets(&["b"])).await;

            let mut group = Box::pin(scheduler.acquire(targets(&["a", "b"])));
            assert!(futures::poll!(group.as_mut()).is_pending());

            // "a" must stay available while the group waits for "b".
            let single_a = timeout(TEST_TIMEOUT, scheduler.acquire(targets(&["a"]))).await.unwrap();
            drop(single_a);

            drop(hold_b);
            let group_grant = timeout(TEST_TIMEOUT, group).await.unwrap();
            assert!(scheduler.is_in_use("a"));
            assert!(scheduler.is_in_use("b"));
            drop(group_grant);
            assert!(!scheduler.is_in_use("a"));
            assert!(!scheduler.is_in_use("b"));
        });
    }

    #[test]
    fn opposite_groups_dont_deadlock() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let first = tokio::spawn({
                let scheduler = scheduler.clone();
                async move { scheduler.acquire(targets(&["a", "b"])).await }
            });
            let second = tokio::spawn({
                let scheduler = scheduler.clone();
                async move { scheduler.acquire(targets(&["b", "a"])).await }
            });

            match timeout(TEST_TIMEOUT, select(first, second)).await.unwrap() {
                Either::Left((g, second)) => {
                    drop(g.unwrap());
                    let _g2 = timeout(TEST_TIMEOUT, second).await.unwrap().unwrap();
                }
                Either::Right((g, first)) => {
                    drop(g.unwrap());
                    let _g1 = timeout(TEST_TIMEOUT, first).await.unwrap().unwrap();
                }
            }
        });
    }

    #[test]
    fn dropped_waiter_leaves_no_targets_claimed() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let hold_a = scheduler.acquire(targets(&["a"])).await;

            let mut waiter = Box::pin(scheduler.acquire(targets(&["a", "b"])));
            assert!(futures::poll!(waiter.as_mut()).is_pending());
            drop(waiter);

            drop(hold_a);
            assert!(!scheduler.is_in_use("a"));
            assert!(!scheduler.is_in_use("b"));
            let _both = timeout(TEST_TIMEOUT, scheduler.acquire(targets(&["a", "b"])))
                .await
                .unwrap();
        });
    }
}
