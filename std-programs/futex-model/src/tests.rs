// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! 200 seeded runs of each of `std`'s locks, by two to four threads.
//! `KSCHED_RUNS_SCALE` multiplies the number, as for the kernel's logic: the
//! nightly run takes 20.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::time::Duration;

use crate::model::{Fault, STEPS, run};
use crate::sync::once::OnceExclusiveState;
use crate::sys::sync::{Condvar, Mutex, Once, Parker, RwLock};

type Thread = Box<dyn FnOnce() + Send>;

/// Runs `make`'s threads once for each seed, then looks at what they left.
/// Gives what the first run that went wrong says, with its seed.
fn try_seeds<S: Send + Sync + 'static>(
    fault: Fault,
    runs: u64,
    make: impl Fn(u64) -> (Arc<S>, Vec<Thread>),
    left: impl Fn(&S, u64),
) -> Result<(), String> {
    let mut most = 0;
    for seed in 0..runs {
        let (shared, threads) = make(seed);
        let steps = run(seed, fault, threads).map_err(|e| format!("seed {seed}: {e}"))?;
        most = most.max(steps);
        left(&shared, seed);
    }
    assert!(most > 10 && most <= STEPS, "{most} steps at most");
    Ok(())
}

fn seeds<S: Send + Sync + 'static>(
    make: impl Fn(u64) -> (Arc<S>, Vec<Thread>),
    left: impl Fn(&S, u64),
) {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    #[expect(clippy::disallowed_methods, reason = "a number")]
    let scale: u64 = scale.map_or(1, |s| s.parse().expect("KSCHED_RUNS_SCALE"));
    try_seeds(Fault::None, 200 * scale, make, left).unwrap();
}

fn threads<S: Send + Sync + 'static>(
    shared: &Arc<S>,
    n: u32,
    body: impl Fn(&S, u32) + Send + Clone + 'static,
) -> Vec<Thread> {
    (0..n)
        .map(|me| {
            let (shared, body) = (shared.clone(), body.clone());
            Box::new(move || body(&shared, me)) as Thread
        })
        .collect()
}

/// Who is inside: the locks' promises, checked by those who hold them. These
/// are plain atomics, not the model's, so looking is no step.
#[derive(Default)]
struct Inside {
    readers: AtomicU32,
    writers: AtomicU32,
    /// How often somebody was inside to write.
    times: AtomicU32,
}

impl Inside {
    fn write(&self, during: impl FnOnce()) {
        assert_eq!(self.writers.fetch_add(1, SeqCst), 0, "two writers");
        assert_eq!(self.readers.load(SeqCst), 0, "a reader beside a writer");
        during();
        self.times.fetch_add(1, SeqCst);
        assert_eq!(self.writers.fetch_sub(1, SeqCst), 1);
    }

    fn read(&self, during: impl FnOnce()) {
        self.readers.fetch_add(1, SeqCst);
        assert_eq!(self.writers.load(SeqCst), 0, "a writer beside a reader");
        during();
        self.readers.fetch_sub(1, SeqCst);
    }
}

/// A few steps, in which others can come in if they are let.
fn linger() {
    crate::hint::spin_loop();
    crate::hint::spin_loop();
}

struct Locked<T> {
    lock: Mutex,
    changed: Condvar,
    inside: Inside,
    more: T,
}

fn locked<T>(more: T) -> Arc<Locked<T>> {
    Arc::new(Locked {
        lock: Mutex::new(),
        changed: Condvar::new(),
        inside: Inside::default(),
        more,
    })
}

fn mutex(seed: u64) -> (Arc<Locked<()>>, Vec<Thread>) {
    let shared = locked(());
    let all = threads(&shared, 2 + (seed % 3) as u32, |s, me| {
        for _ in 0..2 {
            if me == 0 && s.lock.try_lock() {
                s.inside.write(linger);
            } else {
                s.lock.lock();
                s.inside.write(linger);
            }
            s.lock.unlock();
        }
    });
    (shared, all)
}

#[test]
fn a_mutex_lets_one_in_and_forgets_nobody() {
    seeds(mutex, |s, seed| {
        assert_eq!(s.inside.times.load(SeqCst), 2 * (2 + (seed % 3) as u32));
    });
}

/// Values from one thread to the others, one at a time.
fn condvar(seed: u64) -> (Arc<Locked<[AtomicU32; 2]>>, Vec<Thread>) {
    const VALUES: u32 = 4;
    let shared = locked([AtomicU32::new(0), AtomicU32::new(0)]);
    let takers = 1 + (seed % 2) as u32;
    let all = threads(&shared, 1 + takers, move |s, me| {
        let [full, taken] = &s.more;
        let wait = |ready: &dyn Fn() -> bool| {
            while !ready() {
                if seed.is_multiple_of(3) {
                    s.changed.wait_timeout(&s.lock, Duration::from_millis(1));
                } else {
                    s.changed.wait(&s.lock);
                }
            }
        };
        let tell = || {
            if takers == 1 && seed % 5 < 3 {
                s.changed.notify_one();
            } else {
                s.changed.notify_all();
            }
        };
        for _ in 0..if me == 0 { VALUES } else { VALUES / takers } {
            s.lock.lock();
            wait(&|| full.load(SeqCst) == u32::from(me != 0));
            full.store(u32::from(me == 0), SeqCst);
            taken.fetch_add(u32::from(me != 0), SeqCst);
            tell();
            s.lock.unlock();
        }
    });
    (shared, all)
}

#[test]
fn a_condition_variable_loses_no_word() {
    seeds(condvar, |s, _| {
        let [full, taken] = &s.more;
        assert_eq!((full.load(SeqCst), taken.load(SeqCst)), (0, 4));
    });
}

fn rwlock(seed: u64) -> (Arc<(RwLock, Inside)>, Vec<Thread>) {
    let shared = Arc::new((RwLock::new(), Inside::default()));
    let all = threads(&shared, 2 + (seed % 3) as u32, |(lock, inside), me| {
        for turn in 0..2 {
            if (me + turn) % 2 == 0 {
                if turn == 0 || !lock.try_read() {
                    lock.read();
                }
                inside.read(linger);
                lock.read_unlock();
            } else {
                if turn == 0 || !lock.try_write() {
                    lock.write();
                }
                inside.write(linger);
                if me == 1 {
                    lock.downgrade();
                    inside.read(linger);
                    lock.read_unlock();
                } else {
                    lock.write_unlock();
                }
            }
        }
    });
    (shared, all)
}

#[test]
fn a_rwlock_keeps_readers_and_writers_apart() {
    seeds(rwlock, |(_, inside), seed| {
        // Each thread writes once.
        assert_eq!(inside.times.load(SeqCst), 2 + (seed % 3) as u32);
    });
}

/// The first of some seeds' runs poisons it, and the next one starts anew.
fn once(seed: u64) -> (Arc<(Once, Inside)>, Vec<Thread>) {
    let shared = Arc::new((Once::new(), Inside::default()));
    let all = threads(&shared, 2 + (seed % 3) as u32, move |(once, inside), me| {
        if me == 1 && seed.is_multiple_of(4) {
            once.wait(true);
        } else {
            once.call(true, &mut |state| {
                inside.write(linger);
                if seed.is_multiple_of(5) && inside.times.load(SeqCst) == 1 {
                    state.inner.poison();
                } else {
                    assert_eq!(state.inner.is_poisoned(), seed.is_multiple_of(5));
                }
            });
            // The poisoned one goes round again.
            if seed.is_multiple_of(5) {
                once.call(true, &mut |_| inside.write(linger));
            }
        }
        assert!(once.is_completed());
    });
    (shared, all)
}

#[test]
fn a_once_runs_once_and_all_wait_for_it() {
    seeds(once, |(_, inside), seed| {
        let times = 1 + u32::from(seed.is_multiple_of(5));
        assert_eq!(inside.times.load(SeqCst), times);
    });
    let mut fresh = Once::new();
    assert_eq!(fresh.state(), OnceExclusiveState::Incomplete);
    fresh.set_state(OnceExclusiveState::Complete);
    assert_eq!(fresh.state(), OnceExclusiveState::Complete);
    assert_eq!(Once::new_complete().state(), OnceExclusiveState::Complete);
}

/// One thread parks until it has seen every round of the others.
fn parker(seed: u64) -> (Arc<(Parker, AtomicU32)>, Vec<Thread>) {
    let shared = Arc::new((Parker::new(), AtomicU32::new(0)));
    let others = 1 + (seed % 3) as u32;
    let all = threads(&shared, 1 + others, move |(parker, rounds), me| {
        let parker = Pin::new(parker);
        if me > 0 {
            for _ in 0..3 {
                rounds.fetch_add(1, SeqCst);
                parker.unpark();
            }
            return;
        }
        while rounds.load(SeqCst) < 3 * others {
            if seed.is_multiple_of(4) {
                parker.park_timeout(Duration::from_millis(1));
            } else {
                parker.park();
            }
        }
    });
    (shared, all)
}

#[test]
fn an_unpark_is_never_lost() {
    seeds(parker, |(_, rounds), seed| {
        assert_eq!(rounds.load(SeqCst), 3 * (1 + (seed % 3) as u32));
    });
}

/// The model does see a kernel that forgets a wake, and one that puts a
/// thread to sleep without a look at the word.
#[test]
fn a_kernel_with_a_fault_is_found() {
    for fault in [Fault::LosesWakes, Fault::LooksAway] {
        let all = [
            ("mutex", try_seeds(fault, 200, mutex, |_, _| ())),
            ("condvar", try_seeds(fault, 200, condvar, |_, _| ())),
            ("rwlock", try_seeds(fault, 200, rwlock, |_, _| ())),
            ("once", try_seeds(fault, 200, once, |_, _| ())),
            ("parker", try_seeds(fault, 200, parker, |_, _| ())),
        ];
        for (lock, found) in all {
            let e = found.expect_err(&format!("{lock}, {fault:?}"));
            assert!(e.contains("asleep") || e.contains("steps"), "{lock}: {e}");
        }
    }
}

/// The same seed takes the same steps.
#[test]
fn a_run_repeats() {
    let steps = |seed| run(seed, Fault::None, mutex(seed).1).unwrap();
    for seed in 0..20 {
        assert_eq!(steps(seed), steps(seed), "{seed}");
    }
}
