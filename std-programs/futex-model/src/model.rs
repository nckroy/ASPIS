// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A few threads, of which one runs at a time, and the kernel's word waits.
//! A seed picks who goes on at each step, so a run repeats. A step is one
//! access to a word, one wait or one wake.
//!
//! **The words' promises** (ADR 0053, rule 6): a wait goes to sleep only if
//! the word holds what the caller expects, and that check and the sleep are
//! one step. A wake wakes at most as many as it is told, and says how many. A
//! wait with a limit may end by it at any step. In every second run a wait
//! may also end for no reason. In the others it can't, since that would hide
//! a wake that was lost.

use std::cell::RefCell;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;

/// The most steps of a run. No scenario comes near it, unless its threads
/// turn in circles.
pub const STEPS: u32 = 1_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Ready,
    /// Asleep on the word at this address, with a limit or not.
    Asleep(usize, bool),
    Done,
}

/// What is wrong with the model's kernel, to show that the tests see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    None,
    /// A wake wakes nobody.
    LosesWakes,
    /// A wait goes to sleep whatever the word holds.
    LooksAway,
}

struct Core {
    random: u64,
    fault: Fault,
    /// Whether a wait may end for no reason.
    restless: bool,
    threads: Vec<State>,
    /// What each thread's last wait answers.
    answers: Vec<bool>,
    turn: usize,
    steps: u32,
    failed: Option<String>,
}

struct Run {
    core: Mutex<Core>,
    turns: Condvar,
}

thread_local! {
    static HERE: RefCell<Option<(Arc<Run>, usize)>> = const { RefCell::new(None) };
}

impl Core {
    /// Below `n`, by splitmix64.
    fn below(&mut self, n: usize) -> usize {
        self.random = self.random.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.random;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }

    fn pick(&mut self, wanted: impl Fn(usize, State) -> bool) -> Option<usize> {
        let all = self.threads.iter().enumerate();
        let all: Vec<usize> = all
            .filter(|(n, s)| wanted(*n, **s))
            .map(|(n, _)| n)
            .collect();
        (!all.is_empty()).then(|| all[self.below(all.len())])
    }

    fn end_wait(&mut self, thread: usize, answer: bool) {
        self.threads[thread] = State::Ready;
        self.answers[thread] = answer;
    }

    /// Picks who goes on. `last` comes only if no other is ready.
    fn next(&mut self, last: Option<usize>) {
        self.steps += 1;
        if self.steps > STEPS {
            self.failed
                .get_or_insert(format!("more than {STEPS} steps"));
        }
        let limited = |_, s| matches!(s, State::Asleep(_, true));
        if self.below(16) == 0 {
            if let Some(t) = self.pick(limited) {
                self.end_wait(t, false);
            } else if self.restless
                && let Some(t) = self.pick(|_, s| matches!(s, State::Asleep(..)))
            {
                self.end_wait(t, true);
            }
        }
        let next = self
            .pick(|n, s| s == State::Ready && Some(n) != last)
            .or_else(|| self.pick(|_, s| s == State::Ready))
            .or_else(|| {
                let t = self.pick(limited)?;
                self.end_wait(t, false);
                Some(t)
            });
        match next {
            Some(t) => self.turn = t,
            None if self.threads.iter().all(|s| *s == State::Done) => {}
            None => {
                self.failed.get_or_insert("all are asleep".into());
            }
        }
    }
}

impl Run {
    fn core(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for the turn of the thread `me`.
    fn my_turn<'r>(&'r self, me: usize, mut core: MutexGuard<'r, Core>) -> MutexGuard<'r, Core> {
        self.turns.notify_all();
        while core.failed.is_none() && core.turn != me {
            core = self
                .turns
                .wait(core)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if core.failed.is_some() {
            drop(core);
            // Ends this thread. `run` tells why.
            std::panic::resume_unwind(Box::new(()));
        }
        core
    }
}

/// Lets the model pick who goes on, then does `f` in one step. A thread that
/// is ending because its run failed goes straight on.
fn step<R>(last: bool, f: impl FnOnce(&mut Core, usize) -> R) -> R {
    let (run, me) = HERE.with_borrow(|h| h.clone()).expect("a thread of a run");
    let mut core = run.core();
    if !thread::panicking() {
        core.next(last.then_some(me));
        core = run.my_turn(me, core);
    }
    f(&mut core, me)
}

/// Runs `threads`, each with its number. Gives the number of steps, or says
/// what went wrong.
pub fn run(
    seed: u64,
    fault: Fault,
    threads: Vec<Box<dyn FnOnce() + Send + 'static>>,
) -> Result<u32, String> {
    let run = Arc::new(Run {
        core: Mutex::new(Core {
            random: seed,
            fault,
            restless: seed % 2 == 1,
            threads: vec![State::Ready; threads.len()],
            answers: vec![true; threads.len()],
            turn: usize::MAX,
            steps: 0,
            failed: None,
        }),
        turns: Condvar::new(),
    });
    let handles: Vec<_> = threads
        .into_iter()
        .enumerate()
        .map(|(me, f)| {
            let run = run.clone();
            thread::spawn(move || {
                HERE.set(Some((run.clone(), me)));
                drop(run.my_turn(me, run.core()));
                let end = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
                let mut core = run.core();
                core.threads[me] = State::Done;
                if let Err(e) = end {
                    let text = e.downcast_ref::<String>().cloned();
                    let text = text.or_else(|| Some((*e.downcast_ref::<&str>()?).to_string()));
                    core.failed.get_or_insert(text.unwrap_or_default());
                }
                core.next(None);
                run.turns.notify_all();
            })
        })
        .collect();
    let mut core = run.core();
    core.next(None);
    drop(core);
    run.turns.notify_all();
    for h in handles {
        h.join().map_err(|_| "a thread of the model".to_string())?;
    }
    let core = run.core();
    match &core.failed {
        Some(why) => Err(format!("{why}, after {} steps", core.steps)),
        None => Ok(core.steps),
    }
}

/// A word that the threads share, with the functions of `std`'s atomics that
/// the locks use. Its orderings are ignored: all threads see each step.
#[derive(Debug, Default)]
pub struct Atomic<T>(AtomicU32, PhantomData<T>);

const ONE_ORDER: Ordering = Ordering::SeqCst;

impl Atomic<u32> {
    pub const fn new(value: u32) -> Self {
        Self(AtomicU32::new(value), PhantomData)
    }

    fn address(&self) -> usize {
        std::ptr::from_ref(self).addr()
    }

    /// What the wait and the wake get. The kernel gets an address and reads
    /// the word there; the model reads this.
    pub fn as_ptr(&self) -> &Self {
        self
    }

    pub fn get_mut(&mut self) -> &mut u32 {
        self.0.get_mut()
    }

    pub fn load(&self, _: Ordering) -> u32 {
        step(false, |_, _| self.0.load(ONE_ORDER))
    }

    pub fn swap(&self, value: u32, _: Ordering) -> u32 {
        step(false, |_, _| self.0.swap(value, ONE_ORDER))
    }

    pub fn fetch_add(&self, value: u32, _: Ordering) -> u32 {
        step(false, |_, _| self.0.fetch_add(value, ONE_ORDER))
    }

    pub fn fetch_sub(&self, value: u32, _: Ordering) -> u32 {
        step(false, |_, _| self.0.fetch_sub(value, ONE_ORDER))
    }

    pub fn compare_exchange(
        &self,
        old: u32,
        new: u32,
        _: Ordering,
        _: Ordering,
    ) -> Result<u32, u32> {
        step(false, |_, _| {
            self.0.compare_exchange(old, new, ONE_ORDER, ONE_ORDER)
        })
    }

    /// Fails now and then for no reason, as it may.
    pub fn compare_exchange_weak(
        &self,
        old: u32,
        new: u32,
        _: Ordering,
        _: Ordering,
    ) -> Result<u32, u32> {
        step(false, |core, _| {
            if core.below(8) == 0 {
                return Err(self.0.load(ONE_ORDER));
            }
            self.0.compare_exchange(old, new, ONE_ORDER, ONE_ORDER)
        })
    }

    /// In one step, which `std` makes of several.
    pub fn try_update(
        &self,
        _: Ordering,
        _: Ordering,
        f: impl FnMut(u32) -> Option<u32>,
    ) -> Result<u32, u32> {
        step(false, |_, _| self.0.try_update(ONE_ORDER, ONE_ORDER, f))
    }
}

/// The glue's `__aspis_std_wait`.
pub fn wait(word: &Atomic<u32>, expected: u32, limit: u64) -> bool {
    let at = word.address();
    let asleep = step(false, |core, me| {
        let holds = word.0.load(ONE_ORDER) == expected;
        let sleeps = holds || core.fault == Fault::LooksAway;
        if sleeps {
            core.threads[me] = State::Asleep(at, limit != u64::MAX);
        }
        sleeps
    });
    if !asleep {
        return true;
    }
    step(false, |core, me| core.answers[me])
}

/// The glue's `__aspis_std_wake`.
pub fn wake(word: &Atomic<u32>, most: u64) -> u64 {
    let at = word.address();
    step(false, |core, _| {
        let mut woken = 0;
        while woken < most && core.fault != Fault::LosesWakes {
            let Some(t) = core.pick(|_, s| matches!(s, State::Asleep(w, _) if w == at)) else {
                break;
            };
            core.end_wait(t, true);
            woken += 1;
        }
        woken
    })
}

/// `std::hint::spin_loop`: the others go first.
pub fn spin_loop() {
    step(true, |_, _| ());
}
