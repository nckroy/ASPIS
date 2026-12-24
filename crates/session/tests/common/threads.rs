// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A kernel that the host's own threads can share, for what one process's
//! threads do together. The crate's fake (`aspis_session::testing`) runs in
//! one thread. This one has eventcounts, slots that hold something or
//! nothing, and one server, which is a closure that each call runs.
//!
//! Its clock is the host's, at a count each nanosecond, or it stands still
//! but for waits, which are over at once then. The second is for a test with
//! one thread.

#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    sync::{Arc, Condvar, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use aspis_call::client::Stopped;
use aspis_rt::{
    ipc::Delivered,
    slots::{CSlot, Slots},
    window::CopyError,
};
use aspis_session::{
    Kernel,
    kernel::{Caps, RecvError, ReplyError, WaitError},
    space::Three,
};
use aspis_startup_block::SelfRecord;
use idl_rt::{
    cap::Rights,
    error::LocalError,
    kernel::Bytes,
    meta::{Identity, Kind},
};

/// What a call gets: octets, and the interface of the one object that comes
/// with them.
pub type Answer = Result<(Vec<u8>, Option<&'static str>), Stopped>;
/// It is told the time, and what was sent.
pub type Server = dyn FnMut(u64, &[u8]) -> Answer + Send;

#[derive(Default)]
struct State {
    /// None with the host's clock.
    now: Option<u64>,
    counts: BTreeMap<u64, u64>,
    slots: BTreeMap<u64, &'static str>,
    /// The slots of the badges that were revoked, canceled and deleted, in
    /// that order.
    released: Vec<u64>,
    steps: BTreeMap<u64, u8>,
    /// Slots that the kernel deletes nothing from.
    stuck: Vec<u64>,
    /// What each wait does, instead of waiting.
    canceled: bool,
    calls: u32,
    /// The slots that calls gave from, if any call may.
    given: Option<Vec<u64>>,
}

struct Machine {
    from: Instant,
    state: Mutex<State>,
    changed: Condvar,
    server: Mutex<Box<Server>>,
}

/// A thread of the one process (module docs). Clones are other threads.
#[derive(Clone)]
pub struct Threads(Arc<Machine>);

/// A test that waits longer has failed.
const LONGEST: Duration = Duration::from_secs(60);

impl Threads {
    pub fn new(clock: Option<u64>, server: Box<Server>) -> Threads {
        Threads(Arc::new(Machine {
            from: Instant::now(),
            state: Mutex::new(State {
                now: clock,
                ..State::default()
            }),
            changed: Condvar::new(),
            server: Mutex::new(server),
        }))
    }

    /// One that nobody calls.
    pub fn alone() -> Threads {
        Threads::new(None, Box::new(|_, _| panic!("a call")))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap()
    }

    fn time(&self, s: &State) -> u64 {
        s.now
            .unwrap_or_else(|| self.0.from.elapsed().as_nanos() as u64)
    }

    pub fn fill(&self, slot: CSlot, what: &'static str) {
        assert!(self.state().slots.insert(slot.address, what).is_none());
    }

    pub fn empty(&self, slot: CSlot) {
        self.state().slots.remove(&slot.address);
    }

    /// How many slots hold something.
    pub fn full(&self) -> usize {
        self.state().slots.len()
    }

    pub fn eventcount(&self, slot: CSlot) {
        self.state().counts.insert(slot.address, 0);
    }

    pub fn released(&self) -> Vec<u64> {
        self.state().released.clone()
    }

    pub fn stick(&self, slot: CSlot) {
        self.state().stuck.push(slot.address);
    }

    /// Every wait from now on ends as canceled.
    pub fn cancel(&self) {
        self.state().canceled = true;
        self.0.changed.notify_all();
    }

    /// Lets calls give capabilities from here on, and returns the slots of
    /// those that did.
    pub fn takes(&self) -> Vec<u64> {
        self.state().given.replace(Vec::new()).unwrap_or_default()
    }

    pub fn calls(&self) -> u32 {
        self.state().calls
    }

    /// Waits until `done`, or the deadline.
    fn wait(
        &self,
        deadline: Option<u64>,
        done: impl Fn(&State) -> Option<u64>,
    ) -> Result<u64, WaitError> {
        let from = Instant::now();
        let mut s = self.state();
        loop {
            if s.canceled {
                return Err(WaitError::Canceled);
            }
            if let Some(n) = done(&s) {
                return Ok(n);
            }
            let now = self.time(&s);
            if deadline.is_some_and(|d| now >= d) {
                return Err(WaitError::TimedOut);
            }
            if s.now.is_some() {
                s.now = Some(deadline.expect("a wait that nothing ends"));
                continue;
            }
            let left = deadline.map_or(LONGEST, |d| Duration::from_nanos(d - now));
            assert!(from.elapsed() < LONGEST, "a wait that nothing ended");
            let left = left.min(LONGEST);
            s = self.0.changed.wait_timeout(s, left).unwrap().0;
        }
    }

    /// One of the three steps of a release, each once and in order.
    fn step(&self, slot: CSlot, step: u8) -> bool {
        let mut s = self.state();
        if s.stuck.contains(&slot.address) {
            return false;
        }
        let at = s.steps.entry(slot.address).or_insert(0);
        assert_eq!(*at, step, "{slot:?} is released out of order, or twice");
        *at += 1;
        true
    }

    /// The process's 128 free slots.
    pub fn slots() -> Slots {
        Slots::from_self(&SelfRecord {
            root_cnode: 1,
            radix: 8,
            guard_size: 56,
            first_free: 128,
            ..SelfRecord::default()
        })
        .unwrap()
    }
}

impl Kernel for Threads {
    type Serving = ();
    type Copier = ();
    type Window = ();

    fn now(&self) -> u64 {
        self.time(&self.state())
    }
    fn sleep_until(&self, count: u64) -> bool {
        self.wait(Some(count), |_| None) == Err(WaitError::TimedOut)
    }
    fn call(
        &self,
        _: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, Stopped> {
        match &mut self.state().given {
            Some(given) => given.extend(caps.iter().flatten().map(|c| c.address)),
            None => assert_eq!(*caps, [None; 3]),
        }
        assert!(deadline.is_some(), "a call for memory with no deadline");
        let mut server = self.0.server.lock().unwrap();
        let now = self.now();
        self.state().calls += 1;
        let (octets, gives) = server(now, message)?;
        if let Some(what) = gives {
            self.fill(receive[0], what);
        }
        Ok(Delivered {
            data: Bytes::from_slice(&octets).unwrap(),
            transferred: gives.is_some().into(),
            ..Delivered::default()
        })
    }
    fn send(&self, _: CSlot, _: &[u8], _: &Caps, _: Option<u64>) -> Result<(), Stopped> {
        panic!("a send")
    }
    /// A call that was given up tells its server so.
    fn nb_send(&self, _: CSlot, _: &[u8]) {}
    fn recv(&self, _: CSlot, _: CSlot, _: &Three, _: Option<u64>) -> Result<Delivered, RecvError> {
        panic!("a receive")
    }
    fn reply(&self, _: CSlot, _: &[u8], _: &Caps) -> Result<(), ReplyError> {
        panic!("a reply")
    }
    fn reply_recv(
        &self,
        _: CSlot,
        _: CSlot,
        _: &[u8],
        _: &Caps,
        _: &Three,
    ) -> Result<Delivered, RecvError> {
        panic!("a reply")
    }
    fn calls_only(&self, _: CSlot) -> Option<bool> {
        panic!("a question about the mark")
    }
    fn mint(&self, _: CSlot, _: CSlot, _: u64) -> Result<(), LocalError> {
        panic!("a mint")
    }
    fn copy(&self, _: CSlot, _: CSlot, _: Rights) -> Result<(), LocalError> {
        panic!("a copy")
    }
    fn move_to(&self, _: CSlot, _: CSlot) -> Result<(), LocalError> {
        panic!("a move")
    }
    fn revoke(&self, slot: CSlot) -> bool {
        self.step(slot, 0)
    }
    fn cancel_badged_sends(&self, on: CSlot) -> bool {
        self.step(on, 1)
    }
    /// Of a badge, the last step. Any other slot may be empty already.
    fn delete(&self, slot: CSlot) -> bool {
        if self.state().steps.contains_key(&slot.address) {
            if !self.step(slot, 2) {
                return false;
            }
            let mut s = self.state();
            s.steps.remove(&slot.address);
            s.released.push(slot.address);
        }
        self.empty(slot);
        true
    }
    fn identify(&self, slot: CSlot) -> Option<Identity<'static>> {
        let what = *self.state().slots.get(&slot.address)?;
        Some(Identity {
            kind: match what {
                "session" => Kind::Endpoint,
                w => Kind::Object(w),
            },
            rights: Rights(15),
            immutable: false,
        })
    }
    fn advance(&self, eventcount: CSlot) -> bool {
        match self.state().counts.get_mut(&eventcount.address) {
            Some(n) => *n += 1,
            None => return false,
        }
        self.0.changed.notify_all();
        true
    }
    fn count(&self, eventcount: CSlot) -> Option<u64> {
        self.state().counts.get(&eventcount.address).copied()
    }
    fn wait_count(
        &self,
        eventcount: CSlot,
        target: u64,
        deadline: Option<u64>,
    ) -> Result<u64, WaitError> {
        self.count(eventcount).ok_or(WaitError::Other)?;
        self.wait(deadline, |s| {
            let n = s.counts[&eventcount.address];
            (n >= target).then_some(n)
        })
    }
    fn served_deadline(&self) -> Option<u64> {
        None
    }
    fn serve(&self, _: Option<u64>) {}
    fn copy_out(
        &self,
        (): &mut (),
        _: CSlot,
        _: u64,
        _: &mut [u8],
        _: &mut dyn FnMut() -> bool,
    ) -> Result<(), CopyError> {
        panic!("a copy out")
    }
    fn longest(&self, (): &()) -> u64 {
        0
    }
    fn write(&self, (): &(), _: u64, _: &[u8]) -> bool {
        panic!("a write")
    }
    fn read(&self, (): &(), _: u64, _: &mut [u8]) -> bool {
        panic!("no thread here reads a window")
    }
    fn window_len(&self, (): &()) -> u64 {
        0
    }
}
