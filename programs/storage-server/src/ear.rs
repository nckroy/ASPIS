// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The main thread, once the server's thread runs: it waits on the memory
//! server's endpoint, and puts what it hears where the server looks
//! (`aspis_storage::ear`). It knows nothing of the store.
//!
//! The server gives it what it needs, before the memory server learns of the
//! endpoint. Without a memory server it gets nothing, and sleeps for good.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_call::MAX_INLINE;
use aspis_call::authorize::Bootstrap;
use aspis_call::limits::Timing;
use aspis_driver::{Process, now_ms};
use aspis_rt::handoff::Handoff;
use aspis_rt::id;
use aspis_rt::interfaces::address_space::v1 as space;
use aspis_rt::kernel::AddressSpace;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::untyped::Object;
use aspis_session::{Caller, Kernel as _, Parts, Rt, Space, Turn};
use aspis_storage::ear::{Ear, LIMITS, Listener, SLOTS, Sessions};

/// What the memory server asked for last.
pub static ASKED: Ear = Ear::new();

struct Given {
    endpoint: CSlot,
    reply: CSlot,
    /// The eventcount that wakes the server.
    bell: CSlot,
    slots: Slots,
    timing: Timing,
    epoch: u16,
}

static GIVEN: Handoff<Given> = Handoff::new();
/// 1 once something is in [`GIVEN`].
static READY: AtomicU64 = AtomicU64::new(0);

/// Has the main thread listen on this endpoint, for good.
pub fn listen(p: &mut Process<'_, '_>, endpoint: CSlot, bell: CSlot) {
    let reply = p.make(Object::Reply);
    let Some(slots) = p.caller.space.with(|s| s.split_off(SLOTS)) else {
        panic!("no {SLOTS} slots for the main thread");
    };
    let given = Given {
        endpoint,
        reply,
        bell,
        slots,
        timing: p.caller.timing,
        epoch: p.run,
    };
    assert!(GIVEN.put(given).is_ok(), "the main thread listens already");
    READY.store(1, Ordering::Release);
    let _ = <AddressSpace as space::Calls>::word_wake(READY.as_ptr() as u64, 1);
}

/// The main thread's work.
pub fn run() -> ! {
    while READY.load(Ordering::Acquire) == 0 {
        // It returns at once if the word has changed.
        let _ = <AddressSpace as space::Calls>::word_wait(READY.as_ptr() as u64, 8, 0, None);
    }
    let Some(mut g) = GIVEN.take() else {
        panic!("the main thread was given nothing");
    };
    let Some(kernel) = Rt::new() else {
        panic!("the main thread can't make calls");
    };
    let space = Space::new(&mut g.slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing: g.timing,
    };
    let parts = Parts {
        endpoint: g.endpoint,
        reply: g.reply,
        limits: LIMITS,
        epoch: g.epoch,
        long: None,
        served: &[],
    };
    let mut sessions: Sessions<'_> = match Sessions::start(parts, &caller, Bootstrap) {
        Ok(s) => s,
        Err(e) => panic!("nobody hears the memory server: {e:?}"),
    };
    // A bell that doesn't ring is a server that went.
    let ring = || {
        kernel.advance(g.bell);
    };
    let mut listener = Listener::new(&ASKED, g.timing.hz, now_ms, ring);
    let mut buf = [0; MAX_INLINE];
    loop {
        if let Turn::Stop(why) = sessions.turn(&mut listener, &mut buf) {
            panic!("nobody hears the memory server: {why:?}");
        }
    }
}
