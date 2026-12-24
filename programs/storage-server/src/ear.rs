// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The main thread, once the server's thread runs: it waits on the memory
//! server's endpoint, and puts what it hears where the server looks
//! (`aspis_storage::ear`). It knows nothing of the store.
//!
//! The server gives it what it needs, before the memory server learns of the
//! endpoint. Without a memory server it gets nothing, and sleeps for good.
//!
//! **It also ends the process** when the start fails ([`end`]), or when there
//! is nothing to do ([`end_idle`]): the root server can read an exit status
//! only from the main thread.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_boot::check::NOTHING_TO_DO;
use aspis_call::MAX_INLINE;
use aspis_call::authorize::Bootstrap;
use aspis_call::limits::Timing;
use aspis_driver::{Process, now_ms, stay};
use aspis_rt::exit::exit;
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
/// What the main thread is to do: 0 while nobody knows, and then one of these.
static TOLD: AtomicU64 = AtomicU64::new(0);
/// To listen: something is in [`GIVEN`].
const LISTEN: u64 = 1;
/// To end the process, whose start failed.
const FAILED: u64 = 2;
/// To end the process, which has nothing to do.
const NOTHING: u64 = 3;

/// Tells the main thread what to do. False: it knows something else already.
fn tell(what: u64) -> bool {
    let told = TOLD.compare_exchange(0, what, Ordering::Release, Ordering::Relaxed);
    let _ = <AddressSpace as space::Calls>::word_wake(TOLD.as_ptr() as u64, 1);
    told.is_ok()
}

/// Ends the process, whose start failed. The log says why already. The main
/// thread does it, unless it listens. Then the root server learns only that
/// the process ended.
pub fn end() -> ! {
    if !tell(FAILED) {
        exit(1);
    }
    stay()
}

/// Ends the process, which has nothing to do on this node. The log says why
/// already. The root server goes on without it ([`NOTHING_TO_DO`]).
pub fn end_idle() -> ! {
    assert!(tell(NOTHING), "the main thread listens already");
    stay()
}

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
    assert!(tell(LISTEN), "the main thread listens already");
}

/// The main thread's work.
pub fn run() -> ! {
    let told = loop {
        match TOLD.load(Ordering::Acquire) {
            // It returns at once if the word has changed.
            0 => _ = <AddressSpace as space::Calls>::word_wait(TOLD.as_ptr() as u64, 8, 0, None),
            told => break told,
        }
    };
    match told {
        FAILED => exit(1),
        NOTHING => exit(NOTHING_TO_DO),
        _ => {}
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
