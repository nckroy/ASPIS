// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The other processes of the call protocol's in-QEMU tests (C18; ADR 0064;
//! ADR 0066; ADR 0071; ADR 0072): a server, and its clients.
//!
//! The test root program (`programs/test-root`, `calls.rs`) spawns it, once
//! for each process that a step needs, and is itself the manager of each. The
//! environment block says what the process is: its first octet is a [`mode`],
//! and the next eight are its request-ID prefix, which no other process of
//! the tests has. C19a's startup record takes the prefix's place.
//!
//! A client makes its calls, checks what comes of them, and exits with status
//! 0. A failed check panics: the parent reads the message and fails with it.
//! The server serves until the parent tears it down. Every call has a
//! deadline ([`limit`]), so a peer that is gone fails a step, and doesn't
//! hang it.
//!
//! The server serves `org.example.calls`, majors 1 and 2, which are under
//! `interfaces/` beside this file's directory.

#![no_std]
#![no_main]

#[cfg(not(aspis_test_build))]
compile_error!("test-call is a test program: build it with `cargo xtask build --test-build`");

mod client;
mod server;

/// The bindings of the program's own interface. The program has no `alloc`
/// feature, which they name.
#[allow(dead_code, unexpected_cfgs)]
mod interfaces {
    include!(concat!(env!("OUT_DIR"), "/interfaces.rs"));
}

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_call::limits::Timing;
use aspis_rt::{
    slots::CSlot,
    start::Start,
    time,
    untyped::{Object, Pool},
};
use aspis_session::{Caller, Kernel, Manager, Rt, Space, Until};
use aspis_startup_block::MAX_PIECES;
use idl_rt::channel::CallOptions;

/// What the parent asks for, in the environment's first octet.
/// `programs/test-root/src/calls.rs` holds the same values.
mod mode {
    /// The server: it announces its grant minter to its manager, says that
    /// it is ready, and serves for good.
    pub const SERVE: u8 = b'S';
    /// R19: finds its manager session in root slot 6, and calls `ready`.
    pub const READY: u8 = b'R';
    /// R19: finds that it has no manager session.
    pub const ALONE: u8 = b'A';
    /// R20: has its manager configure a second thread's scheduling context,
    /// runs the thread, and then finds its session ended.
    pub const CONFIGURE: u8 = b'C';
    /// R21: binds with the grant that CAPS names `grant`.
    pub const BIND: u8 = b'B';
    /// R22: duplicates a session, and closes one of the two.
    pub const DUP: u8 = b'D';
    /// R23: has a session end under it, and binds again.
    pub const ENDED: u8 = b'E';
}

/// What a thread's calls are made with, on the real kernel.
type Calls<'a> = Caller<'a, Rt>;

/// The process's request-ID prefix. 0: none yet.
static PREFIX: AtomicU64 = AtomicU64::new(0);

fn prefix() -> Option<[u8; 8]> {
    let p = PREFIX.load(Ordering::Relaxed);
    (p != 0).then(|| p.to_be_bytes())
}

/// The environment block's octets.
fn environment(start: &Start<'_>) -> &'static [u8] {
    match start.block.environment {
        // SAFETY: the spawner mapped the environment read-only at this
        // address, for the process's life (K65).
        Some(e) => unsafe {
            core::slice::from_raw_parts(
                core::ptr::with_exposed_provenance::<u8>(e.address as usize),
                e.length as usize,
            )
        },
        None => &[],
    }
}

/// How long a call may take: 5 s from now.
fn limit() -> Until {
    match time::Deadline::after(5_000_000_000) {
        Ok(d) => Until::At(d.counts()),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// The same, for a generated client's call.
fn opts() -> CallOptions {
    CallOptions::new(limit().deadline())
}

/// The slot of the capability that CAPS names `name`.
fn named(start: &Start<'_>, name: &str) -> CSlot {
    match start.cap(name).and_then(|a| start.slot(a)) {
        Some(s) => s,
        None => panic!("CAPS names no {name}"),
    }
}

/// The process's session with its manager.
fn manager<'a>(start: &Start<'_>, caller: &Calls<'a>) -> Manager<'a, Rt> {
    match Manager::of(start, caller) {
        Some(m) => m,
        None => panic!("no manager session"),
    }
}

/// Makes an object from the process's own memory, in a slot of its own.
fn make(untyped: &mut Pool<MAX_PIECES>, space: &Space, what: Object) -> CSlot {
    let Some(s) = space.alloc() else {
        panic!("no free slot");
    };
    match untyped.retype(what, 1, &s) {
        Ok(_) => s,
        Err(e) => panic!("can't make {what:?}: {e:?}"),
    }
}

/// Whether nothing is in a slot.
fn empty(caller: &Calls<'_>, slot: CSlot) -> bool {
    caller.kernel.identify(slot).is_none()
}

fn main(start: &mut Start<'_>) -> u64 {
    let env = environment(start);
    let Some((&asked, rest)) = env.split_first() else {
        panic!("an empty environment");
    };
    let Some(p) = rest.first_chunk::<8>() else {
        panic!("no request-ID prefix");
    };
    PREFIX.store(u64::from_be_bytes(*p), Ordering::Relaxed);
    let hz = match time::frequency() {
        Ok(hz) => hz,
        Err(e) => panic!("no clock: {e:?}"),
    };
    let Some(kernel) = Rt::new() else {
        panic!("no IPC buffer, or no root CNode");
    };
    let space = Space::new(&mut start.slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix,
        timing: Timing::at(hz),
    };
    let free = space.available();
    match asked {
        mode::SERVE => server::serve(start, &caller),
        mode::READY => client::ready(start, &caller),
        mode::ALONE => client::alone(start, &caller),
        mode::CONFIGURE => return client::configure(start, &caller),
        mode::BIND => client::bind(start, &caller),
        mode::DUP => client::dup(start, &caller),
        mode::ENDED => client::ended(start, &caller),
        m => panic!("an unknown mode, {m}"),
    }
    assert_eq!(space.available(), free, "the client lost a slot");
    0
}

aspis_rt::entry!(main);
