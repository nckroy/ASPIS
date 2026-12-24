// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The other processes of the call protocol's in-QEMU tests (C18; ADR 0064;
//! ADR 0066; ADR 0071; ADR 0072): a server, and its clients.
//!
//! The test root program (`programs/test-root`, `calls.rs`) spawns it, once
//! for each process that a step needs, and is itself the manager of each. The
//! environment block says what the process is: its first octet is a [`mode`],
//! the next eight are the request-ID prefix its calls use, which no other
//! process of the tests has, and then come a server's epoch and how long a
//! passive server's worker works before it receives. Its startup block carries
//! a prefix too (C19a), which it doesn't read: C19 connects that record to
//! `aspis-session`.
//!
//! A client makes its calls, checks what comes of them, and exits with status
//! 0. A failed check panics: the parent reads the message and fails with it.
//! The server serves until the parent tears it down. Every call has a
//! deadline ([`limit`]), so a peer that is gone fails a step, and doesn't
//! hang it.
//!
//! The server serves `org.example.calls`, majors 1 and 2, which are under
//! `interfaces/` beside this file's directory. Another, a passive one with its
//! guardian, serves `org.example.passive` ([`passive`], C21), and one with long
//! messages `org.example.long` ([`bodies`]). One mode calls nobody: it times
//! the entropy service's logic ([`times`], C21).

#![no_std]
#![no_main]

#[cfg(not(aspis_test_build))]
compile_error!("test-call is a test program: build it with `cargo xtask build --test-build`");

mod bodies;
mod client;
mod passive;
mod server;
mod stream;
mod times;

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
    /// The same, but it also reports how many messages it has received,
    /// after it has answered each.
    pub const TALLY: u8 = b'Y';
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
    /// R24: has one server call another.
    pub const NEST: u8 = b'N';
    /// R25: is canceled in a call, and makes it again.
    pub const AGAIN: u8 = b'G';
    /// The same, and then has another call time out.
    pub const LATE: u8 = b'H';
    /// R26: looks at what the server keeps, while the parent has another
    /// client go.
    pub const WITNESS: u8 = b'W';
    /// R26: makes a call that it doesn't live to see answered.
    pub const GOES: u8 = b'O';
    /// R27: reads a stream, and puts the items into it.
    pub const READ: u8 = b'L';
    pub const PUSH: u8 = b'P';
    /// R28: has a server go during a call, twice.
    pub const LEFT: u8 = b'F';
    /// R28: receives one message, on the endpoint that CAPS names
    /// `endpoint`, says so, and never answers.
    pub const TAKE: u8 = b'T';
    /// R29: the kernel's behavior that `aspis-session` rests on.
    pub const RULES: u8 = b'K';
    /// R41 to R44, R46, R47 and R49: a passive server with its guardian. The
    /// octet after the epoch is how many milliseconds its worker works
    /// before its first receive.
    pub const PASSIVE: u8 = b'V';
    /// R41: has its deadline end while a passive server's method waits.
    pub const HOLDS: u8 = b'Q';
    /// R42: runs out of budget in a call, and goes on at its next refill.
    pub const RUNS_OUT: u8 = b'M';
    /// R42: is served meanwhile.
    pub const MEANWHILE: u8 = b'J';
    /// R43: makes a call that takes several of the spare's refills.
    pub const LONG: u8 = b'Z';
    /// R44: one of two that call without a pause.
    pub const CROWD: u8 = b'U';
    /// R45: a passive server that doesn't start.
    pub const REFUSES: u8 = b'X';
    /// R46: makes the first calls after a long start.
    pub const FIRST: u8 = b'I';
    /// R47: makes 100 calls in a row, and then as [`RUNS_OUT`].
    pub const HUNDRED: u8 = b'1';
    /// R48: times the entropy service's requests, without the service.
    pub const TIMES: u8 = b'2';
    /// R49: calls until its budget ends, time and again.
    pub const SPENDS: u8 = b'3';
    /// R49: is served in the meantime, and soon.
    pub const BESIDE: u8 = b'4';
    /// R40: a server with long messages, which can stop in the middle of a
    /// copy.
    pub const LENDS: u8 = b'5';
    /// R40: sends it long messages, and takes some back.
    pub const BODIES: u8 = b'6';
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

/// Waits until an eventcount has reached a count, for 5 s at most, whatever
/// deadline the thread serves.
fn passes(caller: &Calls<'_>, eventcount: CSlot, count: u64) {
    let Until::At(by) = limit() else {
        panic!("a limit without a count");
    };
    if let Err(e) = caller.kernel.wait_count(eventcount, count, Some(by)) {
        panic!("a wait for the count {count}: {e:?}");
    }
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

/// How many sessions a client may still keep when it is done, each in a slot
/// that is neither free nor lost.
///
/// Dropping a session closes it, with one call. When the client's budget ends
/// in that call to a passive server, the guardian ends the call, and the
/// server finishes the close on the spare. The client can't know that. If the
/// session is still there when it looks, it keeps it, to close it later
/// (docs/design/call-language.md, "The last operation"; `aspis_session::Space`).
/// These clients have one session each. An active server closes a session on a
/// budget of its own, so the clients of the other modes keep none.
fn may_keep(asked: u8) -> u64 {
    match asked {
        mode::HOLDS
        | mode::RUNS_OUT
        | mode::MEANWHILE
        | mode::LONG
        | mode::CROWD
        | mode::FIRST
        | mode::HUNDRED
        | mode::SPENDS
        | mode::BESIDE => 1,
        _ => 0,
    }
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
    let epoch = rest.get(p.len()).copied().unwrap_or(0).into();
    let burn = rest.get(p.len() + 1).copied().unwrap_or(0);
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
    // Each mode has a frame of its own: were they inlined, the main stack
    // would have to hold what all of them need together.
    match asked {
        mode::SERVE => server::serve(start, &caller, epoch, false),
        mode::TALLY => server::serve(start, &caller, epoch, true),
        mode::READY => client::ready(start, &caller),
        mode::ALONE => client::alone(start, &caller),
        mode::CONFIGURE => return client::configure(start, &caller),
        mode::BIND => client::bind(start, &caller),
        mode::DUP => client::dup(start, &caller),
        mode::ENDED => client::ended(start, &caller),
        mode::NEST => client::nest(start, &caller),
        mode::AGAIN => client::again(start, &caller, false),
        mode::LATE => client::again(start, &caller, true),
        mode::WITNESS => client::witness(start, &caller),
        mode::GOES => client::goes(start, &caller),
        mode::READ => stream::read(start, &caller),
        mode::PUSH => stream::push(start, &caller),
        mode::LEFT => client::left(start, &caller),
        mode::TAKE => client::take(start, &caller),
        mode::RULES => client::rules(start, &caller),
        mode::PASSIVE => passive::serve(start, &caller, epoch, burn),
        mode::HOLDS => passive::holds(start, &caller),
        mode::RUNS_OUT => passive::runs_out(start, &caller, true),
        mode::MEANWHILE => passive::meanwhile(start, &caller),
        mode::LONG => passive::long(start, &caller),
        mode::CROWD => passive::crowd(start, &caller),
        mode::REFUSES => passive::refuses(start, &caller),
        mode::FIRST => passive::first(start, &caller),
        mode::HUNDRED => passive::runs_out(start, &caller, false),
        mode::TIMES => times::entropy(start, &caller),
        mode::SPENDS => passive::spends(start, &caller),
        mode::BESIDE => passive::beside(start, &caller),
        mode::LENDS => bodies::serve(start, &caller, epoch),
        mode::BODIES => bodies::call(start, &caller),
        m => panic!("an unknown mode, {m}"),
    }
    let kept = space.unclosed() as u64;
    assert!(kept <= may_keep(asked), "the client keeps {kept} sessions");
    assert_eq!(space.available() + kept, free, "the client lost a slot");
    0
}

aspis_rt::entry!(main);
