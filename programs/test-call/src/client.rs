// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The clients, one function for each mode (the program's `mode`).

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_interfaces::aspis::manager::v1 as manager_v1;
use aspis_rt::{
    interfaces::address_space::v1::{self as space},
    kernel::AddressSpace,
    start::Start,
    thread::Builder,
};
use aspis_session::{Binder, Kernel, Manager, NotBound, Rt, Session, Want, manager::Configure};
use idl_rt::{
    cap::Rights,
    channel::CapOps,
    error::{CallError, ErrorKind, Outcome, RpcError},
    meta::{Identity, InterfaceMeta, Kind},
    view::{Str, Unknown},
};
use manager_v1::types::Status;

use crate::{
    Calls, empty,
    interfaces::org::example::calls::{v1, v2},
    limit, manager, named, opts,
};

/// Where a spawner puts the manager session (ADR 0072, rule 5).
const SESSION: u64 = 6;

/// Where [`configure`]'s second thread is mapped: a range of the process's
/// space that nothing else uses.
const THREAD_WINDOW: u64 = 0x0000_2000_0000_0000;

/// The client's name in the server's logs.
const LABEL: &str = "test-call";

/// What an error is: one of `aspis.rpc`'s, by name, and the outcome.
fn said<E>(e: &CallError<'_, E>) -> (&'static str, Outcome) {
    let name = e.rpc().and_then(|e| e.name());
    (name.unwrap_or("not aspis.rpc's"), e.outcome)
}

/// Checks that a call found its session ended, before anything ran.
fn is_over<T: core::fmt::Debug, E: core::fmt::Debug>(r: Result<T, CallError<'_, E>>) {
    match r {
        Err(e) => assert_eq!(said(&e), ("session_ended", Outcome::Unreachable)),
        Ok(r) => panic!("a session that has ended answered {r:?}"),
    }
}

/// R19: the manager session is in root slot 6, with a session's rights, and
/// `ready` goes through on it.
pub fn ready(start: &mut Start<'_>, caller: &Calls<'_>) {
    let session = start.manager_session().map(|s| s.address());
    assert_eq!(session, Some(SESSION), "SELF's manager session");
    let rights = manager_v1::META.rights_at(manager_v1::MINOR);
    match start.slot(SESSION).and_then(|s| caller.kernel.identify(s)) {
        Some(Identity {
            kind: Kind::Endpoint,
            rights: r,
            ..
        }) => assert_eq!(r, rights, "the session's rights"),
        other => panic!("root slot 6 holds {other:?}"),
    }
    if let Err(e) = manager(start, caller).ready(limit()) {
        panic!("ready: {e:?}");
    }
}

/// R19: a process that was given no session has none, and an empty slot 6.
pub fn alone(start: &mut Start<'_>, caller: &Calls<'_>) {
    assert_eq!(start.block.self_.manager_session, 0);
    assert!(Manager::of(start, caller).is_none(), "a manager session");
    let six = start.slot(SESSION);
    assert!(six.is_some_and(|s| empty(caller, s)), "slot 6 isn't empty");
}

/// Set by [`configure`]'s second thread, and a word that nothing changes.
static RAN: AtomicU64 = AtomicU64::new(0);
static NEVER: AtomicU64 = AtomicU64::new(0);

/// [`configure`]'s second thread: says that it ran, and waits for good.
extern "C" fn second_thread() -> ! {
    RAN.store(1, Ordering::Release);
    let _ = <AddressSpace as space::Calls>::word_wake(RAN.as_ptr() as u64, 1);
    loop {
        let _ = <AddressSpace as space::Calls>::word_wait(NEVER.as_ptr() as u64, 8, 0, None);
    }
}

/// R20: only the manager holds scheduling control, so it configures the
/// context of a thread that the process made. The context crosses with no
/// right at all. The thread then runs, which it couldn't before. Then the
/// manager ends the session, and with it the capability in root slot 6.
#[allow(
    clippy::result_large_err,
    reason = "the closure returns the builder's error as it comes"
)]
pub fn configure(start: &mut Start<'_>, caller: &Calls<'_>) -> u64 {
    let b = Builder::new(start.block.self_, THREAD_WINDOW).priority(50, 50);
    let entry = second_thread as extern "C" fn() -> ! as usize as u64;
    // SAFETY: THREAD_WINDOW's range is the process's own, and nothing else
    // maps there for the thread's life.
    let made = caller
        .space
        .with(|slots| unsafe { b.make(start.untyped, slots, entry, &[]) });
    let made = match made {
        Ok(m) => m,
        Err(e) => panic!("can't make a thread: {e:?}"),
    };
    let Some(context) = start.slot(made.sc.address()) else {
        panic!("the context is in no slot");
    };
    let mut manager = manager(start, caller);
    let c = Configure {
        core: 0,
        budget: 1_000,
        period: 10_000,
        extra_refills: 0,
        badge: 0,
    };
    if let Err(e) = manager.configure(&context, c, limit()) {
        panic!("configure: {e:?}");
    }
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start the thread: {e:?}");
    }
    let aspis_session::Until::At(by) = limit() else {
        panic!("a limit without a count");
    };
    while RAN.load(Ordering::Acquire) == 0 {
        assert!(caller.kernel.now() < by, "the thread didn't run");
        let _ = <AddressSpace as space::Calls>::word_wait(RAN.as_ptr() as u64, 8, 0, Some(by));
    }
    // The manager ends the session after this one, whether or not the next
    // has reached it by then.
    if let Err(e) = manager.report(Status::RUNNING, 1, limit()) {
        panic!("report: {e:?}");
    }
    is_over(manager.report(Status::RUNNING, 2, limit()));
    let six = start.slot(SESSION);
    assert!(six.is_some_and(|s| empty(caller, s)), "slot 6 isn't empty");
    0
}

/// Binds, and fails the test when that is refused.
fn bound<'a>(b: &mut Binder<'a, Rt>, want: &Want<'_>) -> Session<'a, Rt> {
    match b.bind(want, limit()) {
        Ok(s) => s,
        Err(e) => panic!("bind: {e:?}"),
    }
}

/// Checks that a bind is refused with this error, and nothing ran.
fn refused(b: &mut Binder<'_, Rt>, want: &Want<'_>, name: &str) {
    match b.bind(want, limit()) {
        Err(NotBound::Call(e)) => assert_eq!(said(&e), (name, Outcome::Refused)),
        Err(e) => panic!("not {name}: {e:?}"),
        Ok(_) => panic!("a bind that should get {name}"),
    }
}

type Two<'a> = v2::Client<Session<'a, Rt>>;

/// All of major 2, through a grant.
fn two<'a>(b: &mut Binder<'a, Rt>) -> Two<'a> {
    v2::Client {
        channel: bound(b, &Want::all(&v2::META, LABEL)),
    }
}

/// Adds, and checks the total and the runs that the server then has.
fn add(c: &mut Two<'_>, n: u64, total: u64, runs: u32) {
    let unknown_ = Unknown::default();
    match c.add(&opts(), v2::methods::add::Request { n, unknown_ }) {
        Ok(r) => assert_eq!((r.total, r.runs), (total, runs), "add {n}"),
        Err(e) => panic!("add {n}: {e:?}"),
    }
}

/// The badge that the server sees a session's calls come on.
fn badge(c: &mut Two<'_>) -> u64 {
    let unknown_ = Unknown::default();
    match c.badge(&opts(), v2::methods::badge::Request { unknown_ }) {
        Ok(r) => r.badge,
        Err(e) => panic!("badge: {e:?}"),
    }
}

/// How many slots the server has free.
fn free_slots(c: &mut Two<'_>) -> u64 {
    let unknown_ = Unknown::default();
    match c.free_slots(&opts(), v2::methods::free_slots::Request { unknown_ }) {
        Ok(r) => r.slots,
        Err(e) => panic!("free_slots: {e:?}"),
    }
}

/// R21: `aspis.bind/1` for real. The grant allows group `read` of major 1,
/// and all of major 2.
pub fn bind(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut b = Binder::new(caller, named(start, "grant"));
    let (read, write): ([Str<'_>; 1], [Str<'_>; 1]) = (["read".into()], ["write".into()]);
    let one = Want::all(&v1::META, LABEL);

    // More than the grant allows. A grant that names no object tells its
    // holder nothing more than this.
    refused(&mut b, &one, "no_such_object");
    let groups = Some(&write[..]);
    refused(&mut b, &Want { groups, ..one }, "no_such_object");

    // A major that isn't served: the refusal lists those that are.
    let third = InterfaceMeta {
        major: 3,
        ..v1::META
    };
    match b.bind(&Want::all(&third, LABEL), limit()) {
        Err(NotBound::Call(CallError {
            outcome: Outcome::Refused,
            kind: ErrorKind::Rpc(RpcError::VersionUnsupported(d)),
            ..
        })) => {
            let served = d.served.iter().map(|v| (v.major, v.highest_minor));
            assert!(served.eq([(1, 0), (2, 0)]), "served: {:?}", d.served);
        }
        Err(e) => panic!("major 3: {e:?}"),
        Ok(_) => panic!("a session of major 3"),
    }

    // Two majors at once, over one grant and one object.
    let groups = Some(&read[..]);
    let mut one = v1::Client {
        channel: bound(&mut b, &Want { groups, ..one }),
    };
    let mut two = two(&mut b);
    add(&mut two, 5, 5, 1);
    let total = |c: &mut v1::Client<Session<'_, Rt>>| {
        let unknown_ = Unknown::default();
        match c.total(&opts(), v1::methods::total::Request { unknown_ }) {
            Ok(r) => r.total,
            Err(e) => panic!("total: {e:?}"),
        }
    };
    assert_eq!(total(&mut one), 5, "the two majors have one total");
    // The session has only the methods of its group.
    let unknown_ = Unknown::default();
    match one.add(&opts(), v1::methods::add::Request { n: 1, unknown_ }) {
        Err(e) => assert_eq!(said(&e), ("method_not_granted", Outcome::Refused)),
        Ok(r) => panic!("a method outside the session's group ran: {r:?}"),
    }
    add(&mut two, 2, 7, 2);
    assert_eq!(total(&mut one), 7);
}

/// R22: a session's second badge works beside the first, and dies alone.
pub fn dup(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut b = Binder::new(caller, named(start, "grant"));
    let mut first = two(&mut b);
    let free = free_slots(&mut first);

    let cap = *first.channel.cap();
    let made = match first.channel.dup(&cap, limit().deadline()) {
        Ok(c) => c,
        Err(e) => panic!("dup: {e:?}"),
    };
    let mut second: Two<'_> = v2::Client {
        channel: Session::new(caller, made, v2::MINOR),
    };
    let badges = (badge(&mut first), badge(&mut second));
    assert_ne!(badges.0, badges.1, "a duplicate has a badge of its own");
    add(&mut first, 1, 1, 1);
    add(&mut second, 2, 3, 2);
    assert_eq!(
        free_slots(&mut first),
        free - 1,
        "what the server keeps for a badge"
    );

    // The close reaches a copy that the handle doesn't know of.
    let Some(copy) = caller.space.alloc() else {
        panic!("no free slot");
    };
    if let Err(e) = caller.kernel.copy(made, copy, Rights(15)) {
        panic!("can't copy the second session: {e:?}");
    }
    assert!(!empty(caller, copy));
    drop(second);
    assert!(empty(caller, made) && empty(caller, copy), "it isn't dead");
    let mut dead: Two<'_> = v2::Client {
        channel: Session::borrowed(caller, copy, v2::MINOR),
    };
    let unknown_ = Unknown::default();
    is_over(dead.badge(&opts(), v2::methods::badge::Request { unknown_ }));
    drop(dead);
    caller.space.free(copy);

    assert_eq!(badge(&mut first), badges.0);
    add(&mut first, 4, 7, 3);
    assert_eq!(free_slots(&mut first), free, "the server lost a slot");
}

/// R23: the parent ends the sessions of the grant that CAPS names `grant`,
/// between two reports, while this process has one. That of another grant
/// goes on, and the grant is as good as before.
pub fn ended(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut manager = manager(start, caller);
    let mut b = Binder::new(caller, named(start, "grant"));
    let mut other = two(&mut Binder::new(caller, named(start, "other")));
    let mut held = two(&mut b);
    let free = free_slots(&mut other);
    let (cap, was) = (*held.channel.cap(), badge(&mut held));
    add(&mut held, 1, 1, 1);

    for detail in 1..=2 {
        if let Err(e) = manager.report(Status::RUNNING, detail, limit()) {
            panic!("report {detail}: {e:?}");
        }
    }
    assert!(
        empty(caller, cap),
        "the session's capability is still there"
    );
    let unknown_ = Unknown::default();
    is_over(held.add(&opts(), v2::methods::add::Request { n: 1, unknown_ }));
    drop(held);
    add(&mut other, 2, 3, 2);

    let mut again = two(&mut b);
    assert_ne!(badge(&mut again), was, "a badge was used twice");
    add(&mut again, 4, 7, 3);
    assert_eq!(free_slots(&mut other), free, "the server lost a slot");
}
