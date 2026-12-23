// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The clients, one function for each mode (the program's `mode`).

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_call::client::Stopped;
use aspis_interfaces::aspis::manager::v1 as manager_v1;
use aspis_rt::{
    interfaces::address_space::v1::{self as space},
    ipc::Delivered,
    kernel::AddressSpace,
    slots::CSlot,
    start::Start,
    thread::Builder,
    untyped::Object,
};
use aspis_session::{
    Binder, Kernel, Manager, NotBound, Rt, Session, Until, Want, kernel::AT_ONCE,
    manager::Configure, space::Three,
};
use idl_rt::{
    cap::{CapArg, Rights},
    channel::{CallOptions, CapOps, WithCaps},
    error::{CallError, ErrorKind, Outcome, RpcError},
    meta::{Identity, InterfaceMeta, Kind},
    view::{Str, Unknown},
};
use manager_v1::types::Status;

use crate::{
    Calls, empty,
    interfaces::org::example::calls::{v1, v2},
    limit, make, manager, named, opts, passes,
};

/// Where a spawner puts the manager session (ADR 0072, rule 5).
const SESSION: u64 = 6;

/// Where [`configure`]'s second thread is mapped: a range of the process's
/// space that nothing else uses.
const THREAD_WINDOW: u64 = 0x0000_2000_0000_0000;

/// The client's name in the server's logs.
const LABEL: &str = "test-call";

/// What an error is: one of `aspis.rpc`'s, by name, and the outcome.
pub fn said<E>(e: &CallError<'_, E>) -> (&'static str, Outcome) {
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
#[inline(never)]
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
#[inline(never)]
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
    stay()
}

/// Waits until the parent tears the process down.
fn stay() -> ! {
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
#[inline(never)]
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
    let Until::At(by) = limit() else {
        panic!("a limit without a count");
    };
    while RAN.load(Ordering::Acquire) == 0 {
        assert!(caller.kernel.now() < by, "the thread didn't run");
        let _ = <AddressSpace as space::Calls>::word_wait(RAN.as_ptr() as u64, 8, 0, Some(by));
    }
    // The manager ends the session after this one, whether or not the next
    // has reached it by then.
    if let Err(e) = manager.report(Status::RUNNING, 1, None, limit()) {
        panic!("report: {e:?}");
    }
    is_over(manager.report(Status::RUNNING, 2, None, limit()));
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

pub type Two<'a> = v2::Client<Session<'a, Rt>>;

/// All of major 2, through a grant.
pub fn two<'a>(b: &mut Binder<'a, Rt>) -> Two<'a> {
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
pub fn free_slots(c: &mut Two<'_>) -> u64 {
    let unknown_ = Unknown::default();
    match c.free_slots(&opts(), v2::methods::free_slots::Request { unknown_ }) {
        Ok(r) => r.slots,
        Err(e) => panic!("free_slots: {e:?}"),
    }
}

/// R21: `aspis.bind/1` for real. The grant allows group `read` of major 1,
/// and all of major 2.
#[inline(never)]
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
#[inline(never)]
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
#[inline(never)]
pub fn ended(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut manager = manager(start, caller);
    let mut b = Binder::new(caller, named(start, "grant"));
    let mut other = two(&mut Binder::new(caller, named(start, "other")));
    let mut held = two(&mut b);
    let free = free_slots(&mut other);
    let (cap, was) = (*held.channel.cap(), badge(&mut held));
    add(&mut held, 1, 1, 1);

    for detail in 1..=2 {
        if let Err(e) = manager.report(Status::RUNNING, detail, None, limit()) {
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

/// R24: a server calls another as part of a request. The other sees the
/// request's own deadline, or the one that the nested call has of its own.
#[inline(never)]
pub fn nest(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut relay = two(&mut Binder::new(caller, named(start, "grant")));
    let mut other = two(&mut Binder::new(caller, named(start, "other")));
    let free = (free_slots(&mut relay), free_slots(&mut other));
    for detached in [false, true] {
        let Until::At(by) = limit() else {
            panic!("a limit without a count");
        };
        let o = CallOptions::new(Until::At(by).deadline());
        let req = v2::methods::relay::Request {
            to: CapArg::Share(other.channel.cap()),
            detached,
            unknown_: Unknown::default(),
        };
        match relay.relay(&o, req) {
            // A detached one is later than the request's, by a count.
            Ok(r) => assert_eq!((r.mine, r.theirs), (by, by + u64::from(detached))),
            Err(e) => panic!("relay, detached {detached}: {e:?}"),
        }
    }
    // The relay has closed the badges that it was given.
    let now = (free_slots(&mut relay), free_slots(&mut other));
    assert_eq!(now, free, "a server lost a slot");
}

/// What a `slow` or a `give` gave: the runs, if it says them, and the
/// bell's count.
fn rung(caller: &Calls<'_>, bell: Option<CSlot>) -> u64 {
    let Some(bell) = bell else {
        panic!("no bell came");
    };
    let count = caller.kernel.count(bell);
    caller.space.discard(&caller.kernel, bell);
    match count {
        Some(n) => n,
        None => panic!("a bell that can't be read"),
    }
}

/// R25: a call that is canceled after its delivery, and sent again, runs
/// once: the server kept the answer that nobody took. A call whose deadline
/// has passed isn't sent again, which it tries if `late`: that takes 1 s.
#[inline(never)]
pub fn again(start: &mut Start<'_>, caller: &Calls<'_>, late: bool) {
    let mut b = Binder::new(caller, named(start, "grant"));
    let mut c = two(&mut b);
    let gate = make(start.untyped, caller.space, Object::Eventcount);
    let ask = |gate| v2::methods::slow::Request {
        gate: CapArg::Share(gate),
        unknown_: Unknown::default(),
    };

    // The parent cancels this thread once the server says that it runs, and
    // the server then waits for the gate. So nobody waits for its answer.
    let sent = match c.slow(&opts(), ask(&gate)) {
        Err(e) => {
            assert_eq!(said(&e), ("canceled", Outcome::Indeterminate));
            e.sent
        }
        Ok(r) => panic!("a call that should be canceled gave {r:?}"),
    };
    let Some(sent) = sent else {
        panic!("a canceled call that can't be sent again");
    };
    assert!(caller.kernel.advance(gate), "no gate");
    match c.slow(&CallOptions::again(sent), ask(&gate)) {
        Ok(WithCaps { reply, mut caps }) => {
            assert_eq!(reply.runs, 1, "it ran again");
            assert_eq!(rung(caller, caps.take(reply.bell)), 1, "it rang again");
        }
        Err(e) => panic!("the same call again: {e:?}"),
    }
    add(&mut c, 1, 1, 2);
    caller.space.discard(&caller.kernel, gate);
    if !late {
        return;
    }

    // One that outlasts its deadline of 1 s.
    let gate = make(start.untyped, caller.space, Object::Eventcount);
    let hz = caller.timing.hz;
    let by = caller.kernel.now() + hz;
    let o = CallOptions::new(Until::At(by).deadline());
    let sent = match c.slow(&o, ask(&gate)) {
        Err(e) => {
            assert_eq!(said(&e), ("deadline_passed", Outcome::Indeterminate));
            e.sent
        }
        Ok(r) => panic!("a call that should time out gave {r:?}"),
    };
    assert!(caller.kernel.now() >= by, "it timed out early");
    let Some(sent) = sent else {
        panic!("a call that timed out, and that can't be sent again");
    };
    // The server still waits, so this answer isn't one of its.
    match c.slow(&CallOptions::again(sent), ask(&gate)) {
        Err(e) => {
            assert_eq!(said(&e), ("deadline_passed", Outcome::Indeterminate));
            assert!(e.raw.is_none(), "the server refused it");
        }
        Ok(r) => panic!("a call past its deadline gave {r:?}"),
    }
    assert!(caller.kernel.advance(gate), "no gate");
    // The second `slow` ran, and once.
    add(&mut c, 1, 2, 4);
    caller.space.discard(&caller.kernel, gate);
}

/// R26: the server forgets an answer that its caller has, and keeps one
/// whose caller is gone, with the capability in it.
#[inline(never)]
pub fn witness(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut manager = manager(start, caller);
    let mut c = two(&mut Binder::new(caller, named(start, "grant")));
    let free = free_slots(&mut c);
    let unknown_ = Unknown::default();
    match c.give(&opts(), v2::methods::give::Request { unknown_ }) {
        Ok(WithCaps { reply, mut caps }) => {
            assert_eq!(rung(caller, caps.take(reply.bell)), 1);
        }
        Err(e) => panic!("give: {e:?}"),
    }
    assert_eq!(free_slots(&mut c), free, "it keeps an answer that arrived");

    let mut report = |detail| {
        if let Err(e) = manager.report(Status::RUNNING, detail, None, limit()) {
            panic!("report {detail}: {e:?}");
        }
    };
    // The other client binds, calls and goes meanwhile. The parent opens the
    // gate once it is gone, and the server ends that call before this one.
    report(1);
    passes(caller, named(start, "gate"), 1);
    // A badge for the other client's session, and its answer's bell.
    assert_eq!(free_slots(&mut c), free - 2, "what it keeps of the other's");
    // The parent ends that session between these two.
    report(2);
    report(3);
    assert_eq!(free_slots(&mut c), free, "the server lost a slot");
}

/// R26: calls, and is torn down meanwhile.
#[inline(never)]
pub fn goes(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut c = two(&mut Binder::new(caller, named(start, "grant")));
    let gate = named(start, "gate");
    let req = v2::methods::slow::Request {
        gate: CapArg::Share(&gate),
        unknown_: Unknown::default(),
    };
    match c.slow(&opts(), req) {
        Ok(r) => panic!("the answer came: {r:?}"),
        Err(e) => panic!("the call ended: {e:?}"),
    }
}

/// Three empty slots to receive in.
pub fn three(caller: &Calls<'_>) -> Three {
    [(); 3].map(|()| match caller.space.alloc() {
        Some(s) => s,
        None => panic!("no free slot"),
    })
}

/// A call that `aspis-call` has no part in.
fn raw(caller: &Calls<'_>, on: CSlot, receive: &Three) -> Result<Delivered, Stopped> {
    let Until::At(by) = limit() else {
        panic!("a limit without a count");
    };
    let k = &caller.kernel;
    k.call(on, b"raw", &[None; 3], receive, Some(by))
}

/// R28: a server goes while it holds a call. The kernel ends the call and
/// says that it was delivered. Under the runtime, the same request goes to
/// the next server on the endpoint, which doesn't know the session.
#[inline(never)]
pub fn left(start: &mut Start<'_>, caller: &Calls<'_>) {
    let slots = three(caller);
    let r = raw(caller, named(start, "endpoint"), &slots);
    assert_eq!(r, Err(Stopped::ServerExited), "the raw call");
    for s in slots {
        assert!(empty(caller, s));
        caller.space.free(s);
    }

    let gate = make(start.untyped, caller.space, Object::Eventcount);
    let mut c = two(&mut Binder::new(caller, named(start, "grant")));
    let req = v2::methods::slow::Request {
        gate: CapArg::Share(&gate),
        unknown_: Unknown::default(),
    };
    match c.slow(&opts(), req) {
        Err(e) => {
            assert_eq!(said(&e), ("session_ended", Outcome::Indeterminate));
            // The next server said so, and the call isn't to be sent again.
            assert!(e.raw.is_some(), "nobody answered");
        }
        Ok(r) => panic!("a server that is gone answered {r:?}"),
    }
    // It closes the session, which the next server also hears.
    drop(c);
    caller.space.discard(&caller.kernel, gate);
}

/// R28: receives a call, says so, and holds it until it is torn down.
#[inline(never)]
pub fn take(start: &mut Start<'_>, caller: &Calls<'_>) {
    let reply = make(start.untyped, caller.space, Object::Reply);
    let slots = three(caller);
    let endpoint = named(start, "endpoint");
    match caller.kernel.recv(endpoint, reply, &slots, None) {
        Ok(d) => assert_eq!(d.data.as_slice(), b"raw"),
        Err(e) => panic!("the taker's receive: {e:?}"),
    }
    if let Err(e) = manager(start, caller).report(Status::RUNNING, 1, None, limit()) {
        panic!("report: {e:?}");
    }
    stay()
}

/// R29: what `aspis-session` relies on the kernel for. The parent is the
/// other end of the endpoint that CAPS names `peer`.
#[inline(never)]
pub fn rules(start: &mut Start<'_>, caller: &Calls<'_>) {
    let k = &caller.kernel;
    // A one-way request runs, and its server goes on.
    let mut c = two(&mut Binder::new(caller, named(start, "grant")));
    let unknown_ = Unknown::default();
    if let Err(e) = c.note(&opts(), v2::methods::note::Request { n: 5, unknown_ }) {
        panic!("note: {e:?}");
    }
    add(&mut c, 1, 6, 2);

    // The parent answers this one, which nobody waits for.
    let Until::At(by) = limit() else {
        panic!("a limit without a count");
    };
    let peer = named(start, "peer");
    if let Err(e) = k.send(peer, b"one-way", &[None; 3], Some(by)) {
        panic!("the raw send: {e:?}");
    }

    // One that doesn't wait goes once the parent does, in a receive. Until
    // then nothing is sent, and it says so.
    loop {
        match k.send(peer, b"at once", &[None; 3], Some(AT_ONCE)) {
            Ok(()) => break,
            Err(Stopped::TimedOutBefore) => {}
            Err(e) => panic!("the send at once: {e:?}"),
        }
        assert!(k.now() < by, "nobody waits for the send at once");
        assert!(k.sleep_until(k.now() + 1), "a sleep that was stopped");
    }

    // The answer brings two capabilities. A receive slot that is full stops
    // them, and nothing says so but how many came.
    let slots = three(caller);
    let mine = make(start.untyped, caller.space, Object::Eventcount);
    if let Err(e) = k.copy(mine, slots[1], Rights(15)) {
        panic!("can't fill a slot: {e:?}");
    }
    assert!(k.advance(mine), "an eventcount that is gone");
    match raw(caller, peer, &slots) {
        Ok(d) => assert_eq!((d.data.as_slice(), d.transferred), (&b"two"[..], 1)),
        Err(e) => panic!("the raw call: {e:?}"),
    }
    assert_eq!(k.count(slots[0]), Some(7), "the first capability");
    assert_eq!(k.count(slots[1]), Some(1), "what the full slot held");
    assert!(empty(caller, slots[2]), "the second capability came");

    // A revoke empties the copy's slot, and the slot can still be deleted
    // from. So it can be given back, whatever happened to it.
    assert!(k.revoke(mine), "the revoke");
    assert!(empty(caller, slots[1]), "the revoke left the copy");
    assert!(k.delete(slots[1]), "a delete of an empty slot");
    for s in slots.into_iter().chain([mine]) {
        caller.space.discard(k, s);
    }
}
