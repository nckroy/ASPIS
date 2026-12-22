// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A process's session with its manager (ADR 0072, rule 5): where it comes
//! from, what each call sends, and that it is never closed.

#[path = "common/plain.rs"]
mod plain;

use std::{cell::RefCell, rc::Rc};

use aspis_interfaces::aspis::{
    bind::v1 as bind,
    manager::v1::{
        MINOR, methods,
        types::{Status, WaitingFor},
    },
};
use aspis_rt::{slots::Slots, start::Start, untyped::Pool};
use aspis_session::{
    Kernel, Manager, Until,
    manager::Configure,
    testing::{Held, MEMORY, Thread},
};
use aspis_startup_block::{
    Block, Id, Image, Library, MainThread, PAGE, SelfRecord, Writer, layout,
};
use idl_rt::{
    cap::{CapArg, CapRef, Rights},
    wire::{DecodeCx, Mode, Reader},
};
use plain::Plain;

/// Runs `f` with the start of a process whose SELF names this session.
fn started<R>(manager_session: u64, f: impl FnOnce(&Start<'_>) -> R) -> R {
    let mut page = [0; PAGE];
    let mut w = Writer::new(&mut page);
    w.library(Library {
        base: layout::LIBRARY_BASE,
        size: 0x4000,
    })
    .unwrap();
    w.self_record(&SelfRecord {
        root_cnode: 1,
        radix: 8,
        guard_size: 56,
        address_space: 2,
        main_thread: 3,
        main_sc: 4,
        fault_endpoint: 5,
        manager_session,
        first_free: 128,
        ..SelfRecord::default()
    })
    .unwrap();
    w.id(&Id::absent(0)).unwrap();
    let a = layout::StartArea::new(1, layout::DEFAULT_STACK).unwrap();
    w.main_thread(&MainThread {
        stack_base: a.stack_base,
        stack_size: a.stack_size,
        guard_size: a.guard_size,
        ipc_buffer: a.ipc_buffer,
        thread_pointer: a.tp_base,
        ..MainThread::default()
    })
    .unwrap();
    w.image(&Image {
        base: layout::PROGRAM_BASE,
        ..Image::default()
    })
    .unwrap();
    w.finish().unwrap();
    let block = Block::decode(&page).unwrap();
    let mut slots = Slots::from_self(&block.self_).unwrap();
    // The process's main thread has taken them for its `Space` by now.
    slots.take();
    f(&Start {
        block,
        slots,
        untyped: &mut Box::new(Pool::new()),
    })
}

/// What the manager got: the method, its body, its deadline, and what the
/// first capability was.
type Got = (u16, Vec<u8>, u64, Option<Held>);

/// A manager that says yes to all.
fn manager() -> (Plain, Rc<RefCell<Vec<Got>>>) {
    let got = Rc::<RefCell<Vec<Got>>>::default();
    let to = got.clone();
    let p = Plain::new(Box::new(move |r, k: &Thread, w| {
        let body = r.body.inline().to_vec();
        let first = k.holds(k.slot(3));
        to.borrow_mut()
            .push((r.head.method, body, r.head.deadline, first));
        // Each reply is a record without fields.
        let tail = w.tail().unwrap();
        tail.finish(w).unwrap();
        [None; 3]
    }));
    (p, got)
}

fn read<T>(
    body: &[u8],
    caps: u8,
    f: impl FnOnce(&mut Reader<'_>, &mut DecodeCx) -> Result<T, idl_rt::wire::DecodeError>,
) -> T {
    let mut cx = DecodeCx::new(MINOR, Mode::Strict, caps);
    idl_rt::wire::decode_all(body, &mut cx, f).unwrap()
}

#[test]
fn a_process_without_a_session_has_no_manager() {
    let (p, _) = manager();
    started(0, |start| {
        assert!(Manager::of(start, &p.caller()).is_none());
    });
    p.check(&[]);
}

#[test]
fn each_call_sends_what_it_is_given() {
    let (p, got) = manager();
    let session = p.give(6, 42);
    let k = &p.client;
    // A session of the process's own, to give away, and a context.
    let (own, minter, context) = (k.slot(10), p.space.alloc().unwrap(), k.slot(11));
    k.endpoint(own);
    k.mint(own, minter, 5).unwrap();
    k.object(context, "aspis.kernel.sched_context", Rights(15), false);

    let mut m = started(6, |start| Manager::of(start, &p.caller())).unwrap();
    m.ready(Until::At(2_000)).unwrap();
    m.report(
        Status::WAITING,
        77,
        Some(WaitingFor::TIME),
        Until::At(2_001),
    )
    .unwrap();
    m.announce(CapArg::Move(minter), Until::At(2_002)).unwrap();
    let c = Configure {
        core: 3,
        budget: 1_000,
        period: 10_000,
        extra_refills: 2,
        badge: 0xfeed,
    };
    m.configure(&context, c, Until::Never).unwrap();
    let offered = p.space.alloc().unwrap();
    k.mint(own, offered, 6).unwrap();
    // Of any interface that the process serves.
    m.offer(9, &bind::META, CapArg::Move(offered), Until::Never)
        .unwrap();

    let got = got.borrow();
    let [ready, report, announce, configure, offer] = &got[..] else {
        panic!("{got:?}")
    };
    assert_eq!((ready.0, ready.2), (methods::ready::NUMBER, 2_000));
    read(&ready.1, 0, |r, cx| {
        methods::ready::Request::decode(r, cx).map(|_| ())
    });

    assert_eq!((report.0, report.2), (methods::report::NUMBER, 2_001));
    let q = read(&report.1, 0, |r, cx| {
        methods::report::Request::decode(r, cx).map(|q| (q.status, q.detail, q.waiting_for))
    });
    assert_eq!(q, (Status::WAITING, 77, Some(WaitingFor::TIME)));

    assert_eq!((announce.0, announce.2), (methods::announce::NUMBER, 2_002));
    let held = announce.3.unwrap();
    assert_eq!((held.interface, held.badge), (None, 5));

    assert_eq!((configure.0, configure.2), (methods::configure::NUMBER, 0));
    let q = read(&configure.1, 1, |r, cx| {
        let q = methods::configure::Request::<CapRef>::decode(r, cx)?;
        Ok((q.core, q.budget, q.period, q.extra_refills, q.badge))
    });
    assert_eq!(q, (3, 1_000, 10_000, 2, 0xfeed));
    // The context goes without a right, and the process has it still.
    let held = configure.3.unwrap();
    assert_eq!(held.interface, Some("aspis.kernel.sched_context"));
    assert_eq!(held.rights, Rights::NONE);

    assert_eq!((offer.0, offer.2), (methods::offer::NUMBER, 0));
    let q = read(&offer.1, 1, |r, cx| {
        let q = methods::offer::Request::<CapRef>::decode(r, cx)?;
        Ok((q.number, q.interface, q.major))
    });
    assert_eq!(q, (9, bind::ID, 1));
    let held = offer.3.unwrap();
    assert_eq!((held.interface, held.badge), (None, 6));

    // It is never closed.
    drop(m);
    assert_eq!(*p.closed.borrow(), []);
    p.check(&[session, own, context]);
}

#[test]
fn a_manager_that_has_died_costs_the_limit() {
    let (p, got) = manager();
    let session = p.give(6, 42);
    p.stop();
    let mut m = started(6, |start| Manager::of(start, &p.caller())).unwrap();
    let e = m.ready(Until::At(1_500)).unwrap_err();
    assert_eq!(e.rpc().and_then(|e| e.name()), Some("deadline_passed"));
    let served = p.client.serve(Some(1_700));
    let e = m.report(Status::FAILED, 0, None, Until::Never).unwrap_err();
    assert_eq!(e.rpc().and_then(|e| e.name()), Some("deadline_passed"));
    drop(served);
    assert_eq!((p.node.now(), got.borrow().len()), (1_700, 0));
    drop(m);
    assert!(
        p.client
            .holds(session)
            .is_some_and(|h| h.interface != Some(MEMORY))
    );
    p.check(&[session]);
}
