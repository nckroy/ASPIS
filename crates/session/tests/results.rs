// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What each kernel result means to a call (docs/design/call-language.md,
//! "Kernel results"), over every status that a kernel or a library could
//! return, delivered and not. Each goes through the real library's
//! translation, `aspis-rt`'s decoding and this crate's one function. Then
//! what [`Rt`] asks of the kernel.

#[path = "../../rt/tests/common/mod.rs"]
mod rt;

use aspis_call::client::Stopped;
use aspis_interfaces::aspis::kernel::endpoint::v1 as endpoint;
use aspis_kil_format::word;
use aspis_rt::{
    cspace,
    ipc::Delivered,
    kernel::{Endpoint, SchedContext, Thread, Untyped},
    slots::{CSlot, Slots},
};
use aspis_session::{
    Kernel, Rt,
    guardian::{Guards, Unbound, Unheard},
    kernel::{RecvError, ReplyError, WaitError, call_result, recv_result, send_result},
};
use aspis_startup_block::SelfRecord;
use idl_rt::{
    cap::Rights,
    error::{LocalError, Outcome},
    kernel::{Slot, buffer},
};
use kabi::{call, iface};
use kinterface::status::{DELIVERED, kind_of, translate};
use rt::{Answer, TestPage, WORD, recorder, scripted};

/// What the library returns for a kernel status from this call.
fn word_of(n: u16, status: u64) -> u64 {
    let rows = kabi::declared(n);
    let errors = rows.iter().fold(u64::MAX, |e, d| e & d.errors);
    translate(status, errors, kind_of(n))
}

/// A result, by the name of what is wrong and the outcome.
fn name(s: &Stopped) -> (&'static str, Option<Outcome>) {
    match s {
        Stopped::TimedOutBefore => ("timed out before", None),
        Stopped::TimedOutAfter => ("timed out after", None),
        Stopped::CanceledBefore => ("canceled before", None),
        Stopped::CanceledAfter => ("canceled after", None),
        Stopped::ServerExited => ("server exited", None),
        Stopped::Other(LocalError { outcome, error }) => (error.name().unwrap(), Some(*outcome)),
    }
}

/// The table of the note, by the kernel's status.
fn expected(status: u64) -> (&'static str, Option<Outcome>) {
    let delivered = status & DELIVERED != 0;
    match (status & !DELIVERED, delivered) {
        (1, false) => ("canceled before", None),
        (1, true) => ("canceled after", None),
        (2, false) => ("timed out before", None),
        (2, true) => ("timed out after", None),
        (3, true) => ("server exited", None),
        (3, false) | (4, _) => ("session_ended", Some(Outcome::Unreachable)),
        // Wrong kind, missing right, invalid argument, busy: the kernel says
        // so before anybody has the message.
        (5..=8, false) => ("internal", Some(Outcome::Refused)),
        _ => ("internal", Some(Outcome::Indeterminate)),
    }
}

/// The codes that the kernel has, some that it hasn't, and with the
/// delivered bit.
fn statuses() -> impl Iterator<Item = u64> {
    (1..80).chain([255]).flat_map(|c| [c, c | DELIVERED])
}

fn on() -> Endpoint {
    Endpoint::from(Slot(1))
}

fn call_it() -> Result<Delivered, Stopped> {
    let m = endpoint::plain::Message::default();
    call_result(endpoint::Calls::call(&on(), &m, &[], None))
}

fn send_it() -> Result<(), Stopped> {
    let m = endpoint::plain::Message::default();
    send_result(endpoint::Calls::send(&on(), &m, None))
}

#[test]
fn every_status_of_a_call() {
    let _p = TestPage::install();
    let _seen = scripted();
    for s in statuses() {
        WORD.set(word_of(call::ENDPOINT_CALL, s));
        assert_eq!(name(&call_it().unwrap_err()), expected(s), "status {s:#x}");
        WORD.set(word_of(call::ENDPOINT_SEND, s));
        let want = match s {
            // A send makes no reply object, so none is ever busy.
            8 => ("internal", Some(Outcome::Indeterminate)),
            _ => expected(s),
        };
        assert_eq!(name(&send_it().unwrap_err()), want, "status {s:#x}");
    }
    WORD.set(0);
    assert!(call_it().is_ok() && send_it().is_ok());
}

/// No answer that came may look as if the request could go again.
#[test]
fn an_answer_that_cant_be_read_is_an_answer() {
    let _p = TestPage::install();
    let empty = Ok(Delivered::default());
    // Info words that the kernel never writes: too long, an unwrapped bit
    // past the count, an advance with a length.
    for bad in [1000, 1 << 10 | 2 << 12, 1 << 15 | 1] {
        recorder(move |_| Answer {
            word: 0,
            output: vec![bad, 0],
        });
        assert_eq!(call_it(), empty, "{bad:#x}");
    }
    // Return words that no library writes.
    let _seen = scripted();
    for bad in [3 << 16, 1 << 40, 1 << 20] {
        assert!(word::decode(bad).is_err());
        WORD.set(bad);
        assert_eq!(call_it(), empty, "{bad:#x}");
        // Of a send, it says nothing.
        let lost = ("internal", Some(Outcome::Indeterminate));
        assert_eq!(name(&send_it().unwrap_err()), lost);
    }
}

#[test]
fn every_status_of_a_receive() {
    let _p = TestPage::install();
    let _seen = scripted();
    for s in statuses() {
        WORD.set(word_of(call::ENDPOINT_RECV, s));
        let r = endpoint::Calls::recv(&on(), Slot(2), &[], None);
        let want = match s {
            1 | 0x101 => RecvError::Canceled,
            2 | 0x102 => RecvError::TimedOut,
            3 | 0x103 => RecvError::EndpointGone,
            4 | 0x104 => RecvError::NoCapability,
            8 | 0x108 => RecvError::Busy,
            _ => RecvError::Other,
        };
        assert_eq!(recv_result(r), Err(want), "status {s:#x}");
        // Only an answer has a caller.
        let want = match s {
            9 | 0x109 => RecvError::NoCaller,
            _ => want,
        };
        WORD.set(word_of(call::ENDPOINT_REPLY_RECV, s));
        let m = endpoint::plain::Message::default();
        let r = endpoint::Calls::reply_recv(&on(), Slot(2), &m, &[], None);
        assert_eq!(recv_result(r), Err(want), "status {s:#x}");
    }
}

/// A process whose root CNode has 256 slots, 128 of them free.
fn process() -> (TestPage, Rt, Slots) {
    assert!(Rt::new().is_none());
    let p = TestPage::install();
    // Another test of this file may have recorded the root, which is the
    // process's.
    cspace::install_root(Slot(1), 8, 56, 0).unwrap();
    let slots = Slots::from_self(&SelfRecord {
        root_cnode: 1,
        radix: 8,
        guard_size: 56,
        first_free: 128,
        ..SelfRecord::default()
    });
    (p, Rt::new().unwrap(), slots.unwrap())
}

fn three(s: &mut Slots) -> [CSlot; 3] {
    [(); 3].map(|()| s.alloc().unwrap())
}

#[test]
fn replies_and_waits() {
    let (_p, k, mut slots) = process();
    let at = slots.alloc().unwrap();
    let _seen = scripted();
    for s in statuses() {
        WORD.set(word_of(call::REPLY_REPLY, s));
        let want = match s & !DELIVERED {
            9 => ReplyError::NoCaller,
            _ => ReplyError::Other,
        };
        assert_eq!(k.reply(at, &[1], &[None; 3]), Err(want), "status {s:#x}");
        WORD.set(word_of(call::EVENTCOUNT_WAIT, s));
        let want = match s & !DELIVERED {
            1 => WaitError::Canceled,
            2 => WaitError::TimedOut,
            _ => WaitError::Other,
        };
        assert_eq!(k.wait_count(at, 1, None), Err(want), "status {s:#x}");
    }
    WORD.set(0);
    assert_eq!(k.reply(at, &[1], &[None; 3]), Ok(()));
}

#[test]
fn the_runtimes_kernel_asks_for_what_it_is_told() {
    let (p, k, mut slots) = process();
    let page = p.page();
    let (on, from) = (slots.alloc().unwrap(), slots.alloc().unwrap());
    let receive = three(&mut slots);
    let seen = recorder(move |s| {
        if s.interface == iface::ENDPOINT {
            page.write(buffer::MSG, b"answer!!");
        }
        Answer {
            word: 0,
            output: vec![8 | 1 << 10, 0],
        }
    });
    let caps = [Some(from), None, None];
    let d = k.call(on, b"question", &caps, &receive, Some(77)).unwrap();
    assert_eq!((d.data.as_slice(), d.transferred), (&b"answer!!"[..], 1));
    let c = seen.borrow()[0].clone();
    assert_eq!((c.target, c.method), (on.address, 3));
    assert_eq!(c.input, [8 | 1 << 10, 77]);
    assert_eq!(page.read_word(buffer::CAPS), from.address);
    for (i, s) in receive.iter().enumerate() {
        let at = buffer::RECV_SLOTS + 24 * i;
        let triple = [0, 8, 16].map(|o| page.read_word(at + o));
        assert_eq!(triple, [s.name().cnode, s.index, s.name().depth.into()]);
    }

    // Capability operations name the destination by its node, and the source
    // from the root.
    let calls = || {
        let all = seen.borrow_mut().drain(..).collect::<Vec<_>>();
        all.into_iter()
            .map(|s| (s.interface, s.method, s.target, s.input))
            .collect::<Vec<_>>()
    };
    calls();
    k.mint(from, on, 9).unwrap();
    k.copy(from, on, Rights::READ).unwrap();
    k.move_to(from, on).unwrap();
    assert!(k.revoke(on) && k.delete(on));
    let c = calls();
    let n = from.name();
    let source = [n.cnode, n.index, n.depth.into()];
    let to = [on.index, on.depth.into()];
    assert!(c.iter().all(|c| c.0 == iface::CNODE && c.2 == on.root));
    assert_eq!(c[0].3, [&to[..], &source, &[15, 9]].concat());
    assert_eq!(c[1].3, [&to[..], &source, &[1]].concat());
    assert_eq!(c[2].3, [&to[..], &source].concat());
    assert_eq!((&c[3].3[..2], &c[4].3[..2]), (&to[..], &to[..]));

    // Badge 0 would be no badge, so nothing is asked.
    assert!(k.mint(from, on, 0).is_err());
    assert!(calls().is_empty());

    assert!(k.advance(from));
    assert_eq!(k.reply(from, b"x", &[None; 3]), Ok(()));
    let c = calls();
    let at = |i: usize| (c[i].0, c[i].2);
    assert_eq!(at(0), (iface::EVENTCOUNT, from.address));
    assert_eq!(at(1), (iface::REPLY, from.address));
}

#[test]
fn a_message_too_long_is_refused_here() {
    let (_p, k, mut slots) = process();
    let on = slots.alloc().unwrap();
    let receive = three(&mut slots);
    let seen = scripted();
    let long = [0; 961];
    let e = k.call(on, &long, &[None; 3], &receive, None).unwrap_err();
    assert_eq!(name(&e), ("malformed", Some(Outcome::Refused)));
    let e = k.send(on, &long, &[None; 3], None).unwrap_err();
    assert_eq!(name(&e), ("malformed", Some(Outcome::Refused)));
    k.nb_send(on, &long);
    assert!(seen.borrow().is_empty());
}

/// Unbinding tells a guardian whose budget ran out. Only "invalid argument",
/// the kernel's "not bound", says that it was the caller's.
#[test]
fn every_status_of_a_guardians_calls() {
    let (_p, k, mut slots) = process();
    let (on, reply) = (slots.alloc().unwrap(), slots.alloc().unwrap());
    let (worker, spare) = (Thread::from(Slot(7)), SchedContext::from(Slot(8)));
    let piece = Untyped::from(Slot(9));
    let _seen = scripted();
    for s in statuses() {
        WORD.set(word_of(call::THREAD_UNBIND_CONTEXT, s));
        let want = match s & !DELIVERED {
            7 => Unbound::NotBound,
            _ => Unbound::Other,
        };
        assert_eq!(k.unbind(worker), Err(want), "status {s:#x}");
        WORD.set(word_of(call::THREAD_BIND_CONTEXT, s));
        assert!(!k.bind(worker, spare), "status {s:#x}");
        WORD.set(word_of(call::UNTYPED_RETYPE, s));
        assert!(!k.make_reply(piece, reply), "status {s:#x}");
        WORD.set(word_of(call::ENDPOINT_REPLY_RECV, s));
        let want = match s & !DELIVERED {
            1 => Unheard::Failed(RecvError::Canceled),
            2 => Unheard::TimedOut,
            3 => Unheard::Failed(RecvError::EndpointGone),
            4 => Unheard::Failed(RecvError::NoCapability),
            9 => Unheard::Failed(RecvError::NoCaller),
            8 => Unheard::Failed(RecvError::Busy),
            _ => Unheard::Failed(RecvError::Other),
        };
        let r = Guards::reply_recv(&k, on, reply, Some(9));
        assert_eq!(r, Err(want), "status {s:#x}");
        // A mark that can't be read is no mark.
        WORD.set(word_of(call::ENDPOINT_CALLS_ONLY, s));
        assert_eq!(k.calls_only(on), None, "status {s:#x}");
    }
}

/// What a passive server and its guardian ask of the kernel.
#[test]
fn a_guardian_asks_for_what_it_is_told() {
    let (p, k, mut slots) = process();
    let page = p.page();
    let [on, reply, cap] = three(&mut slots);
    let receive = three(&mut slots);
    let (worker, spare) = (Thread::from(Slot(70)), SchedContext::from(Slot(80)));
    let seen = recorder(|_| Answer {
        word: 0,
        output: vec![0, 0],
    });
    assert_eq!(k.unbind(worker), Ok(()));
    assert!(k.bind(worker, spare) && k.delete_reply(reply));
    assert!(k.make_reply(Untyped::from(Slot(90)), reply));
    assert!(Guards::reply_recv(&k, on, reply, Some(77)).is_ok());
    let c = seen.borrow_mut().drain(..).collect::<Vec<_>>();
    let at = |i: usize| (c[i].interface, c[i].target);
    assert_eq!(at(0), (iface::THREAD, 70));
    assert_eq!((at(1), &c[1].input[..]), ((iface::THREAD, 70), &[80][..]));
    assert_eq!(at(2), (iface::CNODE, reply.root));
    // One reply object, in the slot that the last one had.
    assert_eq!(at(3), (iface::UNTYPED, 90));
    let n = [reply.root, reply.node_index, reply.node_depth.into()];
    assert_eq!(c[3].input[2..], [&n[..], &[reply.offset, 1]].concat());
    // No octets, no capabilities, and its own deadline.
    assert_eq!(at(4), (iface::ENDPOINT, on.address));
    assert_eq!(c[4].input, [reply.address, 0, 77]);
    assert_eq!(c.len(), 5);

    // An answer's capabilities go with it, and what comes has other slots.
    let caps = [None, Some(cap), None];
    let r = Kernel::reply_recv(&k, on, reply, b"answer!!", &caps, &receive);
    assert!(r.is_ok());
    let c = seen.borrow_mut().pop().unwrap();
    assert_eq!(c.input, [reply.address, 8 | 1 << 10, 0]);
    assert_eq!(page.read_word(buffer::CAPS), cap.address);
    for (i, s) in receive.iter().enumerate() {
        let index = page.read_word(buffer::RECV_SLOTS + 24 * i + 8);
        assert_eq!(index, s.index);
    }
}

/// A debug build stops at a status that the library doesn't know. Any other
/// goes on, and promises nothing.
#[test]
fn a_kernel_out_of_step_is_noticed() {
    let (_p, k, mut slots) = process();
    let on = slots.alloc().unwrap();
    let _seen = scripted();
    WORD.set(word_of(call::ENDPOINT_SEND, 60));
    let send = || k.send(on, &[1], &[None; 3], None);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(send));
    if cfg!(debug_assertions) {
        assert!(r.is_err());
    } else {
        let lost = ("internal", Some(Outcome::Indeterminate));
        assert_eq!(name(&r.unwrap().unwrap_err()), lost);
    }
}

#[test]
fn the_served_deadline_is_the_buffers() {
    let (p, k, _) = process();
    assert_eq!(k.served_deadline(), None);
    let s = k.serve(Some(70));
    assert_eq!(k.served_deadline(), Some(70));
    assert_eq!(p.page().read_word(buffer::USER_DATA), 70);
    drop(s);
    assert_eq!(k.served_deadline(), None);
}
