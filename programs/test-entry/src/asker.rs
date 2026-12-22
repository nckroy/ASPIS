// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Asks for a page past its limit, again and again. A thread of its own
//! touches the page. The memory fault that each refusal brings goes to the
//! process itself, which answers it, so the thread touches the page once
//! more. The root server never hears of a fault. It answers every request,
//! and its log still has room for what it says of the others.

use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::{endpoint::v1 as endpoint, reply::v1 as reply, thread::v1 as thread};
use aspis_rt::kernel::{Endpoint, Reply};
use aspis_rt::thread::Builder;
use aspis_rt::untyped::Object;
use aspis_rt::window::Rw;
use aspis_session::manager::Configure;
use idl_rt::kernel::Slot;

use crate::{PAGE, Process, limit, stay, touch};

/// The pages that the process gives back once it has asked enough.
const SPARE: u64 = 16;

/// The pages that the thread touches.
static PAGES: Handoff<Rw> = Handoff::new();

/// Touches one page after the other, `pages` in all, and never gets past the
/// first that isn't given.
extern "C" fn asks(pages: u64) -> ! {
    if let Some(there) = PAGES.take() {
        touch(&there, 0..pages);
    }
    stay()
}

/// `OBJECT`: its pages, more than its limit. `TIMES`: how often it asks for
/// the one past it.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let (all, times) = (p.number("OBJECT"), p.number("TIMES"));
    let there = p.pages(all);
    if PAGES.put(there).is_err() {
        panic!("the pages were left twice");
    }
    // What this thread needs at the end, when the job has no page left.
    let spare = p.memory(SPARE);
    let held = p.map(spare, SPARE);
    touch(&held, 0..SPARE);
    let faults = p.make(Object::Endpoint);
    let answer = p.make(Object::Reply);

    let b = Builder::new(p.start.block.self_, 0).priority(100, 100);
    let span = match b.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    let area = p.addresses(span);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|slots| b.make_in(area, pool, slots, asks, all)) {
        Ok(m) => m,
        Err(e) => panic!("can't make a thread: {e:?}"),
    };
    let role = thread::types::EndpointRole::FAULT;
    let to = Some(Slot(faults.address));
    if let Err(e) = thread::Calls::set_endpoint(&made.thread, role, to) {
        panic!("its fault endpoint: {e:?}");
    }
    let Some(context) = p.start.slot(made.sc.address()) else {
        panic!("the context is in no slot");
    };
    let share = Configure {
        core: 1,
        budget: 1_000,
        period: 40_000,
        extra_refills: 0,
        badge: 0,
    };
    if let Err(e) = p.manager().configure(&context, share, limit()) {
        panic!("configure: {e:?}");
    }
    // From here the job has no page left, and this thread must need none. It
    // has written a line and made a call by then, so its stack is there.
    say!(p, "asks for {all} pages");
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start the thread: {e:?}");
    }

    let on = Endpoint::from(Slot(faults.address));
    let to = Reply::from(Slot(answer.address));
    for n in 0..times {
        if let Err(e) = endpoint::Calls::recv(&on, Slot(answer.address), &[], None) {
            panic!("no fault {n}: {e:?}");
        }
        // The last fault stays unanswered, so the thread is over.
        if n + 1 == times {
            break;
        }
        // Only a page that isn't given makes the thread fault, and the
        // answer has it touch the page again.
        if let Err(e) = reply::Calls::reply(&to, &reply::plain::Message::default()) {
            panic!("the fault {n} can't be answered: {e:?}");
        }
    }
    if held.unmap().is_err() {
        panic!("the spare pages can't be unmapped");
    }
    p.caller.space.discard(&p.caller.kernel, spare);
    say!(p, "was refused {times} times");
    p.ready();
    stay()
}
