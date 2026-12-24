// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Says that the machine was restored, at least five times within a minute: once
//! between two questions, and four times while the policy decision point works
//! one out (the boot test `pdp-restore`; ADR 0090, rule 8). Each time there is
//! no answer, and then another run of it answers. The script then stops the
//! entropy service, and nobody answers any more.
//!
//! **A second thread does it in the middle.** The client first asks the same
//! batch a few times, and takes the shortest time. A third of that after the
//! next one went out, the thread moves the count. The answer would come much
//! later, and so does the refusal. On a machine that is busy with something else
//! the count may move at another time. That restore is one more, and doesn't
//! count as one in the middle.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_authzen::{Principal, Resource, Semantic};
use aspis_rt::{
    interfaces::{address_space::v1 as space, eventcount::v1 as eventcount},
    kernel::{AddressSpace, Eventcount},
    thread::Builder,
    time,
};
use aspis_session::{Kernel, manager::Configure};
use idl_rt::kernel::Slot;

use super::{
    Asker, By, LONG, Method, No, Orders, REQUEST, Thing, WAIT_MS, context, now, one,
    who::{ANN, BOOK, ITEM, LOOK, SHELF, WHOLE, one_of_many},
};
use crate::{PAGE, Process, limit, sleep_ms, stay};

/// The questions of the batch that is interrupted.
const BATCH: usize = 64;
/// How often it is asked before, to know how long it takes.
const TRIES: u32 = 3;
/// The restores in the middle of it.
const TIMES: u32 = 4;
/// The most restores in all.
const MOST: u32 = 12;
/// How long the client sleeps before it asks.
const REST_MS: u64 = 60;
/// In how long all of them have to come. The root server gives up what ends by
/// itself four times in that time.
const WITHIN_MS: u64 = 60_000;

/// The slot of the count of restores.
static RESTORE: AtomicU64 = AtomicU64::new(0);
/// When the thread is to move it, by the node's count, or 0.
static DUE: AtomicU64 = AtomicU64::new(0);
/// When it last did.
static MOVED: AtomicU64 = AtomicU64::new(0);

/// Moves the count of restores whenever [`DUE`] says.
extern "C" fn second(_: u64) -> ! {
    let restore = Eventcount::from(Slot(RESTORE.load(Ordering::Acquire)));
    loop {
        let due = DUE.load(Ordering::Acquire);
        if due == 0 {
            let _ = <AddressSpace as space::Calls>::word_wait(DUE.as_ptr() as u64, 8, 0, None);
            continue;
        }
        while now() < due {
            let _ = time::sleep_until(time::Deadline::at(due));
        }
        DUE.store(0, Ordering::Release);
        MOVED.store(now(), Ordering::Release);
        if let Err(e) = eventcount::Calls::advance(&restore) {
            panic!("no restore: {e:?}");
        }
    }
}

/// Starts the thread, with a share of its own. It runs above the main thread.
fn start(p: &mut Process<'_, '_>) {
    RESTORE.store(p.named("restore").address, Ordering::Release);
    let b = Builder::new(p.start.block.self_, 0).priority(127, 127);
    let span = match b.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    let area = p.addresses(span);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|slots| b.make_in(area, pool, slots, second, 0)) {
        Ok(made) => made,
        Err(e) => panic!("can't make a thread: {e:?}"),
    };
    let Some(context) = p.start.slot(made.sc.address()) else {
        panic!("the context is in no slot");
    };
    let share = Configure {
        core: 0,
        budget: 500,
        period: 20_000,
        extra_refills: 0,
        badge: 0,
    };
    if let Err(e) = p.manager().configure(&context, share, limit()) {
        panic!("configure: {e:?}");
    }
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start the thread: {e:?}");
    }
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let p = &mut *p;
    let mut asker: Asker<'_, LONG> = Asker::new(p, ("searcher", &["decide"]));
    let Some(text) = REQUEST.take() else {
        panic!("somebody has the room for requests");
    };
    start(p);
    p.ready();
    Orders(None).serve(p, WHOLE);
    let ms = |counts: u64| counts * 1_000 / p.caller.timing.hz;

    assert!(asker.looks(p, ANN, BOOK, WHOLE));
    say!(p, "run 1 answers");
    let mut one_text = [0; 1_024];
    let question = one(&mut one_text, ANN, Thing(ITEM, BOOK), WHOLE);

    let shelf = Thing(ITEM, SHELF);
    let questions = [(LOOK, &shelf as &dyn Resource); BATCH];
    let semantic = Semantic::ExecuteAll;
    let who = Principal(one_of_many(7));
    let batch = aspis_authzen::evaluations(text, who, &context(WHOLE), semantic, &questions);
    let batch = match batch {
        Ok(batch) => batch,
        Err(e) => panic!("no batch: {e}"),
    };
    let mut took = u64::MAX;
    for _ in 0..TRIES {
        asker.until_answered(p, Method::Several, batch, |_| ());
        sleep_ms(REST_MS);
        let sent = now();
        if asker.once(p, Method::Several, batch, |_| ()).is_ok() {
            took = took.min(asker.came_back - sent);
        }
    }
    assert!(took < u64::MAX, "no batch was answered at once");
    say!(p, "a batch of {BATCH} takes {} ms", ms(took));

    // Between two questions.
    let first = now();
    assert!(p.caller.kernel.advance(p.named("restore")), "no restore");
    match asker.once(p, Method::One, question, |_| ()) {
        Err((No::Internal | No::Gone, _)) => {}
        other => panic!("after a restore: {other:?}"),
    }
    say!(p, "a restore between two questions: no answer");
    assert!(asker.looks(p, ANN, BOOK, WHOLE));
    say!(p, "run 2 answers");

    let (mut restores, mut in_the_middle) = (1, 0);
    while in_the_middle < TIMES {
        assert!(restores < MOST, "only {in_the_middle} came in the middle");
        restores += 1;
        let (sent, answer) = {
            // It has its whole share then, so the request goes at once.
            sleep_ms(REST_MS);
            let sent = now();
            DUE.store(sent + took / 3, Ordering::Release);
            let _ = <AddressSpace as space::Calls>::word_wake(DUE.as_ptr() as u64, 1);
            (sent, asker.once(p, Method::Several, batch, |_| ()))
        };
        let back = asker.came_back;
        let by = By::ms(WAIT_MS);
        while MOVED.load(Ordering::Acquire) < sent {
            assert!(!by.is_over(), "the thread doesn't move the count");
            sleep_ms(1);
        }
        let after = back.saturating_sub(MOVED.load(Ordering::Acquire));
        match answer {
            // It didn't refuse at the start: it went on for a while, since it
            // was at work.
            Err((No::Internal, _)) if after > took / 6 => {
                in_the_middle += 1;
                let after = ms(after);
                say!(
                    p,
                    "a restore in the middle of a decision: no answer, {after} ms after it"
                );
            }
            // The decision hadn't begun, or was over.
            Err((No::Internal | No::Gone, _)) => say!(p, "a restore at another time"),
            Ok(()) if after < took / 2 => say!(p, "a restore at another time"),
            other => panic!("{} ms after a restore: {other:?}", ms(after)),
        }
        if in_the_middle == TIMES {
            let all = ms(MOVED.load(Ordering::Acquire) - first);
            assert!(all < WITHIN_MS, "the restores took {all} ms");
            say!(p, "{restores} restores within {all} ms");
        }
        assert!(asker.looks(p, ANN, BOOK, WHOLE));
        say!(p, "run {} answers", restores + 1);
    }

    say!(p, "another run has answered after each restore");
    // The script stops the entropy service. No run comes after this one.
    asker.call_ms = 5_000;
    let by = By::ms(WAIT_MS);
    while asker.once(p, Method::One, question, |_| ()).is_ok() {
        assert!(!by.is_over(), "it answers without the entropy service");
        sleep_ms(200);
    }
    say!(p, "nobody can say whether a restore came: no answer");
    stay()
}
