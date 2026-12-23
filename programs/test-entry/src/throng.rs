// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Has 32 threads that all want memory at once, more than the store has. All
//! go through the client's helper, and each gets what it asked for.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_rt::exit;
use aspis_session::{Caller, Rt};

use crate::Process;
use crate::lent::{self, ONE, Session, THREADS, by};

/// The pages that each thread wants.
static WANTS: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicU64 = AtomicU64::new(0);

fn work(_: u64, caller: &Caller<'_, Rt>, session: &Session) {
    let mut m = session.memory(caller);
    lent::insist(&mut m, WANTS.load(Ordering::Acquire) as u32);
    DONE.fetch_add(1, Ordering::AcqRel);
}

/// `EACH`: the pages for each thread.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let each = p.number("EACH");
    WANTS.store(each, Ordering::Release);
    let session = Session::of(p);
    let all = lent::Threads {
        count: THREADS,
        share: (500, 200_000),
        ..ONE
    };
    lent::start(p, session, all, work);
    let all = THREADS as u64;
    lent::wait_until("the memory for all", || DONE.load(Ordering::Acquire) == all);
    let borrowed = match session.memory(p.caller).info(by()) {
        Ok(i) => i.borrowed,
        Err(e) => panic!("info: {e:?}"),
    };
    assert!(borrowed >= all * each, "{borrowed} pages of {}", all * each);
    say!(p, "each of {all} threads has its {each} pages");
    p.ready();
    exit::exit(0)
}
