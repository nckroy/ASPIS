// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Makes a thread, and has the root server give it a share, which only that
//! can. A share past the job's is refused.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_interfaces::aspis::manager::v1::errors::Error;
use aspis_rt::interfaces::address_space::v1 as space;
use aspis_rt::kernel::AddressSpace;
use aspis_rt::thread::Builder;
use aspis_session::manager::Configure;

use crate::{PAGE, Process, limit, sleep_ms, stay};

static RAN: AtomicU64 = AtomicU64::new(0);

extern "C" fn second(_: u64) -> ! {
    RAN.store(1, Ordering::Release);
    let _ = <AddressSpace as space::Calls>::word_wake(RAN.as_ptr() as u64, 1);
    stay()
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let b = Builder::new(p.start.block.self_, 0).priority(100, 100);
    let span = match b.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    let area = p.addresses(span);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|slots| b.make_in(area, pool, slots, second, 0)) {
        Ok(m) => m,
        Err(e) => panic!("can't make a thread: {e:?}"),
    };
    let Some(context) = p.start.slot(made.sc.address()) else {
        panic!("the context is in no slot");
    };
    let share = |budget, period| Configure {
        core: 0,
        budget,
        period,
        extra_refills: 0,
        badge: 0,
    };
    let mut manager = p.manager();
    // Half of a core is more than the entry has.
    match manager.configure(&context, share(20_000, 40_000), limit()) {
        Err(e) => assert!(matches!(e.app(), Some(Error::OverShare(_))), "{e:?}"),
        Ok(_) => panic!("a share past the job's"),
    }
    if let Err(e) = manager.configure(&context, share(1_000, 40_000), limit()) {
        panic!("configure: {e:?}");
    }
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start the thread: {e:?}");
    }
    while RAN.load(Ordering::Acquire) == 0 {
        sleep_ms(5);
    }
    say!(p, "a second thread ran");
    p.ready();
    stay()
}
