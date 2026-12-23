// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A second thread, for what must happen while the first one waits for the
//! driver's answer.

use core::sync::atomic::{AtomicU64, Ordering};

use aspis_driver::{Process, limit, now_ms, sleep_ms};
use aspis_interfaces::aspis::manager::v1::errors::Error as Refused;
use aspis_rt::thread::{Builder, Tls};
use aspis_session::manager::Configure;

const PAGE: u64 = 4096;

/// So many microseconds in each period of so many, on this core. The entry's
/// row in `tools/boot-manifest/src/test_display.rs` has room for it beside
/// the main thread's.
#[derive(Clone, Copy, Debug)]
pub struct Share {
    pub core: u16,
    pub budget_us: u64,
    pub period_us: u64,
}

/// Starts a thread in `entry`. What that needs, it finds in a static.
pub fn start(p: &mut Process<'_, '_>, share: Share, entry: extern "C" fn(u64) -> !) {
    let block = &p.start.block;
    let main = &block.main_thread;
    let builder = Builder::new(block.self_, 0)
        .priority(127, 127)
        .tls(Tls::of(main));
    let pages = match builder.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    let area = p.addresses(pages);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|slots| builder.make_in(area, pool, slots, entry, 0)) {
        Ok(m) => m,
        Err(e) => panic!("can't make a thread: {e:?}"),
    };
    let Some(context) = p.start.slot(made.sc.address()) else {
        panic!("a context is in no slot");
    };
    let on = |core| Configure {
        core,
        budget: share.budget_us,
        period: share.period_us,
        extra_refills: 0,
        badge: 0,
    };
    // A node has one core, whatever the manifest names, or all that it
    // names.
    let mut manager = p.manager();
    let mut given = false;
    for core in [share.core, 0] {
        match manager.configure(&context, on(core), limit()) {
            Ok(_) => given = true,
            Err(e) if core != 0 && matches!(e.app(), Some(Refused::InvalidArgument(_))) => {}
            Err(e) => panic!("no share for a thread: {e:?}"),
        }
        if given {
            break;
        }
    }
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start a thread: {e:?}");
    }
}

/// Waits until `word` is `value`, for so long at most, and says whether it
/// is.
pub fn comes(word: &AtomicU64, value: u64, within_ms: u64) -> bool {
    let until = now_ms() + within_ms;
    loop {
        if word.load(Ordering::Acquire) == value {
            return true;
        }
        if now_ms() > until {
            return false;
        }
        sleep_ms(1);
    }
}
