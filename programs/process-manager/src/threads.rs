// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Two more threads beside the worker and the main one.

use aspis_driver::worker::{Said, core_of, said, share_of};
use aspis_driver::{Process, limit};
use aspis_process_manager::shares::{CORE, Share};
use aspis_rt::slots::CSlot;
use aspis_rt::thread::{Builder, Tls};
use aspis_session::{Kernel, Rt};

use crate::budget;

const PAGE: u64 = 4096;
const STACK: u64 = 64 << 10;

/// Makes a thread with this share, and lets it run.
pub fn start(p: &mut Process<'_, '_>, share: Share, run: extern "C" fn(u64) -> !) {
    let block = &p.start.block;
    let builder = Builder::new(block.self_, 0)
        .stack(STACK)
        .priority(share.priority, share.priority)
        .tls(Tls::of(&block.main_thread));
    let pages = match builder.span() {
        Ok(n) => n.div_ceil(PAGE),
        Err(e) => panic!("a thread's addresses: {e:?}"),
    };
    let area = p.addresses(pages);
    let (pool, space) = (&mut *p.start.untyped, p.caller.space);
    let made = match space.with(|s| builder.make_in(area, pool, s, run, 0)) {
        Ok(made) => made,
        Err(e) => panic!("can't make a thread: {e:?}"),
    };
    let Some(context) = p.start.slot(made.sc.address()) else {
        panic!("a thread's context is in no slot");
    };
    let ask = |core| -> Said {
        let want = share_of(core, budget(share));
        said(p.manager().configure(&context, want, limit()))
    };
    assert!(core_of(CORE, ask).is_some(), "no share for a thread");
    if let Err(e) = made.bind_and_resume() {
        panic!("can't start a thread: {e:?}");
    }
}

/// Advances an eventcount of this process's.
pub fn ring(kernel: &Rt, bell: CSlot) {
    assert!(kernel.advance(bell), "the kernel refused an eventcount");
}
