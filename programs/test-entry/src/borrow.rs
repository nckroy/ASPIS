// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Grows past its reservation, first by faults and then by calls, up to its
//! limit. Each of its runs is registered with the memory server anew.

use aspis_boot::env;
use aspis_rt::interfaces::eventcount::v1 as eventcount;
use aspis_rt::kernel::Eventcount;
use aspis_session::Kernel;
use aspis_session::memory::{NoMemory, Short};
use idl_rt::kernel::Slot;

use crate::lent::{Session, by};
use crate::{Process, stay, touch};

/// `OBJECT`: the pages it touches, more than its reservation. `CALL`: those
/// it asks for then. `LIMIT`: more than its job may have.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let run = env::run(p.environment).unwrap_or(0);
    let (all, call) = (p.number("OBJECT"), p.number("CALL") as u32);
    let session = Session::of(p);
    let mut m = session.memory(p.caller);
    let info = |m: &mut aspis_session::memory::Memory<'_, _>| match m.info(by()) {
        Ok(i) => i,
        Err(e) => panic!("info: {e:?}"),
    };

    let at_first = info(&mut m);
    assert!(all > at_first.reserved, "{at_first:?}");
    let there = p.pages(all);
    touch(&there, 0..all);
    let by_faults = info(&mut m);
    assert!(by_faults.borrowed > at_first.borrowed, "{by_faults:?}");
    assert_eq!(by_faults.reserved, at_first.reserved);
    say!(
        p,
        "run {run} has {all} pages, {} of them borrowed by faults",
        by_faults.borrowed
    );

    let lent = match m.pages(call, by()) {
        Ok(n) => n,
        Err(e) => panic!("{call} pages: {e:?}"),
    };
    assert!(lent >= call, "{lent} pages of {call}");
    let by_call = info(&mut m);
    let grown = by_call.borrowed - by_faults.borrowed;
    assert_eq!(grown, lent.into(), "{by_faults:?}, and then {by_call:?}");
    assert_eq!(by_call.free, by_faults.free + grown);
    say!(p, "run {run} borrowed {lent} pages by a call");

    let r = m.pages(p.number("LIMIT") as u32, by());
    let why = NoMemory::AtLimit { up: 0 };
    assert_eq!(r, Err(Short { lent: 0, why }));

    // The node's pressure, to read alone.
    let pressure = match m.pressure(by()) {
        Ok(s) => s,
        Err(e) => panic!("pressure: {e:?}"),
    };
    assert!(
        p.caller.kernel.count(pressure).is_some(),
        "it can't be read"
    );
    let pressure = Eventcount::from(Slot(pressure.address));
    assert!(eventcount::Calls::advance(&pressure).is_err());
    // What a pager of this job's memory would get.
    match m.registration(by()) {
        Ok(s) => p.caller.space.discard(&p.caller.kernel, s),
        Err(e) => panic!("registration: {e:?}"),
    }
    p.ready();
    stay()
}
