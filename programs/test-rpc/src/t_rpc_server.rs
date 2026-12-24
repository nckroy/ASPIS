// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The manager, which the other node's client calls, and a session of which
//! this node's client gives away.

use aspis_call::authorize::Bootstrap;
use aspis_call::loans::Loan;
use aspis_driver::{Process, limit, say};
use aspis_rpc_trial::{BODY, BUFFERS, LIMITS, SERVED, Shop, Tables, all_runs};
use aspis_rt::untyped::Object;
use aspis_session::{LongParts, Parts, Rt, Turn};
use idl_rt::cap::CapArg;

use crate::{buffer, calls, copier};

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    let calls = calls(p);
    let parts = Parts {
        endpoint: p.named("trial"),
        reply: p.make(Object::Reply),
        limits: LIMITS,
        epoch: p.run,
        served: &SERVED,
        long: Some(LongParts {
            copier: copier(p),
            room: &mut [0; BODY],
            buffers: &mut [(); BUFFERS.total as usize].map(|()| buffer(p)),
            loans: &mut [Loan::Free; BUFFERS.total as usize],
            shares: BUFFERS,
        }),
    };
    let mut server: Tables<'_, Rt> = match Tables::start(parts, p.caller, Bootstrap) {
        Ok(s) => s,
        Err(e) => panic!("the server doesn't start: {e:?}"),
    };
    let (core, port) = server.split();
    core.take_remote();
    let minter = match core.issue_minter(port) {
        Ok(m) => m.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    if let Err(e) = p.manager().announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
    p.ready();
    let mut room = [0; BODY];
    let mut shop = Shop::new(p.caller.clone(), &mut room);
    let mut buf = [0; BODY + 1_024];
    let expected = all_runs(calls as u32);
    let mut was_right = false;
    loop {
        match server.turn(&mut shop, &mut buf) {
            Turn::Message | Turn::TimedOut | Turn::Advance(_) => {}
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
        let is_right = shop.seen() == expected;
        assert!(is_right || !was_right, "one ran again: {:?}", shop.seen());
        if is_right && !was_right {
            say!(p, "all is right: {:?}", shop.seen());
        }
        was_right = is_right;
    }
}
