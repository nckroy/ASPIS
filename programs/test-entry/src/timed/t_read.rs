// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One who only reads the date. It gets no session of the control interface.
//! It logs how long one call of `now` takes, with nobody else there, and
//! while `t-flood` calls as fast as it can.

use aspis_interfaces::aspis::time::control::v1 as control;
use aspis_session::{Binder, NotBound, Want};
use idl_rt::error::RpcError;

use super::{READ, Reader, now};
use crate::{Process, limit, sleep_ms, stay};

/// The calls of each part.
const CALLS: u32 = 10;
/// The time between two: a share that is used up is whole again by then.
const APART_MS: u64 = 130;
/// How long the flood has to begin.
const BEGINS_MS: u64 = 500;
/// The most that one call may take beside the flood. A laptop needs a small
/// part of it. The flood lasts for 4 s, so one whom it keeps out from the
/// first of these calls on waits for some 3 s.
const MOST_MS: u64 = 2_000;

/// How long the calls took, in microseconds.
struct Took {
    least: u64,
    middle: u64,
    most: u64,
}

fn calls(p: &Process<'_, '_>, r: &mut Reader<'_>) -> Took {
    let mut all = [0; CALLS as usize];
    for one in &mut all {
        sleep_ms(APART_MS);
        let from = now();
        if let Err(s) = r.now() {
            panic!("there is no time: {s:?}");
        }
        *one = (now() - from) * 1_000_000 / p.caller.timing.hz;
    }
    all.sort_unstable();
    let [least, .., most] = all;
    Took {
        least,
        middle: all[all.len() / 2],
        most,
    }
}

/// Neither `submit` nor `confirm` is for it.
fn refused(p: &Process<'_, '_>) {
    let until = limit();
    for group in ["source", "confirm", "network"] {
        let groups = [group.into()];
        let want = Want {
            groups: Some(&groups),
            ..Want::all(&control::META, p.name)
        };
        let mut b = Binder::new(p.caller, p.named(READ));
        loop {
            match b.bind(&want, until) {
                Err(NotBound::Call(e)) => match e.rpc() {
                    Some(RpcError::NoSuchObject(_)) => break,
                    Some(RpcError::Indeterminate(_)) => {}
                    _ => panic!("the bind for {group}: {e:?}"),
                },
                Err(e) => panic!("the bind for {group}: {e:?}"),
                Ok(_) => panic!("a reader was let in to {group}"),
            }
        }
    }
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    refused(p);
    say!(p, "a reader may confirm nothing");
    let mut r = Reader::new(p);
    let t = calls(p, &mut r);
    say!(
        p,
        "alone, {CALLS} calls of now took {} to {} us, half of them under {}",
        t.least,
        t.most,
        t.middle
    );
    // The flood begins.
    p.ready();
    sleep_ms(BEGINS_MS);
    let t = calls(p, &mut r);
    say!(
        p,
        "beside the flood, {CALLS} calls of now took {} to {} us, half of them under {}",
        t.least,
        t.most,
        t.middle
    );
    assert!(t.most < MOST_MS * 1_000, "the flood keeps others out");
    say!(p, "the flood keeps nobody from the date");
    stay()
}
