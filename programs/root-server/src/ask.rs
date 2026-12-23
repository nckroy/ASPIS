// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The calls of `aspis.lifecycle`, which a server offers the root server: B
//! asks whether it still answers (C73; ADR 0082, rule 7), and W, in a
//! shutdown, whether it finishes ([`crate::shutdown`]; C72; ADR 0081, rule
//! 4). They never ask at the same time, since B is suspended by then.
//!
//! **The question goes before everything that a client sent.** An endpoint's
//! callers wait by priority, so whoever asks does it at the highest priority
//! that the server serves at, and goes back to its own when the call is over
//! ([`call`]). B's own is below nearly every client's: at that, one client
//! that calls without a pause would keep the question waiting, and a server
//! that works would be ended.
//!
//! **A call takes no longer than its deadline,** whatever the server does. A
//! passive server runs on the asker's scheduling context, which the kernel
//! takes back then. If the server's run ends meanwhile, B waits on: that
//! takes 1 s at the most. An answer brings nothing: a capability that comes
//! with one is deleted, unread.

#[cfg(aspis_test_build)]
use core::sync::atomic::{AtomicU8, Ordering::Relaxed};

use aspis_boot::badge::Run;
use aspis_boot::cells::Offers;
use aspis_boot::check::{BOOT_PRIORITY, LIFECYCLE_OFFER};
use aspis_boot::manifest::types::{Entry, Manifest};
use aspis_boot::plan::Outcome;
use aspis_call::limits::Timing;
use aspis_interfaces::aspis::lifecycle::v1 as lifecycle;
use aspis_rt::interfaces::thread::v1 as thread;
use aspis_rt::kernel::Thread;
use aspis_rt::slots::CSlot;
use aspis_rt::{id, time};
use aspis_session::{Caller, Rt, Session, Space, Until};
use idl_rt::channel::CallOptions;
use idl_rt::error::RpcError;
use idl_rt::view::Unknown;

use crate::boot::after_ms;
use crate::cells;
use crate::entry::Starts;
use crate::threads::HIGH;

/// How to ask an entry.
#[derive(Clone, Copy, Default)]
pub struct Ask {
    /// Where among the sessions that it offers the one to ask on is.
    pub offer: Option<u8>,
    /// The priority to ask at: the highest that it serves at. So the
    /// question waits for the turn under way, and for nothing else that a
    /// client sent. A stopped client's calls stay in the queue.
    pub at: u8,
}

impl Ask {
    /// For the entry `e` of `m`.
    pub fn of(m: &Manifest<'_>, e: &Entry<'_>) -> Ask {
        let (number, interface, major) = LIFECYCLE_OFFER;
        Ask {
            offer: Offers::of(m, &e.name).place(number, &interface, major),
            // The manifest doesn't say which endpoint serves the session.
            at: e.serves.iter().map(|s| s.serves_at).max().unwrap_or(HIGH),
        }
    }
}

/// The thread that asks.
pub struct Asker<'a> {
    pub me: &'a Thread,
    pub space: &'a Space,
    /// Its own priority, which it has again after each call.
    pub own: u8,
}

/// A server's session of `aspis.lifecycle`.
pub type Client<'s> = lifecycle::Client<Session<'s, Rt>>;

/// Has `f` make one call on `session`, at the priority `at` and with the count
/// `deadline`.
#[inline(never)]
pub fn call<R>(
    by: &Asker<'_>,
    session: CSlot,
    at: u8,
    deadline: u64,
    f: impl FnOnce(&mut Client<'_>, &CallOptions) -> R,
) -> R {
    let (Some(kernel), Ok(hz)) = (Rt::new(), time::frequency()) else {
        panic!("a thread that asks has no IPC buffer, or no clock");
    };
    let caller = Caller {
        kernel,
        space: by.space,
        prefix: id::request_prefix,
        timing: Timing::at(hz),
    };
    let mut channel: Session<'_, Rt> = Session::borrowed(&caller, session, lifecycle::MINOR);
    // Neither method gives anything. A capability that comes all the same is
    // the server's choice, and must cost no time.
    channel.take_nothing();
    let mut server = lifecycle::Client { channel };
    let opts = CallOptions::new(Until::At(deadline).deadline());
    called_at(by.me, at, by.own, || f(&mut server, &opts))
}

/// Has `me` make one `call` at the priority `at`, and takes it back to its
/// `own` afterwards, whatever came of the call. The kernel queues a caller by
/// the priority that it has when it calls.
///
/// **The root server's threads change their priority here alone:** for these
/// questions, and for what B asks a manager about its grants
/// ([`crate::grants`]).
pub fn called_at<R>(me: &Thread, at: u8, own: u8, call: impl FnOnce() -> R) -> R {
    go_to(me, at);
    let answer = call();
    go_to(me, own);
    answer
}

/// Goes on at this priority.
fn go_to(me: &Thread, priority: u8) {
    match thread::Calls::set_priority(me, me.slot(), priority) {
        #[cfg(aspis_test_build)]
        Ok(_) => AT.store(priority, Relaxed),
        #[cfg(not(aspis_test_build))]
        Ok(_) => {}
        Err(e) => log!(ERROR, "can't go to priority {priority}: {e:?}"),
    }
}

/// The priority that the last call left its thread at.
#[cfg(aspis_test_build)]
static AT: AtomicU8 = AtomicU8::new(BOOT_PRIORITY);

/// B, before each of its steps: it is at its own priority. The kernel tells
/// nobody a thread's priority, so this goes by what was set last. No boot of
/// the boot test may show its line.
#[cfg(aspis_test_build)]
pub fn check_own() {
    let at = AT.swap(BOOT_PRIORITY, Relaxed);
    if at != BOOT_PRIORITY {
        log!(ERROR, "the boot thread was left at the priority {at}");
    }
}

/// B: asks the run whether it still takes calls.
#[inline(never)]
pub fn alive(on: &Starts<'_>, run: Run, within_ms: u64) -> Outcome {
    let ask = Ask::of(on.m, &on.entry(run.entry));
    let row = cells::TABLE.row(run.entry);
    let offer = ask.offer.filter(|&n| {
        // It ended since the plan looked.
        row.and_then(|r| r.answers(n)) == Some(run.run)
    });
    let Some(offer) = offer else {
        return Outcome::Failed(0);
    };
    let by = Asker {
        me: &on.me,
        space: &on.slots.own,
        own: BOOT_PRIORITY,
    };
    let session = on.slots.rows.offer(run.entry, offer.into());
    call(&by, session, ask.at, after_ms(within_ms), |server, opts| {
        let unknown_ = Unknown::default();
        match server.alive(opts, lifecycle::methods::alive::Request { unknown_ }) {
            Ok(_) => Outcome::Done,
            Err(e) => match e.rpc() {
                Some(RpcError::DeadlinePassed(_)) => Outcome::NoAnswer,
                e => Outcome::Failed(e.map_or(0, |e| e.code().into())),
            },
        }
    })
}
