// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The worker: the passive thread that owns all state and serves (ADR 0051,
//! rule 3).
//!
//! It runs on its callers' time. For its start it has the guardian's spare
//! context, 1 ms at a time, and before it says that it has started it makes
//! each of its requests once ([`warm_up`]): the first run of a process's code
//! takes a hundred times as long as the next (R48), since nothing of it is
//! mapped yet. No client should pay for that.

use aspis_call::MAX_INLINE;
use aspis_call::grants::Groups;
use aspis_call::limits::{Bound, Limits, Table, Timing};
use aspis_call::server::Issue;
use aspis_call::session::Object;
use aspis_driver::{Log, now_ms, say};
use aspis_entropy::limits::{OUTPUT, SUBMISSION};
use aspis_entropy::{Entropy, Kind};
use aspis_rt::handoff::Handoff;
use aspis_rt::id;
use aspis_rt::slots::{CSlot, Slots};
use aspis_rt::window::Rw;
use aspis_session::server::RUNTIME_SLOTS;
use aspis_session::{Caller, Kernel, Parts, Passive, Rt, Server, Space};
use zeroize::Zeroize;

use crate::outside::{Points, Signals};
use crate::service::{Binds, LIFECYCLE, Randomness, SERVED, SOURCE, own};

/// Clients: as many grants as the root server may mint of one endpoint
/// (`crates/boot`, rule 14).
const GRANTS: usize = 16;
/// One for each, the server's own, the sampler's, and the root server's, which
/// asks whether the service still takes calls.
const ACCOUNTS: usize = GRANTS + 3;
/// The most sessions that one client has at once: storage has one of each
/// interface, and a client that lost its answer may bind again before its old
/// session is gone.
const SESSIONS: usize = 3;
const BADGES: usize = ACCOUNTS * SESSIONS;
/// Answers kept for a repeat: only `submit`'s, a bind's and those to the root
/// server's minter are. Each goes as soon as it has arrived. One whose caller
/// was cut stays for the call's deadline and a second more, so a source with
/// short answers and a small budget may need several at once. Each takes
/// 1,250 octets, and the stack holds the tables six times over at the start.
const CELLS: usize = 36;
/// The most of them that one client has.
const CELLS_EACH: u8 = 10;
const MARKS: usize = ACCOUNTS;

/// The slots of the worker's own: what [`LIMITS`] asks for, and a few to
/// spare. A process has 128 to give out, for all of its threads.
pub const SLOTS: u64 = 66;

const LIMITS: Limits = Limits {
    slots: 64,
    runtime_slots: RUNTIME_SLOTS,
    grants: GRANTS as u8,
    issued: 2,
    badges: Bound {
        floor: 2,
        max: SESSIONS as u8,
    },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: CELLS as u16,
        floor: 1,
        max: CELLS_EACH,
    },
    marks: Table {
        total: MARKS as u16,
        floor: 1,
        max: 1,
    },
    badges_per_session: SESSIONS as u8,
    cells_per_badge: CELLS_EACH,
    marks_per_badge: 1,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The tables that [`LIMITS`] needs.
type Tables<'s> = Passive<'s, Rt, Binds, GRANTS, ACCOUNTS, BADGES, 0, CELLS, MARKS>;

/// What the worker starts with.
pub struct Work {
    pub endpoint: CSlot,
    pub reply: CSlot,
    /// The guardian's endpoint, to say that it has started.
    pub started: CSlot,
    pub slots: Slots,
    pub timing: Timing,
    /// The root server reads the message of the main thread's panic alone, so
    /// the worker says here why it stops.
    pub log: Log,
    pub run: u16,
    pub points: Points,
    /// The same, to give to clients.
    pub to_read: Points,
    /// The generation's page.
    pub page: Rw,
    /// The firmware's seed, which the worker clears.
    pub seed: Option<&'static mut [u8]>,
    #[cfg(feature = "hook")]
    pub hook: Option<crate::seed::Hook>,
    /// Empty slots of the main thread's, for what the worker makes.
    pub made: Made,
}

/// The sessions that the worker makes.
#[derive(Clone, Copy)]
pub struct Made {
    /// The grant minter, for the root server.
    pub minter: CSlot,
    /// The sampler's.
    pub rndrrs: CSlot,
    pub jitter: CSlot,
    /// Of `aspis.lifecycle`, for the root server.
    pub lifecycle: CSlot,
}

pub static WORK: Handoff<Work> = Handoff::new();

pub extern "C" fn worker(_: u64) -> ! {
    let Some(mut w) = WORK.take() else {
        panic!("the worker was given nothing");
    };
    let Some(kernel) = Rt::new() else {
        panic!("the worker can't make calls");
    };
    warm_up(kernel);
    let space = Space::new(&mut w.slots);
    let caller = Caller {
        kernel,
        space: &space,
        prefix: id::request_prefix,
        timing: w.timing,
    };
    let parts = Parts {
        endpoint: w.endpoint,
        reply: w.reply,
        limits: LIMITS,
        epoch: w.run,
        served: &SERVED,
        long: None,
    };
    let mut server: Tables<'_> = match Server::start_passive(parts, &caller, Binds::NEW, w.started)
    {
        Ok(s) => s,
        Err(e) => {
            say!(w.log, "the server doesn't start: {e:?}");
            panic!("the server doesn't start");
        }
    };
    give(&mut server, &caller, w.made);

    let mut out = Signals {
        kernel,
        to: Some((w.points, w.page)),
    };
    let entropy = {
        #[cfg(feature = "hook")]
        let hooked = w.hook.map(|h| Entropy::with_hook(h.seed(), &mut out));
        #[cfg(not(feature = "hook"))]
        let hooked: Option<Option<Entropy>> = None;
        match hooked {
            None => Entropy::new(w.seed.as_deref(), &mut out),
            Some(Some(e)) => e,
            Some(None) => panic!("a bad seed for the hook"),
        }
    };
    if let Some(seed) = w.seed {
        seed.zeroize();
    }
    let mut service = Randomness::new(
        entropy,
        out,
        w.to_read,
        #[cfg(aspis_test_build)]
        w.log,
    );
    let stop = server.run(&mut service, &mut [0; MAX_INLINE]);
    say!(w.log, "the server stopped: {stop:?}");
    panic!("the server stopped")
}

/// Makes the grant minter, the sampler's sessions and the root server's, and
/// moves them where the main thread looks for them.
fn give(server: &mut Tables<'_>, caller: &Caller<'_, Rt>, to: Made) {
    let (core, port) = server.split();
    let hand = |made, to| {
        let Ok(aspis_call::session::Opened { cap, .. }) = made else {
            panic!("a session of the service's own isn't made");
        };
        if let Err(e) = caller.kernel.move_to(cap, to) {
            panic!("can't hand a session over: {e:?}");
        }
        caller.space.free(cap);
    };
    hand(core.issue_minter(port), to.minter);
    let Some(payer) = core.open_account() else {
        panic!("no account for the sampler");
    };
    for (kind, label, to) in [
        (Kind::Rndrrs, "rndrrs", to.rndrrs),
        (Kind::Jitter, "jitter", to.jitter),
    ] {
        let object: Object = own(kind);
        let issue = Issue {
            served: SOURCE,
            groups: Groups::All,
            object,
            label,
        };
        hand(core.issue(payer, issue, port), to);
    }
    let Some(payer) = core.open_account() else {
        panic!("no account for the root server");
    };
    let issue = Issue {
        served: LIFECYCLE,
        groups: Groups::All,
        object: Object::Unnamed,
        label: "root server",
    };
    hand(core.issue(payer, issue, port), to.lifecycle);
}

/// Makes each request of the logic once, on a service that is thrown away.
/// Its samples are a fixed pattern, its signals go nowhere, and none of its
/// output is used.
#[inline(never)]
fn warm_up(kernel: Rt) {
    let mut out = Signals { kernel, to: None };
    let mut e = Entropy::new(None, &mut out);
    let mut samples = [0; SUBMISSION];
    let mut word = 0u64;
    let mut octets = [0; OUTPUT];
    // Two for the start-up test, one that opens the gate, and one that
    // `generate_pr` uses.
    for _ in 0..4 {
        for to in samples.as_chunks_mut::<8>().0 {
            word = word.wrapping_add(0x9e37_79b9_7f4a_7c15);
            *to = (word ^ word >> 29)
                .wrapping_mul(0xbf58_476d_1ce4_e5b9)
                .to_le_bytes();
        }
        // A physical request that waits is what makes the last one wanted.
        let _ = e.generate_pr(0, &mut octets, now_ms(), &mut out);
        let taken = e.submit(Kind::Rndrrs, 0, &samples, now_ms(), &mut out);
        assert!(taken.is_ok(), "the warm-up's samples aren't taken");
    }
    let pr = e.generate_pr(0, &mut octets, now_ms(), &mut out);
    let plain = e.generate(0, &mut octets, now_ms(), &mut out);
    let child = e.child(0, now_ms(), &mut out);
    let done = pr.is_ok() && plain.is_ok() && child.is_ok();
    assert!(done, "the warm-up has no output");
    let _ = e.submit(Kind::Jitter, 1, &samples, now_ms(), &mut out);
    let _ = e.status(now_ms(), &mut out);
    octets.zeroize();
}
