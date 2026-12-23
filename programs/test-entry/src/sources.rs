// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the entropy service makes of its sources, and of a restore (C21; ADR
//! 0076). It has a grant with the role of a virtio random number generator,
//! one of an ordinary client, and the right to say that the machine was
//! restored.
//!
//! - On a processor with RNDRRS that register alone opens the gate
//!   ([`register`]).
//! - On one without it nothing does. For 3 s the service refuses everybody
//!   ([`refused`]). Then this entry is the one source that earns anything, so
//!   each step is certain: bad samples, good ones, the gate, a restore, and
//!   the third alarm ([`played`]).
//! - With the seed hook (`hook` in the environment) it does nothing: `draws`
//!   does it all.

use aspis_interfaces::aspis::entropy::source::v1 as source;
use aspis_rt::interfaces::sched_context::v1 as sched_context;
use aspis_rt::kernel::SchedContext;
use aspis_rt::rndrrs::Rndrrs;
use aspis_rt::slots::CSlot;
use aspis_rt::time;
use aspis_session::{Binder, Kernel, NotBound, Rt, Session, Until, Want};
use idl_rt::channel::{CallOptions, WithCaps};
use idl_rt::error::{ErrorKind, RpcError};
use idl_rt::kernel::Slot;
use idl_rt::view::{Bytes, Unknown};

use crate::randomness::{Client, No, SourceKind, SourceState, Waits, again, bound};
use crate::{Process, limit, opts, sleep_ms, stay};

use source::errors::Error;
use source::methods::{demand, submit};

/// The octets of a full submission.
const FULL: usize = source::consts::MAX_SAMPLES as usize;

/// How long the service must refuse everybody, and how often it is asked.
const CLOSED_MS: u64 = 3_000;
const EVERY_MS: u64 = 100;

/// The short submissions, one after another on one session.
const SHORT: u32 = 100;
/// How often the client tries to have its budget end in a submission. With
/// [`SHORT`] ones before, that many leave the start-up test unfinished.
const TRIES: u32 = 20;
const _: () = assert!(8 * (SHORT + TRIES) < aspis_entropy::limits::START_UP);
/// The entry's budget, in the table, and how much of it is left at such a
/// submission: less than one takes.
const BUDGET_US: u64 = 10_000;
const LEFT_US: u64 = 50;
/// The time limit of a submission, which a driver's has too. The service
/// keeps the answer to one that was cut for a second longer.
const SUBMIT_NS: u64 = 2_000_000_000;

/// What came of a submission.
#[derive(Debug, PartialEq, Eq)]
enum Got {
    More,
    Enough,
    NotWanted,
    Stopped,
}

/// The source that this entry plays.
struct Played<'p> {
    client: source::Client<Session<'p, Rt>>,
    /// The octets that a good device gives: the state of a SplitMix64.
    state: u64,
}

impl Played<'_> {
    fn submit(&mut self, samples: &[u8]) -> Got {
        let mut o = match time::Deadline::after(SUBMIT_NS) {
            Ok(d) => CallOptions::new(Until::At(d.counts()).deadline()),
            Err(e) => panic!("no clock: {e:?}"),
        };
        loop {
            let request = submit::Request {
                samples: Bytes::Borrowed(samples),
                unknown_: Unknown::default(),
            };
            o = match self.client.submit(&o, request) {
                Ok(r) if r.more => return Got::More,
                Ok(_) => return Got::Enough,
                Err(e) => match e.app() {
                    Some(Error::NotWanted(_)) => return Got::NotWanted,
                    Some(Error::Stopped(_)) => return Got::Stopped,
                    _ => again(&e),
                },
            };
        }
    }

    /// No two words of what it gives are alike.
    fn good<const N: usize>(&mut self) -> [u8; N] {
        let mut octets = [0; N];
        for to in octets.chunks_mut(8) {
            self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            to.copy_from_slice(&(z ^ (z >> 31)).to_be_bytes()[..to.len()]);
        }
        octets
    }

    fn submit_good(&mut self) -> Got {
        let samples = self.good::<FULL>();
        self.submit(&samples)
    }

    /// The eventcount that says that the service wants samples.
    fn demand(&mut self) -> CSlot {
        let mut o = opts();
        loop {
            let unknown_ = Unknown::default();
            o = match self.client.demand(&o, demand::Request { unknown_ }) {
                Ok(WithCaps { reply, mut caps }) => match caps.take(reply.wanted) {
                    Some(s) => return s,
                    None => panic!("no demand"),
                },
                Err(e) => again(&e),
            };
        }
    }
}

fn now() -> u64 {
    match time::now() {
        Ok(n) => n,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

/// Whether the thread's budget ended since this was last asked: the kernel
/// counts its use only then.
fn ended(p: &Process<'_, '_>) -> bool {
    let own = SchedContext::from(Slot(p.start.block.self_.main_sc));
    match sched_context::Calls::consumed(&own) {
        Ok(n) => n > 0,
        Err(e) => panic!("the context's use: {e:?}"),
    }
}

/// Works until a new budget has begun, and most of that is used.
fn nearly_use_up(p: &Process<'_, '_>) {
    while !ended(p) {}
    let until = now() + (BUDGET_US - LEFT_US) * p.caller.timing.hz / 1_000_000;
    while now() < until {}
}

/// Without a source, everybody is refused, and by the rule that is wrong
/// first: a bad length, and then the gate.
fn refused(p: &Process<'_, '_>, c: &mut Client<'_>) {
    let mut octets = [0; 48];
    let (bad, gate) = (No::BadLength { largest: 512 }, No::NotYet(Waits::GATE));
    for _ in 0..CLOSED_MS / EVERY_MS {
        for length in [0, 513, u32::MAX] {
            assert_eq!(c.generate(length, &mut octets), Err(bad));
            assert_eq!(c.generate_pr(length, &mut octets), Err(bad));
        }
        assert_eq!(c.generate(48, &mut octets), Err(gate));
        assert_eq!(c.generate_pr(48, &mut octets), Err(gate));
        assert_eq!(c.child(&mut octets), Err(gate));
        sleep_ms(EVERY_MS);
    }
    let s = c.status();
    assert!(!s.open && s.waits_for == Some(Waits::GATE), "{s:?}");
    assert_eq!((s.credit, s.physical, s.generation), (0, 0, 0), "{s:?}");
    assert_eq!(c.points.generation(), 0);
    let absent = [SourceKind::VIRTIO_RNG, SourceKind::RNDRRS];
    assert!(
        absent
            .into_iter()
            .all(|k| s.source(k).state == SourceState::ABSENT)
    );
    say!(p, "the gate stayed closed for {CLOSED_MS} ms");
}

/// Plays a source, from bad to good and back.
fn played(p: &Process<'_, '_>, c: &mut Client<'_>, restore: CSlot) {
    let channel = bound(p, "source", &source::META, None);
    let mut s = Played {
        client: source::Client { channel },
        state: now(),
    };
    let wanted = s.demand();
    let is = |c: &mut Client<'_>| c.status().source(SourceKind::VIRTIO_RNG);

    // Bad samples: a device that is stuck, and one that repeats itself.
    assert_eq!(s.submit(&[0xa5; FULL]), Got::More);
    let v = is(c);
    assert_eq!((v.state, v.alarms, v.credit), (SourceState::STARTING, 1, 0));
    let twice = s.good::<FULL>();
    assert_eq!(s.submit(&twice), Got::More);
    assert_eq!(is(c).alarms, 1);
    assert_eq!(s.submit(&twice), Got::More);
    let v = is(c);
    assert_eq!((v.state, v.alarms, v.credit), (SourceState::STARTING, 2, 0));
    say!(p, "two alarms, and no credit");

    // Good ones, 8 octets each, on one session: none is refused because the
    // service keeps too many answers.
    for n in 0..SHORT {
        let eight = s.good::<8>();
        assert_eq!(s.submit(&eight), Got::More, "submission {n}");
    }
    // One that is cut: the client's budget ends in it. The runtime sends it
    // again, and it is taken once: the same samples twice would be an alarm.
    ended(p);
    let cut = (0..TRIES).any(|_| {
        nearly_use_up(p);
        ended(p);
        let eight = s.good::<8>();
        assert_eq!(s.submit(&eight), Got::More);
        ended(p)
    });
    assert!(cut, "no budget ended in a submission");
    let v = is(c);
    assert_eq!((v.state, v.alarms, v.credit), (SourceState::STARTING, 2, 0));
    say!(
        p,
        "{SHORT} short submissions, and one cut and repeated: no alarm"
    );

    // Between 800 and 960 of the start-up test's 1,024 octets are done. The next submission
    // ends it, and earns nothing. The one after it opens the gate.
    assert_eq!(s.submit_good(), Got::More);
    let v = is(c);
    assert_eq!((v.state, v.credit), (SourceState::HEALTHY, 0));
    assert_eq!((c.count(c.points.gate), c.points.generation()), (0, 0));
    let mut octets = [0; 48];
    let gate = Err(No::NotYet(Waits::GATE));
    assert_eq!(c.generate(48, &mut octets), gate);
    assert_eq!(s.submit_good(), Got::Enough);
    assert_eq!((c.count(c.points.gate), c.points.generation()), (1, 1));
    assert_eq!(c.generate(48, &mut octets), Ok(()));
    let status = c.status();
    assert!(status.open && status.waits_for.is_none(), "{status:?}");
    say!(p, "the gate opened at the submission that it should");
    assert_eq!(s.submit_good(), Got::NotWanted, "nothing is wanted now");

    // A restore. The service sees it in the next request, whosever it is.
    let resumes = restored(p, c, restore, 1);
    let status = c.status();
    assert_eq!(status.waits_for, Some(Waits::RESEED), "{status:?}");
    assert_eq!((status.resumes, status.new_machines), (resumes, 0));
    assert!(!status.detects_new_machine);
    // The source is at its start-up test again: what a device gave before
    // the restore earns nothing.
    let before = c.count(c.points.reseeded);
    for _ in 0..2 {
        assert_eq!(s.submit_good(), Got::More);
        assert_eq!(c.generate(48, &mut octets), Err(No::NotYet(Waits::RESEED)));
    }
    let paused = c.points.generation();
    assert_eq!(s.submit_good(), Got::Enough);
    assert_eq!(c.count(c.points.reseeded), before + 1);
    assert_eq!(c.points.generation(), paused + 1);
    assert_eq!(c.generate(48, &mut octets), Ok(()));
    say!(p, "the output is back after the restore");

    // The third alarm, which is the last. The service has to want samples to
    // look at them: a request for physical entropy makes it.
    let seen = c.count(wanted);
    let physical = Err(No::NotYet(Waits::PHYSICAL));
    assert_eq!(c.generate_pr(48, &mut octets), physical);
    assert_eq!(c.status().waits_for, Some(Waits::PHYSICAL));
    assert_eq!(c.count(wanted), seen + 1);
    assert_eq!(s.submit(&[0x5a; FULL]), Got::Enough);
    let v = is(c);
    assert_eq!((v.state, v.alarms, v.credit), (SourceState::STOPPED, 3, 0));
    assert_eq!(s.submit_good(), Got::Stopped);
    // Nobody else has to do without.
    assert_eq!(c.generate(48, &mut octets), Ok(()));
    say!(p, "stopped at the third alarm");
}

/// Says that the machine was restored, and sees that the service gives
/// nothing from then on, and that the page says so to those who don't ask.
/// `by` is the count that it makes.
fn restored(p: &Process<'_, '_>, c: &mut Client<'_>, restore: CSlot, by: u64) -> u32 {
    // The client's own copy is to read.
    assert!(!c.kernel.advance(c.points.restore), "a client may write");
    let before = c.points.generation();
    assert!(c.kernel.advance(restore), "no restore");
    assert_eq!(c.count(c.points.restore), by);
    let mut octets = [0; 48];
    let reseed = Err(No::NotYet(Waits::RESEED));
    assert_eq!(c.generate(48, &mut octets), reseed);
    let after = c.points.generation();
    assert_ne!(after, before, "a restore left the generation alone");
    say!(
        p,
        "a restore: no output, and the generation changed at once"
    );
    u32::try_from(by).unwrap_or(0)
}

/// The register RNDRRS opens the gate, alone.
fn register(p: &Process<'_, '_>, c: &mut Client<'_>, restore: CSlot) {
    let mut octets = [0; 48];
    c.until_answered(|c| c.generate(48, &mut octets));
    let s = c.status();
    assert!(s.open && s.generation > 0, "{s:?}");
    let r = s.source(SourceKind::RNDRRS);
    assert_eq!((r.state, r.alarms), (SourceState::HEALTHY, 0));
    for other in [
        SourceKind::VIRTIO_RNG,
        SourceKind::PERSISTED_SEED,
        SourceKind::OPERATOR,
    ] {
        assert_eq!(s.source(other).state, SourceState::ABSENT, "{other:?}");
    }
    assert_eq!(s.source(SourceKind::JITTER).credit, 0);
    say!(p, "RNDRRS alone opened the gate");
    // It is read when it is wanted, and not before.
    c.until_answered(|c| c.generate_pr(48, &mut octets));
    say!(p, "RNDRRS gave physical entropy");
    // It ends the pause after a restore by itself. That may be before the
    // first look at the page, so here only the end is certain.
    let (gen0, reseeded) = (c.points.generation(), c.count(c.points.reseeded));
    assert!(c.kernel.advance(restore), "no restore");
    c.until_answered(|c| c.generate(48, &mut octets));
    assert_eq!(c.count(c.points.reseeded), reseeded + 1);
    assert!(c.points.generation() > gen0 + 1);
    let s = c.status();
    assert_eq!((s.resumes, s.new_machines), (1, 0));
    say!(p, "the output is back after the restore");
}

/// A grant whose role isn't a source's gets no session of the source
/// interface.
fn unfit(p: &Process<'_, '_>) {
    let mut b = Binder::new(p.caller, p.named("unfit"));
    let until = limit();
    loop {
        match b.bind(&Want::all(&source::META, p.name), until) {
            Err(NotBound::Call(e)) => match e.kind {
                ErrorKind::Rpc(RpcError::BindRefused(_)) => return,
                ErrorKind::Rpc(RpcError::Indeterminate(_)) => {}
                _ => panic!("the bind of a role that is no source's: {e:?}"),
            },
            Err(e) => panic!("the bind of a role that is no source's: {e:?}"),
            Ok(_) => panic!("a role that is no source's was let in"),
        }
    }
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    if p.text("hook").is_empty() {
        let mut c = Client::new(p);
        unfit(p);
        let restore = p.named("restore");
        if Rndrrs::of(p.start).is_some() {
            register(p, &mut c, restore);
        } else {
            refused(p, &mut c);
            played(p, &mut c, restore);
        }
    }
    p.ready();
    stay()
}
