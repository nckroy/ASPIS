// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client of the entropy service (`aspis.entropy/1`), for the behaviors
//! `sources`, `draws` and `load` (C21), and for `uses`.
//!
//! A budget that ends in a request ends the call, and the runtime sends it
//! again three times. A machine that is slow may need more, so each request
//! here goes on until its deadline ([`again`]).

use core::fmt;

use aspis_crypto::hash::Sha512;
use aspis_interfaces::aspis::entropy::v1 as entropy;
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::window::Shared;
use aspis_session::{Binder, Kernel, NotBound, Rt, Session, Until, Want};
use idl_rt::channel::{CallOptions, WithCaps};
use idl_rt::error::{CallError, ErrorKind, Outcome, RpcError};
use idl_rt::kernel::Slot;
use idl_rt::view::{Str, Unknown};

use crate::{Process, limit, opts};

use entropy::errors::Error;
use entropy::methods as m;
pub use entropy::types::{SourceKind, SourceState, Waits};

/// Why the service gave nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    NotYet(Waits),
    BadLength { largest: u32 },
}

/// The options to send a request again, whose budget ended once too often for
/// the runtime. Its deadline stays, so this has an end. Any other error fails
/// the test.
pub fn again<E: fmt::Debug>(e: &CallError<'_, E>) -> CallOptions {
    match (&e.kind, e.sent) {
        (ErrorKind::Rpc(RpcError::Indeterminate(_)), Some(sent)) => CallOptions::again(sent),
        _ => panic!("the entropy service: {e:?}"),
    }
}

fn no(e: &CallError<'_, Error<'_>>) -> Result<CallOptions, No> {
    match e.app() {
        Some(Error::NotYet(d)) => Err(No::NotYet(d.waits_for)),
        Some(Error::BadLength(d)) => Err(No::BadLength { largest: d.largest }),
        _ => Ok(again(e)),
    }
}

/// Binds to `interface` with the grant `name`, for all that the grant allows:
/// `groups` are its own, if it names any.
pub fn bound<'p>(
    p: &Process<'p, '_>,
    name: &str,
    interface: &'static idl_rt::meta::InterfaceMeta,
    groups: Option<&[Str<'_>]>,
) -> Session<'p, Rt> {
    let mut b = Binder::new(p.caller, p.named(name));
    let until = limit();
    let want = Want {
        groups,
        ..Want::all(interface, p.name)
    };
    loop {
        match b.bind(&want, until) {
            Ok(s) => return s,
            // A session that nobody got ends with the grant.
            Err(NotBound::Call(e))
                if matches!(e.kind, ErrorKind::Rpc(RpcError::Indeterminate(_))) => {}
            Err(e) => panic!("no session with {name}: {e:?}"),
        }
    }
}

/// How one source is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub state: SourceState,
    pub alarms: u32,
    pub credit: u32,
}

/// How the service is.
#[derive(Clone, Copy, Debug)]
pub struct Status {
    pub open: bool,
    pub waits_for: Option<Waits>,
    pub credit: u32,
    pub physical: u32,
    pub generation: u64,
    pub resumes: u32,
    pub new_machines: u32,
    pub detects_new_machine: bool,
    /// By `source_kind`'s numbers.
    sources: [Option<Source>; 7],
}

impl Status {
    pub fn source(&self, kind: SourceKind) -> Source {
        match self.sources.get(usize::from(kind.0)).copied().flatten() {
            Some(s) => s,
            None => panic!("the status says nothing of {kind:?}"),
        }
    }
}

/// The eventcounts and the page that the service gave.
pub struct Points {
    pub gate: CSlot,
    pub physical: CSlot,
    pub reseeded: CSlot,
    pub restore: CSlot,
    page: Shared,
}

impl Points {
    /// The generation, read from the page and not from the service.
    pub fn generation(&self) -> u64 {
        let mut word = [0; 8];
        assert!(self.page.read(0, &mut word), "the page is too short");
        u64::from_ne_bytes(word)
    }

    fn of(&self, w: Waits) -> CSlot {
        match w {
            Waits::GATE => self.gate,
            Waits::PHYSICAL => self.physical,
            Waits::RESEED => self.reseeded,
            _ => panic!("a refusal that waits for {w:?}"),
        }
    }
}

pub struct Client<'p> {
    client: entropy::Client<Session<'p, Rt>>,
    pub kernel: Rt,
    pub points: Points,
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

impl<'p> Client<'p> {
    pub fn new(p: &mut Process<'p, '_>) -> Client<'p> {
        let groups = ["draw".into(), "keys".into()];
        let channel = bound(p, "entropy", &entropy::META, Some(&groups));
        let mut client = entropy::Client { channel };
        let mut o = opts();
        let (gate, physical, reseeded) = loop {
            let unknown_ = unknown();
            o = match client.wait_points(&o, m::wait_points::Request { unknown_ }) {
                Ok(WithCaps { reply, mut caps }) => {
                    let mut take = |c| match caps.take(c) {
                        Some(s) => s,
                        None => panic!("a wait point is missing"),
                    };
                    break (take(reply.gate), take(reply.physical), take(reply.reseeded));
                }
                Err(e) => again(&e),
            };
        };
        let mut o = opts();
        let (restore, generation) = loop {
            let unknown_ = unknown();
            o = match client.watch_points(&o, m::watch_points::Request { unknown_ }) {
                Ok(WithCaps { reply, mut caps }) => {
                    let mut take = |c| match caps.take(c) {
                        Some(s) => s,
                        None => panic!("a watch point is missing"),
                    };
                    break (take(reply.restore), take(reply.generation));
                }
                Err(e) => again(&e),
            };
        };
        let object = Memory::from(Slot(generation.address));
        let page = match Shared::map_in(p.addresses(1), object, 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("can't map the generation's page: {e:?}"),
        };
        Client {
            client,
            kernel: p.caller.kernel,
            points: Points {
                gate,
                physical,
                reseeded,
                restore,
                page,
            },
        }
    }

    /// Asks for `length` octets, which is `out`'s or one that is refused.
    pub fn generate(&mut self, length: u32, out: &mut [u8]) -> Result<(), No> {
        let mut o = opts();
        loop {
            let unknown_ = unknown();
            o = match self
                .client
                .generate(&o, m::generate::Request { length, unknown_ })
            {
                Ok(r) => {
                    out.copy_from_slice(&r.octets);
                    return Ok(());
                }
                Err(e) => no(&e)?,
            };
        }
    }

    /// Asks once, with an answer by the count `by` or none, and says what
    /// became of a request that isn't answered: whether the service had it.
    /// One that it gets too late to begin it refuses as `overloaded`
    /// (`idl_rt::channel::Refusal::Late`). Of the octets it gives the first
    /// eight.
    pub fn generate_by(&mut self, length: u32, by: u64) -> Result<u64, Outcome> {
        let unknown_ = unknown();
        let request = m::generate::Request { length, unknown_ };
        let o = CallOptions::new(Until::At(by).deadline());
        match self.client.generate(&o, request) {
            Ok(r) => match r.octets.first_chunk() {
                Some(w) => Ok(u64::from_le_bytes(*w)),
                None => panic!("an answer of {} octets", r.octets.len()),
            },
            Err(CallError {
                kind:
                    ErrorKind::Rpc(
                        RpcError::DeadlinePassed(_)
                        | RpcError::Indeterminate(_)
                        | RpcError::Overloaded(_),
                    ),
                outcome,
                ..
            }) => Err(outcome),
            Err(e) => panic!("the entropy service: {e:?}"),
        }
    }

    pub fn generate_pr(&mut self, length: u32, out: &mut [u8]) -> Result<(), No> {
        let mut o = opts();
        loop {
            let unknown_ = unknown();
            let request = m::generate_pr::Request { length, unknown_ };
            o = match self.client.generate_pr(&o, request) {
                Ok(r) => {
                    out.copy_from_slice(&r.octets);
                    return Ok(());
                }
                Err(e) => no(&e)?,
            };
        }
    }

    /// A child's seed, and its generation.
    pub fn child(&mut self, seed: &mut [u8]) -> Result<u64, No> {
        let mut o = opts();
        loop {
            let unknown_ = unknown();
            let request = m::instantiate_child::Request { unknown_ };
            o = match self.client.instantiate_child(&o, request) {
                Ok(r) => {
                    seed.copy_from_slice(&r.seed);
                    return Ok(r.generation);
                }
                Err(e) => no(&e)?,
            };
        }
    }

    pub fn status(&mut self) -> Status {
        let mut o = opts();
        loop {
            let unknown_ = unknown();
            o = match self.client.status(&o, m::status::Request { unknown_ }) {
                Ok(r) => {
                    let mut sources = [None; 7];
                    for s in r.sources.iter() {
                        if let Some(to) = sources.get_mut(usize::from(s.kind.0)) {
                            *to = Some(Source {
                                state: s.state,
                                alarms: s.alarms,
                                credit: s.credit,
                            });
                        }
                    }
                    return Status {
                        open: r.open,
                        waits_for: r.waits_for,
                        credit: r.credit,
                        physical: r.physical,
                        generation: r.generation,
                        resumes: r.resumes,
                        new_machines: r.new_machines,
                        detects_new_machine: r.detects_new_machine,
                        sources,
                    };
                }
                Err(e) => match no(&e) {
                    Ok(o) => o,
                    Err(e) => panic!("status: {e:?}"),
                },
            };
        }
    }

    pub fn count(&self, of: CSlot) -> u64 {
        match self.kernel.count(of) {
            Some(n) => n,
            None => panic!("no count of an eventcount"),
        }
    }

    /// Makes a request until it is answered, as every client does: it reads
    /// the counts first, and after a refusal waits for the one that the
    /// refusal names to pass what it read. So no wakeup is lost.
    pub fn until_answered(&mut self, mut ask: impl FnMut(&mut Self) -> Result<(), No>) {
        let Until::At(by) = limit() else {
            panic!("a limit without a count");
        };
        loop {
            let all = [Waits::GATE, Waits::PHYSICAL, Waits::RESEED];
            let before = all.map(|w| self.count(self.points.of(w)));
            let waits = match ask(self) {
                Ok(()) => return,
                Err(No::NotYet(w)) => w,
                Err(e) => panic!("a request: {e:?}"),
            };
            let (_, seen) = match all.into_iter().zip(before).find(|(w, _)| *w == waits) {
                Some(f) => f,
                None => panic!("a refusal that waits for {waits:?}"),
            };
            let point = self.points.of(waits);
            if let Err(e) = self.kernel.wait_count(point, seen + 1, Some(by)) {
                panic!("the wait for {waits:?}: {e:?}");
            }
        }
    }
}

/// A digest, as the log shows it.
pub struct Digest([u8; 64]);

impl Digest {
    pub fn of(octets: &[u8]) -> Digest {
        let mut hash = Sha512::new();
        hash.update(octets);
        Digest(hash.finalize())
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .take(16)
            .try_for_each(|b| write!(f, "{b:02x}"))
    }
}
