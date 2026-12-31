// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The two interfaces, each method as one call of `aspis_entropy::Entropy`, and
//! `aspis.lifecycle`, for the root server alone.
//!
//! **Who asks.** The logic has to know what kind of source a session is,
//! which of its sessions a submission comes on, and in a test build the
//! number of the grant. A session says none of that by itself. So [`Binds`],
//! which decides each bind, gives the session a number of its own as its
//! object, with the grant's in it ([`Asker`]).
//!
//! **In a shutdown** the root server's `stop` clears every secret of the
//! logic and of this server, and there is no output after it (ADR 0081, rule
//! 4.8). The interfaces say what clients and sources hear then. The kernel
//! clears the rest of the process's memory when its job ends. A test build
//! then says how often its guardian had to finish a request, for the boot
//! test's load (`programs/test-entry/src/load.rs`).

use core::sync::atomic::{AtomicBool, Ordering};

use aspis_call::authorize::{Authorizer, Bootstrap, Decision, Denied, Objects};
use aspis_call::grants::Grant;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_call::session::{Object, Session};
#[cfg(aspis_test_build)]
use aspis_driver::Log;
use aspis_driver::server::{Itself, LIFECYCLE as LIFECYCLE_SERVED};
use aspis_driver::{no_streams, now_ms};
use aspis_entropy::limits::OUTPUT;
use aspis_entropy::source::ROWS;
use aspis_entropy::{Entropy, Kind, Refusal, Refused, SourceStatus, State};
use aspis_interfaces::aspis::bind::v1::methods::bind;
use aspis_interfaces::aspis::entropy::{source::v1 as source, v1 as entropy};
use aspis_interfaces::aspis::lifecycle::v1 as lifecycle;
use aspis_rt::slots::CSlot;
use idl_rt::cap::CapArg;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::error::RpcError;
use idl_rt::rpc::v1::errors::detail::BindRefused;
use idl_rt::view::{Bytes, Seq, Unknown};
use zeroize::Zeroize;

use crate::outside::{Points, Signals};

use entropy::errors::Error;
use entropy::methods as m;
use entropy::types::{Source, SourceKind, SourceState, Waits};
use source::errors::Error as SourceError;
use source::methods as s;

/// What the service serves, and the places in it.
pub static SERVED: [Served; 3] = [
    Served {
        meta: &entropy::META,
        highest_minor: entropy::MINOR,
    },
    Served {
        meta: &source::META,
        highest_minor: source::MINOR,
    },
    LIFECYCLE_SERVED,
];
pub const SOURCE: u8 = 1;
/// What the root server asks: whether the service still takes calls (ADR 0082,
/// rule 7), and in a shutdown to stop. No grant may give it (`crates/boot`, rule 23).
pub const LIFECYCLE: u8 = 2;

/// Whether the root server stopped the service. The sampler reads it: what its
/// sources hear then says nothing of their tests.
static ENDING: AtomicBool = AtomicBool::new(false);

pub fn is_ending() -> bool {
    ENDING.load(Ordering::Relaxed)
}

const _: () = {
    assert!(OUTPUT == entropy::consts::MAX_OUTPUT as usize);
    assert!(ROWS <= entropy::consts::MAX_SOURCES as usize);
    assert!(aspis_entropy::limits::SEED == entropy::consts::SEED_LENGTH as usize);
    assert!(aspis_entropy::limits::SUBMISSION == source::consts::MAX_SAMPLES as usize);
    assert!(OUTPUT >= aspis_entropy::limits::SEED);
};

/// What kind of source the role of a grant is (ADR 0076, rule 3). The
/// roles are `source_kind`'s numbers. The sampler's two kinds aren't among
/// them.
fn kind_of(role: Option<u32>) -> Option<Kind> {
    [
        Kind::VirtioRng,
        Kind::PersistedSeed,
        Kind::Operator,
        Kind::Pi4Rng,
    ]
    .into_iter()
    .find(|&k| role == Some(k as u32))
}

/// Whose request it is.
#[derive(Clone, Copy)]
struct Asker {
    /// The number of its grant, which only the seed hook uses.
    client: u32,
    /// Which session: no two of a boot have the same.
    session: u64,
    kind: Option<Kind>,
}

impl Asker {
    const NOBODY: Asker = Asker {
        client: 0,
        session: 0,
        kind: None,
    };

    /// The object of the service's own session for one of the sampler's two
    /// sources. The count of binds in it is 0, which no bind has.
    pub fn own(kind: Kind) -> Object {
        Object::Local(kind as u64)
    }

    fn of(s: &Session) -> Asker {
        let Object::Local(session) = s.object else {
            // Every session has such an object: a bind's, or its own.
            return Asker::NOBODY;
        };
        let client = session as u32;
        let own = [Kind::Rndrrs, Kind::Jitter].into_iter();
        let kind = match session >> 32 {
            0 => own.into_iter().find(|&k| client == k as u32),
            _ => kind_of(s.role),
        };
        Asker {
            client,
            session,
            kind,
        }
    }
}

/// [`Asker::own`], for the worker.
pub fn own(kind: Kind) -> Object {
    Asker::own(kind)
}

/// Decides the binds: as [`Bootstrap`] does, but that only a grant with a
/// source's role opens the source interface. It numbers the sessions.
pub struct Binds {
    made: u32,
}

impl Binds {
    pub const NEW: Binds = Binds { made: 0 };
}

impl Authorizer for Binds {
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied> {
        let d = Bootstrap.authorize(grant, req, served, objects)?;
        if d.served == SOURCE && kind_of(grant.role).is_none() {
            return Err(Denied::Error(RpcError::BindRefused(BindRefused {
                acr_values: None,
                max_age: None,
                unknown_: Unknown::default(),
            })));
        }
        // Never 0, which is the service's own.
        self.made = self.made.checked_add(1).unwrap_or(1);
        let object = Object::Local(u64::from(self.made) << 32 | u64::from(grant.number));
        Ok(Decision { object, ..d })
    }
}

/// The service, as the worker has it.
pub struct Randomness {
    pub entropy: Entropy,
    pub out: Signals,
    /// What clients get, to read.
    pub points: Points,
    asker: Asker,
    /// The last answer's secret, which is cleared before the next request.
    octets: [u8; OUTPUT],
    /// The last answer of `status`.
    sources: [Source<'static>; ROWS],
    #[cfg(aspis_test_build)]
    log: Log,
}

no_streams!(Randomness);

impl Randomness {
    pub fn new(
        entropy: Entropy,
        out: Signals,
        points: Points,
        #[cfg(aspis_test_build)] log: Log,
    ) -> Randomness {
        Randomness {
            entropy,
            out,
            points,
            asker: Asker::NOBODY,
            octets: [0; OUTPUT],
            sources: core::array::from_fn(|_| nothing()),
            #[cfg(aspis_test_build)]
            log,
        }
    }

    /// Has the logic fill the first `length` octets of the answer, with
    /// `how`. A length that is too much for the answer is refused before
    /// anything is looked at, as the logic does with one of 0.
    fn fill(
        &mut self,
        length: u32,
        how: impl FnOnce(&mut Entropy, &mut [u8], &mut Signals) -> Result<(), Refusal>,
    ) -> Result<Bytes<'_>, Fail<'static, Error<'static>>> {
        let n = usize::try_from(length).unwrap_or(usize::MAX);
        let octets = self.octets.get_mut(..n);
        let octets = octets.ok_or_else(|| refusal(Refusal::BadLength))?;
        how(&mut self.entropy, octets, &mut self.out).map_err(refusal)?;
        Ok(Bytes::Borrowed(octets))
    }
}

impl Service<CSlot> for Randomness {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        self.octets.zeroize();
        if served == LIFECYCLE {
            return lifecycle::dispatch(self, req, resp);
        }
        self.asker = Asker::of(host.session());
        #[cfg(feature = "hook")]
        self.entropy.begin(self.asker.client, req.request_id);
        if served == SOURCE {
            source::dispatch(self, req, resp);
        } else {
            entropy::dispatch(self, req, resp);
        }
    }
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

/// A refusal, as the interface has it.
fn refusal(r: Refusal) -> Fail<'static, Error<'static>> {
    use entropy::errors::detail::{BadLength, NotYet};
    let unknown_ = unknown();
    Fail::app(match r {
        Refusal::BadLength => Error::BadLength(BadLength {
            largest: entropy::consts::MAX_OUTPUT,
            unknown_,
        }),
        Refusal::NotYet(w) => Error::NotYet(NotYet {
            waits_for: Waits(w as u8),
            unknown_,
        }),
    })
}

/// A source of which nothing was said yet.
fn nothing() -> Source<'static> {
    Source {
        kind: SourceKind(0),
        state: SourceState(0),
        alarms: 0,
        credit: 0,
        unknown_: unknown(),
    }
}

fn source_of(s: SourceStatus) -> Source<'static> {
    Source {
        kind: SourceKind(s.kind as u8),
        state: match s.state {
            State::Absent => SourceState::ABSENT,
            State::Starting => SourceState::STARTING,
            State::Healthy => SourceState::HEALTHY,
            State::Stopped => SourceState::STOPPED,
            State::Untested => SourceState::UNTESTED,
        },
        alarms: s.alarms,
        credit: s.credit,
        unknown_: unknown(),
    }
}

impl entropy::Server for Randomness {
    type Cap = CSlot;

    fn generate<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::generate::Request<'a>,
    ) -> Result<m::generate::Reply<'a>, Fail<'a, Error<'a>>> {
        let client = self.asker.client;
        let octets = self.fill(req.length, |entropy, octets, out| {
            entropy.generate(client, octets, now_ms(), out)
        })?;
        Ok(m::generate::Reply {
            octets,
            unknown_: unknown(),
        })
    }

    fn generate_pr<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: m::generate_pr::Request<'a>,
    ) -> Result<m::generate_pr::Reply<'a>, Fail<'a, Error<'a>>> {
        let client = self.asker.client;
        let octets = self.fill(req.length, |entropy, octets, out| {
            entropy.generate_pr(client, octets, now_ms(), out)
        })?;
        Ok(m::generate_pr::Reply {
            octets,
            unknown_: unknown(),
        })
    }

    fn instantiate_child<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::instantiate_child::Request<'a>,
    ) -> Result<m::instantiate_child::Reply<'a>, Fail<'a, Error<'a>>> {
        let client = self.asker.client;
        let mut of = 0;
        let seed = self.fill(entropy::consts::SEED_LENGTH, |entropy, octets, out| {
            let (seed, generation) = entropy.child(client, now_ms(), out)?;
            octets.copy_from_slice(&seed[..]);
            of = generation;
            Ok(())
        })?;
        Ok(m::instantiate_child::Reply {
            seed,
            generation: of,
            unknown_: unknown(),
        })
    }

    fn status<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::status::Request<'a>,
    ) -> Result<m::status::Reply<'a>, Fail<'a, Error<'a>>> {
        let s = self.entropy.status(now_ms(), &mut self.out);
        self.sources = s.sources.map(source_of);
        Ok(m::status::Reply {
            open: s.open,
            waits_for: s.waits_for.map(|w| Waits(w as u8)),
            credit: s.credit,
            physical: s.physical,
            sources: Seq::Slice(&self.sources),
            generation: s.generation,
            resumes: s.resumes,
            new_machines: s.new_machines,
            detects_new_machine: s.detects_new_machine,
            unknown_: unknown(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::wait_points::Request<'a>,
    ) -> Result<m::wait_points::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, Error<'a>>> {
        Ok(m::wait_points::Reply {
            gate: CapArg::Share(&self.points.gate),
            physical: CapArg::Share(&self.points.physical),
            reseeded: CapArg::Share(&self.points.reseeded),
            unknown_: unknown(),
        })
    }

    fn watch_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: m::watch_points::Request<'a>,
    ) -> Result<m::watch_points::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, Error<'a>>> {
        Ok(m::watch_points::Reply {
            restore: CapArg::Share(&self.points.restore),
            generation: CapArg::Share(&self.points.generation),
            unknown_: unknown(),
        })
    }
}

impl source::Server for Randomness {
    type Cap = CSlot;

    fn submit<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: s::submit::Request<'a>,
    ) -> Result<s::submit::Reply<'a>, Fail<'a, SourceError<'a>>> {
        use source::errors::detail::{NotWanted, Stopped};
        let unknown_ = unknown();
        let Some(kind) = self.asker.kind else {
            // [`Binds`] opens the interface to a source alone.
            return Err(Fail::app(SourceError::Stopped(Stopped { unknown_ })));
        };
        let session = self.asker.session;
        let taken = self
            .entropy
            .submit(kind, session, &req.samples, now_ms(), &mut self.out);
        match taken {
            Ok(more) => Ok(s::submit::Reply { more, unknown_ }),
            Err(Refused::NotWanted) => {
                Err(Fail::app(SourceError::NotWanted(NotWanted { unknown_ })))
            }
            Err(Refused::Stopped) => Err(Fail::app(SourceError::Stopped(Stopped { unknown_ }))),
        }
    }

    fn demand<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: s::demand::Request<'a>,
    ) -> Result<s::demand::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, SourceError<'a>>> {
        let kind = self.asker.kind;
        match kind.and_then(|k| self.points.demand(k)) {
            Some(wanted) => Ok(s::demand::Reply {
                wanted: CapArg::Share(wanted),
                unknown_: unknown(),
            }),
            // As for `submit`.
            None => Err(Fail::rpc(RpcError::Internal(
                idl_rt::rpc::v1::errors::detail::Internal {
                    unknown_: unknown(),
                },
            ))),
        }
    }
}

impl lifecycle::Server for Randomness {
    type Cap = CSlot;

    /// The last answer's secret is cleared already, as before every request.
    fn stop<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::stop::Request<'a>,
    ) -> Result<lifecycle::methods::stop::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        ENDING.store(true, Ordering::Relaxed);
        self.entropy.stop();
        #[cfg(aspis_test_build)]
        aspis_log::fixed!(
            self.log,
            INFO,
            "ended with {} rescues",
            crate::setup::rescues()
        );
        aspis_session::lifecycle::stop()
    }

    fn alive<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: lifecycle::methods::alive::Request<'a>,
    ) -> Result<lifecycle::methods::alive::Reply<'a>, Fail<'a, lifecycle::errors::Error<'a>>> {
        aspis_session::lifecycle::alive()
    }
}
