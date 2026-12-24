// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Service`], the entropy service as its interface has it
//! (`aspis.entropy/1`), and [`Watch`], what a client looks at between its
//! requests.

use aspis_interfaces::aspis::entropy::v1::{self as entropy, errors::Error as Refused, methods};
use aspis_rt::slots::CSlot;
use aspis_session::kernel::WaitError;
use aspis_session::{Caller, Kernel, Session};
use idl_rt::channel::WithCaps;
use idl_rt::error::CallError;
use idl_rt::view::{Str, Unknown};

use crate::link::{Error, Link, ROUNDS, Try, Waits};

/// The action groups of a client that draws for everyday use.
pub const DRAW: &[Str<'static>] = &[Str::Borrowed("draw")];
/// Those of one that makes long-lived keys too, as its grant has to allow.
pub const KEYS: &[Str<'static>] = &[Str::Borrowed("draw"), Str::Borrowed("keys")];

/// The octets of a child generator's seed.
pub(crate) const SEED: usize = entropy::consts::SEED_LENGTH as usize;

/// Where a client maps the page with the generation. [`crate::Mapped`] is
/// the real one.
pub trait Page {
    /// Maps the first page of the memory object, to read it, in place of what
    /// it mapped before. False when that can't be done.
    fn map(&mut self, object: CSlot) -> bool;
    /// The first eight octets of what is mapped, in the processor's order.
    fn word(&self) -> Option<u64>;
    /// Ends the mapping, if there is one.
    fn unmap(&mut self);
}

/// For a client that never watches: there is no page.
impl Page for () {
    fn map(&mut self, _: CSlot) -> bool {
        false
    }

    fn word(&self) -> Option<u64> {
        None
    }

    fn unmap(&mut self) {}
}

type Client<'a, K> = entropy::Client<Session<'a, K>>;

/// The eventcounts to wait on, in the order of [`Waits`].
struct Points([CSlot; 3]);

/// What [`Watch`] looks at. The page is mapped.
struct Watched {
    restore: CSlot,
    generation: CSlot,
}

/// A client of the entropy service.
///
/// - Every function has a limit for all that it does, and none of them waits
///   for entropy but [`Service::wait_for`] and [`Service::wait_past`].
/// - An error says whether the service refused, and what for, or whether no
///   answer came ([`Error`]).
/// - The first request binds, and so does the next one after the session is
///   gone.
/// - After an error, what was to be filled is all zeros.
///
/// **The client needs a budget of 2 ms or more** for
/// [`Service::generate_pr`], since the service runs on its client's time and
/// reseeds in it.
pub struct Service<'a, K: Kernel, P: Page> {
    link: Link<'a, K, Client<'a, K>>,
    page: P,
    points: Option<Points>,
    watched: Option<Watched>,
    /// The session that the points came with.
    of: u64,
    /// The eventcounts' counts before the last request.
    before: Option<[u64; 3]>,
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

/// What an error of `aspis.entropy` means.
fn tried(e: CallError<'_, Refused<'_>>) -> Try {
    match e.app() {
        Some(Refused::NotYet(d)) => Try::End(match d.waits_for {
            entropy::types::Waits::GATE => Error::NotYet(Waits::Gate),
            entropy::types::Waits::PHYSICAL => Error::NotYet(Waits::Physical),
            entropy::types::Waits::RESEED => Error::NotYet(Waits::Reseed),
            // A wait that a later minor adds. This client can't do it.
            _ => Error::Gone,
        }),
        Some(Refused::BadLength(d)) => Try::End(Error::BadLength { largest: d.largest }),
        _ => Try::of(&e),
    }
}

/// Fills `out` with an answer, which has to be as long.
fn take(out: &mut [u8], octets: &[u8]) -> Result<(), Try> {
    if octets.len() != out.len() {
        return Err(Try::End(Error::Gone));
    }
    out.copy_from_slice(octets);
    Ok(())
}

/// The length of a request for `out`.
fn length(out: &[u8]) -> u32 {
    u32::try_from(out.len()).unwrap_or(u32::MAX)
}

/// How the service is, as `status` says it, but for its sources.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub open: bool,
    pub credit: u32,
    pub physical: u32,
    pub generation: u64,
    pub resumes: u32,
    pub new_machines: u32,
    pub detects_new_machine: bool,
}

impl<'a, K: Kernel, P: Page> Service<'a, K, P> {
    /// A client through the grant in this slot, which stays the caller's. It
    /// asks for `groups`, such as [`DRAW`]. `label` is its name in the
    /// service's log. This does nothing yet.
    pub fn new(
        caller: &Caller<'a, K>,
        grant: CSlot,
        groups: &'a [Str<'a>],
        label: &'a str,
        page: P,
    ) -> Self {
        let client = |channel| entropy::Client { channel };
        Service {
            link: Link::new(caller, grant, &entropy::META, Some(groups), label, client),
            page,
            points: None,
            watched: None,
            of: 0,
            before: None,
        }
    }

    /// The limit that is this many milliseconds from now.
    pub fn within(&self, ms: u64) -> u64 {
        self.link.within(ms)
    }

    pub(crate) fn kernel(&self) -> &K {
        &self.link.caller.kernel
    }

    pub(crate) fn hz(&self) -> u64 {
        self.link.caller.timing.hz
    }

    /// Drops what came with a session that is gone.
    fn settle(&mut self) {
        if self.of == self.link.bound {
            return;
        }
        self.of = self.link.bound;
        self.before = None;
        let caller = &self.link.caller;
        let points = self.points.take().map(|p| p.0);
        let watched = self.watched.take().map(|w| {
            self.page.unmap();
            [w.restore, w.generation]
        });
        for slot in points
            .into_iter()
            .flatten()
            .chain(watched.into_iter().flatten())
        {
            caller.space.discard(&caller.kernel, slot);
        }
    }

    /// Reads the counts, so that a wait after a refusal misses nothing.
    fn look(&mut self) {
        self.settle();
        let kernel = &self.link.caller.kernel;
        self.before = self.points.as_ref().and_then(|p| {
            let [a, b, c] = p.0.map(|s| kernel.count(s));
            Some([a?, b?, c?])
        });
    }

    /// Fills `out` from the service's generator, for everyday use. It gives
    /// at most 512 octets at once.
    ///
    /// **An answer can be older than a restore** that came while it was on
    /// its way, and then a copy of this machine has the same octets. Whoever
    /// keeps them, or makes something of them that must be the only one,
    /// reads [`Watch::restores`] before the request and again after it, and
    /// drops them when it moved. [`Random`](crate::Random) does that by
    /// itself.
    pub fn generate(&mut self, out: &mut [u8], by: u64) -> Result<(), Error> {
        self.look();
        let length = length(out);
        let r = self.link.ask(by, |client, opts| {
            let unknown_ = unknown();
            let request = methods::generate::Request { length, unknown_ };
            let reply = client.generate(opts, request).map_err(tried);
            let taken = reply.and_then(|reply| take(out, &reply.octets));
            client.channel.clear_messages();
            taken
        });
        cleared(r, out)
    }

    /// The same, right after a reseed from physical sources alone: for
    /// long-lived keys, and for nothing else (ADR 0076, rule 7). The grant
    /// has to allow the group `keys`.
    ///
    /// The caller looks at the count of restores before and after, as for
    /// [`Service::generate`], or it uses
    /// [`Random::long_lived`](crate::Random::long_lived), which does.
    pub fn generate_pr(&mut self, out: &mut [u8], by: u64) -> Result<(), Error> {
        self.look();
        let length = length(out);
        let r = self.link.ask(by, |client, opts| {
            let unknown_ = unknown();
            let request = methods::generate_pr::Request { length, unknown_ };
            let reply = client.generate_pr(opts, request).map_err(tried);
            let taken = reply.and_then(|reply| take(out, &reply.octets));
            client.channel.clear_messages();
            taken
        });
        cleared(r, out)
    }

    /// Fills `seed` with a child generator's, and returns the generation
    /// that it is of.
    pub(crate) fn child(&mut self, seed: &mut [u8; SEED], by: u64) -> Result<u64, Error> {
        self.look();
        let r = self.link.ask(by, |client, opts| {
            let request = methods::instantiate_child::Request {
                unknown_: unknown(),
            };
            let reply = client.instantiate_child(opts, request).map_err(tried);
            let taken = reply.and_then(|reply| take(seed, &reply.seed).map(|()| reply.generation));
            client.channel.clear_messages();
            taken
        });
        cleared(r, seed)
    }

    /// How the service is.
    pub fn status(&mut self, by: u64) -> Result<Status, Error> {
        self.link.ask(by, |client, opts| {
            let request = methods::status::Request {
                unknown_: unknown(),
            };
            let r = client.status(opts, request).map_err(tried)?;
            Ok(Status {
                open: r.open,
                credit: r.credit,
                physical: r.physical,
                generation: r.generation,
                resumes: r.resumes,
                new_machines: r.new_machines,
                detects_new_machine: r.detects_new_machine,
            })
        })
    }

    /// Gets the eventcounts that [`Service::wait_for`] waits on, unless it
    /// has them. A client that calls this before its first request saves the
    /// request that `wait_for` would have it make once more.
    pub fn wait_points(&mut self, by: u64) -> Result<(), Error> {
        self.settle();
        if self.points.is_some() {
            return Ok(());
        }
        let points = self.link.ask(by, |client, opts| {
            let request = methods::wait_points::Request {
                unknown_: unknown(),
            };
            let WithCaps { reply, mut caps } = client.wait_points(opts, request).map_err(tried)?;
            let got = [reply.gate, reply.physical, reply.reseeded].map(|c| caps.take(c));
            let [Some(gate), Some(physical), Some(reseeded)] = got else {
                return Err(Try::End(Error::Gone));
            };
            Ok(Points([gate, physical, reseeded]))
        })?;
        self.settle();
        self.points = Some(points);
        Ok(())
    }

    /// How often what `what` waits for has come. The points must be there
    /// ([`Service::wait_points`]), and None says that they aren't.
    ///
    /// After a restore, `Waits::Reseed`'s count goes up when output is there
    /// again, and only then.
    pub fn count(&self, what: Waits) -> Option<u64> {
        if self.of != self.link.bound {
            return None;
        }
        let slot = self.points.as_ref()?.0.get(what as usize)?;
        self.link.caller.kernel.count(*slot)
    }

    /// Waits for what the last request was refused for, until `by`. `Ok` says
    /// that the request is worth making again, and nothing more: somebody
    /// else may have used up what came.
    ///
    /// It waits for the count to pass what it was *before* that request, so
    /// it misses nothing. When it doesn't know that count, since the points
    /// weren't there yet, it gets them, and says `Ok` at once.
    pub fn wait_for(&mut self, what: Waits, by: u64) -> Result<(), Error> {
        self.settle();
        if self.points.is_none() {
            return self.wait_points(by);
        }
        match self.before.and_then(|b| b.get(what as usize).copied()) {
            Some(before) => self.wait_past(what, before, by),
            None => Ok(()),
        }
    }

    /// Waits until the count of `what` is more than `past`, until `by`. When
    /// it isn't by then, the error is `NotYet(what)`.
    pub fn wait_past(&mut self, what: Waits, past: u64, by: u64) -> Result<(), Error> {
        self.wait_points(by)?;
        let slot = self.points.as_ref().and_then(|p| p.0.get(what as usize));
        let slot = *slot.ok_or(Error::Gone)?;
        let Some(target) = past.checked_add(1) else {
            return Err(Error::Gone);
        };
        for _ in 0..ROUNDS {
            match self.kernel().wait_count(slot, target, Some(by)) {
                Ok(_) => return Ok(()),
                Err(WaitError::TimedOut) => return Err(Error::NotYet(what)),
                Err(WaitError::Canceled) => {}
                Err(WaitError::Other) => {
                    // It was the service's, so the service is gone.
                    self.link.end();
                    return Err(Error::Gone);
                }
            }
        }
        Err(Error::Late)
    }

    /// Gets what [`Service::watch`] looks at, and maps the page, unless that
    /// is done.
    pub fn watch_points(&mut self, by: u64) -> Result<(), Error> {
        self.settle();
        if self.watched.is_some() {
            return Ok(());
        }
        let watched = self.link.ask(by, |client, opts| {
            let request = methods::watch_points::Request {
                unknown_: unknown(),
            };
            let WithCaps { reply, mut caps } = client.watch_points(opts, request).map_err(tried)?;
            let got = [reply.restore, reply.generation].map(|c| caps.take(c));
            let [Some(restore), Some(generation)] = got else {
                return Err(Try::End(Error::Gone));
            };
            Ok(Watched {
                restore,
                generation,
            })
        })?;
        self.settle();
        if !self.page.map(watched.generation) {
            let caller = &self.link.caller;
            for slot in [watched.restore, watched.generation] {
                caller.space.discard(&caller.kernel, slot);
            }
            return Err(Error::Gone);
        }
        self.watched = Some(watched);
        Ok(())
    }

    /// What a client looks at between its requests. None until
    /// [`Service::watch_points`] has it, and again once the session that it
    /// came with is known to be gone.
    pub fn watch(&self) -> Option<Watch<'_, K, P>> {
        let watched = self.watched.as_ref()?;
        (self.of == self.link.bound).then_some(Watch {
            kernel: &self.link.caller.kernel,
            page: &self.page,
            restore: watched.restore,
        })
    }
}

impl<K: Kernel, P: Page> Drop for Service<'_, K, P> {
    fn drop(&mut self) {
        self.link.bound = self.link.bound.wrapping_add(1);
        self.settle();
    }
}

/// After an error, what was to be filled holds nothing.
fn cleared<T>(r: Result<T, Error>, out: &mut [u8]) -> Result<T, Error> {
    if r.is_err() {
        out.fill(0);
    }
    r
}

/// What a client looks at between its requests, without a call to the
/// service.
///
/// **Look at both.** The generation moves at each reseed, and at a restore
/// only once the service has *noticed* it, which takes a request of
/// somebody's. The count of restores moves at the restore. So whoever must
/// not go on with an old state after a restore looks at the count too.
pub struct Watch<'s, K, P> {
    kernel: &'s K,
    page: &'s P,
    restore: CSlot,
}

impl<K: Kernel, P: Page> Watch<'_, K, P> {
    /// The generation: 0 before the gate, and another number after each
    /// reseed and each restore that the service noticed. It costs one read of
    /// memory. Read it *before* you ask for what you keep: then a change in
    /// between isn't lost.
    pub fn generation(&self) -> Option<u64> {
        self.page.word()
    }

    /// How often a restore was signaled in this boot. It costs one kernel
    /// call.
    pub fn restores(&self) -> Option<u64> {
        self.kernel.count(self.restore)
    }

    /// Where the eventcount with the count of restores is, for a thread that
    /// has no client of its own: it gets a copy. The slot stays this
    /// client's, which empties it when its session is gone. A copy goes on
    /// counting then, since the eventcount is the root server's.
    pub fn restore(&self) -> CSlot {
        self.restore
    }
}
