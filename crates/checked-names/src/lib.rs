// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name service as a manager that checks people (ADR 0078, rule 6; ADR
//! 0099, rules 24 to 28).
//!
//! [`Checked`] decides binds in place of [`Roles`]:
//!
//! | Who binds | What decides | What the session is on |
//! |---|---|---|
//! | A grant with [`TRUSTED_ROLE`] or [`NETWORK_ROLE`], without a token | [`Roles`], as ever | A directory's number |
//! | Any grant, with tokens | The policy decision point, through [`Enforcer`] | A stored directory's ID, and for the root the node's `0xf001` |
//! | Anybody else | Refused | |
//!
//! The first are the servers below the bootstrap line: the policy decision
//! point needs some of them itself, so nobody may ask it about them.
//!
//! **With tokens only a stored directory can be bound,** by its ID. A volatile
//! one has none, so nobody could write a policy for it. The service's own object
//! has no type that a policy could name, so it is `no_such_object`.
//!
//! It is a crate of its own beside `aspis-names`, which the authorization tree
//! uses for the names of nodes: the check needs that tree.
//!
//! **A right on a directory holds for all below it.** What is below what the
//! policy decision point knows from a table in its own memory, and [`Told`]
//! fills that:
//!
//! - With each new session it says everything anew: `begin_again`, each
//!   directory, `done`. So a new run of either side begins with that, before
//!   the first question.
//! - Each change of the directories is said before it is answered ([`Follow`]).
//! - **If that fails, the change is answered all the same,** since it is stored.
//!   Nothing is asked before it is made good: every question goes through here
//!   and says first what is owed.
//! - **It says a little at a time** ([`limits`]). One call may take a busy policy
//!   decision point seconds, and there is one for each directory. So it stops
//!   after a while, goes on another time where it was, and the server has as
//!   much time for its clients in between.
//! - It looks each second whether there is a new run of the policy decision
//!   point, also while nobody has a session here: other managers' objects may
//!   be in these directories.
//!
//! **The policy decision point never waits for the name service.** It asks
//! nothing of it, and its own servers' sessions take no question.
//!
//! **A directory that can't be used is shown to nobody,** so nobody gets a
//! session on one. A name that is made or removed in a directory changes
//! nothing that a policy could name, so nobody is asked about again.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec,
};
use core::cell::RefCell;

use aspis_authzen::{Entity, Resource, TreeKey};
use aspis_call::{
    authorize::{Authorizer, Decision, Denied, GoesOn, Objects, WORD_LEN},
    grants::Grant,
    limits::{Served, Timing},
    session::{Object, Session, SessionId},
};
use aspis_enforce::{
    Away, Bounds, Config, Counts, Enforcer, Fates, Heard, Newest, Node, Pdp, Placer, Realm, Things,
    limits::{AGAIN, CALL, FOR_OTHERS, LISTEN, LONGEST_PAUSE},
};
use aspis_interfaces::aspis::bind::v1::{methods::bind, types::Credentials};
use aspis_names::{
    server::{
        Follow, LIFECYCLE, NETWORK_ROLE, Roles, Stored, TRUSTED_ROLE, TRY_AGAIN_NS, is_a_root,
        service,
    },
    tree::DirId,
};
use aspis_object_id::ObjectId;
use aspis_session::Kernel;
use idl_rt::{
    error::RpcError,
    rpc::v1::{errors::detail, types::SessionEnd},
    view::Unknown,
};

pub mod limits;

use limits::{CHANGE, SLICE, TELL};

/// The object type that policies name.
pub const DIRECTORY: &str = "aspis.directory";

/// What is known of a directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Known {
    parent: Option<ObjectId>,
    usable: bool,
}

/// What was said on one session of the policy decision point's.
struct OnSession {
    /// The session's number.
    link: u64,
    /// Where each directory is, as it has heard. None for one of which nobody
    /// knows what it heard last, since no answer came.
    places: BTreeMap<ObjectId, Option<Option<ObjectId>>>,
    /// It has heard of all of them once.
    is_whole: bool,
}

/// What is said next.
enum Next {
    Remove(ObjectId),
    Place(ObjectId, Option<ObjectId>),
    Done,
}

/// Why not all was said that is owed.
enum Halt {
    /// It went well so far, and its time is over.
    Time,
    Away(Away),
}

struct Inner<P> {
    pdp: P,
    /// The directories. None until they are read.
    now: Option<BTreeMap<ObjectId, Known>>,
    /// Of which something changed, for the sessions on them. The enforcer takes
    /// them before each request, whoever's it is, so there are never more than
    /// one change has.
    changed: BTreeSet<ObjectId>,
    /// What the policy decision point has heard.
    said: Option<OnSession>,
    /// It isn't all that there is to say.
    owes: bool,
    /// The count before which nothing is said without a question, after a
    /// failure, or after a part of it.
    not_before: u64,
    /// When it last looked for a new run of the policy decision point.
    looked: u64,
}

/// How often something was said, for a log and for tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Said {
    /// Directories that the policy decision point knows of.
    pub known: usize,
    /// It knows all there is to know.
    pub all: bool,
    /// Directories whose sessions are still to be asked about again.
    pub changed: usize,
}

/// The directories as others know them, and the policy decision point, which is
/// told of them (module docs). The [`Directories`](aspis_names::server::Directories)
/// say what changes, and [`Checked`] asks its questions through this.
pub struct Told<K, P> {
    inner: RefCell<Inner<P>>,
    kernel: K,
    timing: Timing,
}

impl<K, P> core::fmt::Debug for Told<K, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Told").finish_non_exhaustive()
    }
}

impl<K: Kernel, P: Pdp + Placer> Told<K, P> {
    pub fn new(kernel: K, timing: Timing, pdp: P) -> Self {
        Told {
            inner: RefCell::new(Inner {
                pdp,
                now: None,
                changed: BTreeSet::new(),
                said: None,
                owes: true,
                not_before: 0,
                looked: 0,
            }),
            kernel,
            timing,
        }
    }

    /// The policy decision point behind it. Each question goes after whatever is
    /// owed.
    pub const fn asks(&self) -> impl Pdp + use<'_, K, P> {
        Asks {
            at: At(self),
            answer: String::new(),
        }
    }

    pub fn said(&self) -> Said {
        let inner = self.inner.borrow();
        Said {
            known: inner.said.as_ref().map_or(0, |said| said.places.len()),
            all: inner.is_told(),
            changed: inner.changed.len(),
        }
    }

    /// Whether it is known which directories there are.
    fn is_read(&self) -> bool {
        self.inner.borrow().now.is_some()
    }

    /// The count so many nanoseconds after another.
    fn after(&self, count: u64, nanoseconds: u64) -> u64 {
        count.saturating_add(self.timing.counts(nanoseconds))
    }

    /// Says what is owed, on a new session too, for [`SLICE`], with `within` for
    /// each call. Then it rests: after a failure for as long as an [`Enforcer`]
    /// would, and otherwise for as long as it took.
    fn make_good(&self, inner: &mut Inner<P>, within: u64) {
        let began = self.kernel.now();
        let connected = match inner.pdp.heard() {
            Some(_) => Ok(()),
            None => inner.pdp.connect().map_err(Halt::Away),
        };
        let until = self.after(began, SLICE);
        let halt = connected.and_then(|()| inner.tell(&self.kernel, until, within));
        let now = self.kernel.now();
        let took = self.timing.nanoseconds(now.saturating_sub(began));
        inner.not_before = match halt {
            Ok(()) => 0,
            Err(Halt::Time) => self.after(now, took),
            Err(Halt::Away(_)) => {
                let rest = took.saturating_mul(FOR_OTHERS).clamp(AGAIN, LONGEST_PAUSE);
                self.after(now, rest)
            }
        };
    }

    /// When [`tend`](Told::tend) has something to do. None before the
    /// directories are read. [`Checked`] calls both.
    pub fn due(&self) -> Option<u64> {
        let inner = self.inner.borrow();
        inner.now.as_ref()?;
        if !inner.is_told() {
            return Some(inner.not_before);
        }
        Some(self.after(inner.looked, LISTEN))
    }

    /// Looks whether something is owed, and says it, or a part of it. False if
    /// there was nothing to say yet.
    pub fn tend(&self, now: u64) -> bool {
        let inner = &mut *self.inner.borrow_mut();
        inner.looked = now;
        let is_due = inner.now.is_some() && !inner.is_told() && inner.not_before <= now;
        if is_due {
            self.make_good(inner, CALL);
        }
        is_due
    }
}

impl<P: Pdp + Placer> Inner<P> {
    fn is_told(&self) -> bool {
        let link = self.pdp.heard().map(|h| h.link);
        !self.owes && link.is_some() && self.said.as_ref().map(|said| said.link) == link
    }

    /// Says what the policy decision point doesn't know yet. No call begins at
    /// this count or later, and each has `within` nanoseconds.
    ///
    /// **What was said stays said,** so whoever goes on later does so from
    /// there, whatever has changed meanwhile.
    fn tell(&mut self, kernel: &impl Kernel, until: u64, within: u64) -> Result<(), Halt> {
        if self.now.is_none() {
            return Ok(());
        }
        while !self.is_told() {
            let link = self.pdp.heard().ok_or(Halt::Away(Away::Gone))?.link;
            if self.said.as_ref().is_some_and(|said| said.link != link) {
                (self.said, self.owes) = (None, true);
            }
            let next = self.next();
            if self.said.is_some() && next.is_none() {
                self.owes = false;
                break;
            }
            if kernel.now() >= until {
                return Err(Halt::Time);
            }
            let is_whole = self.said.as_ref().is_some_and(|said| said.is_whole);
            match self.say(link, next, within) {
                Ok(()) => {}
                // What it refuses may only be refused after what it has heard
                // so far.
                Err(Away::Refused) => {
                    (self.said, self.owes) = (None, true);
                    if !is_whole {
                        return Err(Halt::Away(Away::Refused));
                    }
                }
                Err(away) => return Err(Halt::Away(away)),
            }
        }
        Ok(())
    }

    /// The next thing to say, or None if all was said.
    ///
    /// **No order of them puts a directory into itself on the way.** One that
    /// moved is said by one call if it is all that there is to say. Otherwise
    /// each that moved is taken out first. Those that are left are where they
    /// are, and so is each that comes after.
    fn next(&self) -> Option<Next> {
        let (Some(now), Some(said)) = (&self.now, &self.said) else {
            return None;
        };
        let is_right = |id: &ObjectId, place: &Option<Option<ObjectId>>| {
            now.get(id)
                .is_some_and(|known| Some(known.parent) == *place)
        };
        let mut wrong = said.places.iter().filter(|(id, at)| !is_right(id, at));
        let mut new = now.iter().filter(|(id, _)| !said.places.contains_key(id));
        if let Some((id, _)) = wrong.next() {
            let alone = wrong.next().is_none() && new.next().is_none();
            return Some(match now.get(id).filter(|_| alone) {
                Some(known) => Next::Place(*id, known.parent),
                None => Next::Remove(*id),
            });
        }
        if let Some((id, known)) = new.next() {
            return Some(Next::Place(*id, known.parent));
        }
        (!said.is_whole).then_some(Next::Done)
    }

    /// Makes one call: this, or the beginning on a new session.
    fn say(&mut self, link: u64, next: Option<Next>, within: u64) -> Result<(), Away> {
        let (Some(said), Some(next)) = (&mut self.said, next) else {
            self.pdp.begin_again(within)?;
            self.said = Some(OnSession {
                link,
                places: BTreeMap::new(),
                is_whole: false,
            });
            return Ok(());
        };
        match next {
            Next::Remove(id) => {
                let done = self.pdp.remove(&id, within);
                match done {
                    Ok(()) => said.places.remove(&id),
                    Err(_) => said.places.insert(id, None),
                };
                done
            }
            Next::Place(id, parent) => {
                let done = self.pdp.place(&id, DIRECTORY, parent.as_ref(), within);
                said.places.insert(id, done.is_ok().then_some(parent));
                done
            }
            Next::Done => {
                self.pdp.done(within)?;
                said.is_whole = true;
                Ok(())
            }
        }
    }

    /// Takes the directories as they are now, and notes of which something
    /// changed.
    fn take(&mut self, now: BTreeMap<ObjectId, Known>) {
        let was = self.now.replace(now).unwrap_or_default();
        let Some(now) = &self.now else { return };
        let parent = |id: &ObjectId| now.get(id).and_then(|k| k.parent);
        let has_moved = |id: &ObjectId| {
            was.get(id)
                .is_some_and(|k| Some(k.parent) != now.get(id).map(|k| k.parent))
        };
        for (id, before) in &was {
            // It, or anything above it.
            let mut above = core::iter::successors(Some(*id), parent).take(now.len() + 1);
            if now.get(id) != Some(before) || above.any(|id| has_moved(&id)) {
                self.changed.insert(*id);
            }
        }
        let places = |all: &BTreeMap<ObjectId, Known>| -> BTreeMap<_, _> {
            all.iter().map(|(id, k)| (*id, k.parent)).collect()
        };
        self.owes |= places(&was) != places(now);
    }
}

impl<K: Kernel, P: Pdp + Placer> Follow for Told<K, P> {
    fn follow(&self, all: &mut dyn Iterator<Item = Stored>) {
        let known = |s: Stored| {
            let known = Known {
                parent: s.parent.map(ObjectId::from_octets),
                usable: s.usable,
            };
            (ObjectId::from_octets(s.id), known)
        };
        let inner = &mut *self.inner.borrow_mut();
        inner.take(all.map(known).collect());
        // One that is away hears it with everything else, before the next
        // question. One that is busy hears it a little later: whoever made the
        // change doesn't wait for somebody else's hard question.
        let is_there = inner.pdp.heard().is_some();
        if is_there && !inner.is_told() && inner.not_before <= self.kernel.now() {
            self.make_good(inner, CHANGE);
        }
    }
}

/// [`Told`], for the check: its policy decision point, and its objects.
struct At<'t, K, P>(&'t Told<K, P>);

impl<K, P> Clone for At<'_, K, P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K, P> Copy for At<'_, K, P> {}

impl<K: Kernel, P: Pdp + Placer> At<'_, K, P> {
    /// A question, once everything is said that is owed. If that takes longer
    /// than [`TELL`] the question isn't put, and whoever asks comes again later.
    fn ask<T>(&self, ask: impl FnOnce(&mut Inner<P>) -> Result<T, Away>) -> Result<T, Away> {
        let inner = &mut *self.0.inner.borrow_mut();
        self.tell(inner, self.0.kernel.now())?;
        ask(inner)
    }

    /// Says what is owed, in what is left of [`TELL`] since then.
    fn tell(&self, inner: &mut Inner<P>, began: u64) -> Result<(), Away> {
        if inner.is_told() || inner.now.is_none() {
            return Ok(());
        }
        let told = self.0;
        let until = told.after(began, TELL);
        let halt = inner.tell(&told.kernel, until, CALL);
        let now = told.kernel.now();
        match halt {
            Ok(()) if now < until => {
                inner.not_before = 0;
                Ok(())
            }
            Ok(()) | Err(Halt::Time) => {
                let took = told.timing.nanoseconds(now.saturating_sub(began));
                inner.not_before = told.after(now, took);
                Err(Away::Overloaded(took))
            }
            Err(Halt::Away(away)) => Err(away),
        }
    }
}

/// The policy decision point, whose last answer the library reads from its own
/// place.
struct Asks<'t, K, P> {
    at: At<'t, K, P>,
    answer: String,
}

impl<K: Kernel, P: Pdp + Placer> Pdp for Asks<'_, K, P> {
    fn heard(&self) -> Option<Heard> {
        self.at.0.inner.borrow().pdp.heard()
    }

    fn connect(&mut self) -> Result<(), Away> {
        let inner = &mut *self.at.0.inner.borrow_mut();
        let began = self.at.0.kernel.now();
        inner.pdp.connect()?;
        self.at.tell(inner, began)
    }

    fn newest(&mut self) -> Result<Newest, Away> {
        self.at.ask(|inner| inner.pdp.newest())
    }

    fn realm(&mut self) -> Result<Realm, Away> {
        self.at.ask(|inner| inner.pdp.realm())
    }

    fn fates(&mut self, since: u64, paths: &[TreeKey]) -> Result<Fates, Away> {
        self.at.ask(|inner| inner.pdp.fates(since, paths))
    }

    fn evaluations(&mut self, request: &str) -> Result<&str, Away> {
        self.answer.clear();
        self.at.ask(|inner| {
            self.answer.push_str(inner.pdp.evaluations(request)?);
            Ok(())
        })?;
        Ok(&self.answer)
    }
}

/// A directory, as the policy decision point hears of it.
struct Shown {
    id: ObjectId,
    parent: [Entity<'static>; 1],
    has_parent: bool,
}

impl Resource for Shown {
    fn kind(&self) -> &str {
        DIRECTORY
    }

    fn id(&self) -> ObjectId {
        self.id
    }

    fn parents(&self) -> &[Entity<'_>] {
        if self.has_parent { &self.parent } else { &[] }
    }
}

impl<K: Kernel, P: Pdp + Placer> Things for At<'_, K, P> {
    fn show(&mut self, object: &ObjectId, see: &mut dyn FnMut(&dyn Resource)) -> bool {
        // `see` asks the policy decision point, so nothing is borrowed by then.
        let known = {
            let inner = self.0.inner.borrow();
            inner.now.as_ref().and_then(|now| now.get(object)).copied()
        };
        let Some(Known {
            parent,
            usable: true,
        }) = known
        else {
            return false;
        };
        let above = Entity {
            kind: DIRECTORY,
            id: parent.unwrap_or(*object),
        };
        see(&Shown {
            id: *object,
            parent: [above],
            has_parent: parent.is_some(),
        });
        true
    }

    fn changed(&mut self) -> Option<ObjectId> {
        self.0.inner.borrow_mut().changed.pop_first()
    }
}

/// The server's objects, for somebody with tokens: each by its own ID, and the
/// root by the node's `0xf001` alone. A policy names it so, and nobody comes
/// past that by another name.
struct ByIds<'o>(&'o dyn Objects);

impl Objects for ByIds<'_> {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        let id = object?;
        match self.0.resolve(Some(id))? {
            Object::Local(n) if n == DirId::ROOT.raw() && !is_a_root(id) => None,
            Object::Local(_) | Object::Id(_) => Some(Object::Id(*id)),
            Object::Unnamed => None,
        }
    }
}

/// What [`Checked::new`] is told of the node.
#[derive(Clone, Debug)]
pub struct Here {
    /// How often the node counts in a second.
    pub timing: Timing,
    /// The node's principal.
    pub node: ObjectId,
    pub bounds: Bounds,
}

/// Decides binds, and what becomes of the sessions (module docs).
pub struct Checked<'t, N, K, P> {
    check: Enforcer<N, Asks<'t, K, P>, At<'t, K, P>>,
    told: &'t Told<K, P>,
}

impl<N, K, P> core::fmt::Debug for Checked<'_, N, K, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Checked").finish_non_exhaustive()
    }
}

impl<'t, N: Node, K: Kernel, P: Pdp + Placer> Checked<'t, N, K, P> {
    /// None if there are no random octets yet, for the manager's word.
    pub fn new(here: Here, node: N, told: &'t Told<K, P>) -> Option<Self> {
        let config = Config {
            timing: here.timing,
            node: here.node,
            trusted: vec![TRUSTED_ROLE, NETWORK_ROLE],
            bounds: here.bounds,
        };
        let asks = Asks {
            at: At(told),
            answer: String::new(),
        };
        let mut check = Enforcer::new(config, node, asks, At(told))?;
        check.keep(LIFECYCLE);
        Some(Checked { check, told })
    }

    pub const fn counts(&self) -> Counts {
        self.check.counts()
    }

    /// [`Enforcer::sizes`].
    pub fn sizes(&self) -> [usize; 4] {
        self.check.sizes()
    }
}

impl<N: Node, K: Kernel, P: Pdp + Placer> Authorizer for Checked<'_, N, K, P> {
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied> {
        if req.credentials.is_none() {
            self.check.authorize(grant, req, served, objects)?;
            return Roles
                .authorize(grant, req, served, objects)
                .inspect_err(|_| self.check.not_opened());
        }
        // Nobody knows yet which directories there are, or nobody ever will in
        // this run.
        match req.object.as_ref().and_then(|id| objects.resolve(Some(id))) {
            Some(Object::Local(n)) if n == DirId::NONE.raw() => {
                let unknown_ = Unknown::default();
                let error = RpcError::Internal(detail::Internal { unknown_ });
                return Err(Denied::Error(error));
            }
            // Such as a root, which is nobody's while the node has no authority.
            _ if req.object.is_some_and(|id| id != service()) && !self.told.is_read() => {
                let unknown_ = Unknown::default();
                let error = RpcError::Overloaded(detail::Overloaded { unknown_ });
                return Err(Denied::Later(error, TRY_AGAIN_NS));
            }
            _ => {}
        }
        self.check.authorize(grant, req, served, &ByIds(objects))
    }

    fn word(&self) -> Option<[u8; WORD_LEN]> {
        self.check.word()
    }

    fn opened(&mut self, id: SessionId, session: &Session) -> Option<u64> {
        self.check.opened(id, session)
    }

    fn not_opened(&mut self) {
        self.check.not_opened();
    }

    fn issued(&mut self, id: SessionId, through: SessionId) {
        self.check.issued(id, through);
    }

    fn ended(&mut self, id: SessionId) {
        self.check.ended(id);
    }

    fn goes_on(&mut self, id: SessionId, session: &Session) -> GoesOn {
        self.check.goes_on(id, session)
    }

    fn renew<C>(
        &mut self,
        grant: &Grant<C>,
        id: SessionId,
        session: &Session,
        shown: &Credentials<'_>,
    ) -> Result<u64, Denied> {
        self.check.renew(grant, id, session, shown)
    }

    fn due(&self) -> Option<u64> {
        let all = [self.check.due(), self.told.due()];
        all.into_iter().flatten().min()
    }

    fn tend(&mut self, now: u64) -> Option<(SessionId, SessionEnd)> {
        let is_due = |due: Option<u64>| due.is_some_and(|due| due <= now);
        // Either may take a while, and the server's clients come between the two.
        if is_due(self.told.due()) && self.told.tend(now) {
            return None;
        }
        is_due(self.check.due())
            .then(|| self.check.tend(now))
            .flatten()
    }
}
