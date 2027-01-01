// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server's grants, sessions and badges (ADR 0066, rule 5; ADR 0072,
//! rules 2 to 6; docs/design/call-language.md, "Sessions, badges and
//! proxies").
//!
//! The server keeps a copy of each badge it gives out, with all four
//! rights, and gives a narrower one derived from it. So it can end one
//! badge, or a whole session, wherever its copies went. A session ends with
//! its last badge, or when its grant's holder is gone ([`Registry::
//! end_grant`]).
//!
//! What else hangs on a badge or a session, its cached answers and its
//! streams, is told through [`Attached`].

use core::num::NonZeroU64;

use aspis_interfaces::aspis::bind::{grants::v1 as minter, v1 as bind};
use idl_rt::{
    cap::Rights,
    channel::SessionState,
    error::{LocalError, RpcError},
    meta::InterfaceMeta,
    rpc::v1::{
        errors::detail,
        types::{LimitKind, SessionEnd},
    },
    view::Unknown,
};

use crate::{
    MAX_CAPS,
    accounts::{Accounts, Kind, Payer, Short},
    badge::{Badge, BadgeKind, EpochSpent, Indexes, MAX_INDEXES, State},
    grants::{Grant, Groups},
    limits::{Limits, MAX_METHODS, Served, StartError, Tables, Timing, check},
    port::Port,
};

/// A client's own name for itself, for logs. It carries no authority.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Label {
    octets: [u8; Label::MAX],
    len: u8,
}

impl Label {
    pub const MAX: usize = 64;

    /// The label's first 64 octets, less a character that they cut.
    pub fn new(s: &str) -> Label {
        let mut octets = [0; Label::MAX];
        let mut len = 0;
        for c in s.chars() {
            let end = len + c.len_utf8();
            let Some(to) = octets.get_mut(len..end) else {
                break;
            };
            c.encode_utf8(to);
            len = end;
        }
        Label {
            octets,
            len: len as u8,
        }
    }

    pub fn as_str(&self) -> &str {
        self.octets
            .get(..usize::from(self.len))
            .and_then(|o| core::str::from_utf8(o).ok())
            .unwrap_or("")
    }
}

impl core::fmt::Debug for Label {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self.as_str(), f)
    }
}

/// Some of an interface's methods, by their place in its metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MethodSet([u64; MAX_METHODS / 64]);

impl MethodSet {
    /// The methods that action groups cover at a minor (ADR 0072, rule 3).
    pub fn of(meta: &InterfaceMeta, minor: u16, groups: Groups) -> MethodSet {
        let mut set = MethodSet::default();
        for (i, m) in meta.methods.iter().enumerate() {
            if m.since <= minor
                && groups.cover(meta, m)
                && let Some(w) = set.0.get_mut(i / 64)
            {
                *w |= 1 << (i % 64);
            }
        }
        set
    }

    /// Whether the method at this place in the metadata is in the set.
    pub fn contains(&self, place: usize) -> bool {
        self.0
            .get(place / 64)
            .is_some_and(|w| w >> (place % 64) & 1 != 0)
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|w| *w == 0)
    }
}

/// The object a session is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Object {
    Id([u8; 32]),
    /// The server itself, when it presents no object by ID, as a driver
    /// doesn't (ADR 0070, rule 5).
    Unnamed,
    /// An object without an ID, such as a directory that lives in memory
    /// alone, by the server's own number for it. No bind can name one: a
    /// client gets a session of it only from the server, through a method or
    /// an [`Authorizer`](crate::authorize::Authorizer) of the server's own.
    Local(u64),
}

/// Which interface a session speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Of {
    /// One of those the server serves, by its place in the list.
    Served(u8),
    /// The grant minter's, `aspis.bind.grants`, which the runtime answers.
    Minter,
}

/// A session's place in the table. It names the session only while it
/// lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(u16);

impl SessionId {
    pub(crate) fn index(self) -> usize {
        self.0.into()
    }
}

/// A grant's place in the table. A grant lasts as long as the server does,
/// but for one whose mint nobody got the answer to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GrantId(pub(crate) u8);

/// One session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Session {
    /// Which of the server's sessions it is, counted from 1 as they open: a
    /// newer one's is larger, and no other has it while the server runs. A
    /// [`SessionId`] and a badge's index are used again, so neither says
    /// which of two is newer. Every badge of the session has this number.
    pub number: u64,
    pub of: Of,
    /// The minor it speaks, fixed when it was made: its bind's (ADR 0014,
    /// rule 4), or for a session that no bind made the highest the server
    /// serves (ADR 0072, rule 1).
    pub minor: u16,
    pub granted: MethodSet,
    pub object: Object,
    /// It is used from another node: its bind came through a network server,
    /// a session that is remote gave it, or the badge that the message came
    /// on was exported ([`Registry::session_on`]).
    pub remote: bool,
    /// The node that uses the badge the message came on, as the network
    /// server says that bound the session for it. None on a session of this
    /// node's, and on one that anybody else bound: any holder of a badge can
    /// send `session_exported`, and name whom it likes.
    pub peer: Option<[u8; 32]>,
    /// Whether [`peer`](Session::peer) may be told: a network server bound it.
    pub(crate) bound_for_peer: bool,
    /// The number of the badge that it ends with ([`Registry::tie`]), which is
    /// never 0. None for a session that lasts by itself.
    pub(crate) within: Option<NonZeroU64>,
    /// Whose account pays for it.
    pub payer: Payer,
    /// Its live badges: at least one.
    pub badges: u8,
    /// What its client is to the server, in the server's own numbers: the
    /// role of the grant it was bound on ([`Grant::role`]). None for a
    /// session that no bind made. It carries authority.
    pub role: Option<u32>,
    pub label: Label,
}

impl Session {
    /// What a generated dispatcher needs to know of it.
    pub fn state(&self) -> SessionState {
        SessionState {
            minor: self.minor,
            remote: self.remote,
        }
    }
}

/// What a new session is to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opening {
    pub of: Of,
    pub minor: u16,
    pub granted: MethodSet,
    pub object: Object,
    pub remote: bool,
    /// It is bound on a grant of a network server's, which says for which
    /// node, with `session_exported`.
    pub bound_for_peer: bool,
    pub role: Option<u32>,
    pub label: Label,
}

/// A new badge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened<C> {
    pub session: SessionId,
    pub badge: Badge,
    /// The copy to give away, with only the rights its session needs. The
    /// caller sends it, then deletes it.
    pub cap: C,
}

/// A bound on sessions, badges or streams that a client reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    /// `aspis.rpc` 1.0 names no limit of a grant, so a bind past it names
    /// `sessions`, and a dup `badges_per_session`.
    pub kind: LimitKind,
    pub maximum: u32,
}

impl Limit {
    pub fn error(self) -> RpcError<'static> {
        RpcError::ResourceLimit(detail::ResourceLimit {
            limit: self.kind,
            maximum: self.maximum,
            unknown_: Unknown::default(),
        })
    }
}

/// Why a badge wasn't made. Nothing was kept.
#[derive(Debug, Clone, PartialEq)]
pub enum NotMade {
    Limit(Limit),
    /// The kernel's answer.
    Port(LocalError),
    /// The badge is no live session's.
    NotLive,
    /// The server asked for a session of an interface that it doesn't
    /// serve, or with no method.
    NotServed,
    /// The method has made as many sessions as a reply can give.
    TooMany,
}

/// Why a badge can't be used from another node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotExported {
    /// The badge is no live session's.
    NotLive,
    /// Its interface is `[local]` or `[kernel]`, so no other node ever
    /// reaches it (ADR 0066, rule 4). The grant minter's is.
    Local,
}

/// Whose message a badge brings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    Session(SessionId),
    Grant(GrantId),
    /// The kernel's, about the object the server registered under this
    /// value.
    Kernel(u64),
    /// Nobody's now. The reason is known for the last badge an index had,
    /// and otherwise `unknown`.
    Ended(SessionEnd),
}

/// What a `session_close` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    /// The badge was no session's.
    NotLive,
    /// Its session goes on with its other badges.
    Badge,
    /// It was the session's last.
    Session,
}

/// What depends on a badge or a session outside the [`Registry`]: cached
/// answers and marks, and streams. Whoever keeps them gives back what they
/// were charged for.
pub trait Attached<P: Port, const A: usize> {
    /// The badge is gone, or its holder is: nobody sends its request IDs
    /// again. Drops its cached answers and marks.
    fn drop_badge(&mut self, badge: Badge, payer: Payer, accounts: &mut Accounts<A>, port: &P);

    /// The session ended, and its badges are gone. Ends its streams, and
    /// advances the eventcount of each, so that a client that waits wakes
    /// and finds out (ADR 0066, rule 10).
    fn end_session(
        &mut self,
        session: SessionId,
        why: SessionEnd,
        payer: Payer,
        accounts: &mut Accounts<A>,
        port: &P,
    );
}

/// A live badge.
#[derive(Debug)]
struct BadgeRow<C> {
    session: SessionId,
    /// The rights it was given with. Every copy that goes out later, from
    /// `session_dup` or in a replayed reply, has these, and never the kept
    /// copy's, which include read.
    rights: Rights,
    /// Another node uses it, so an answer on it may be lost after the
    /// network server has it.
    exported: bool,
    /// Which node, if whoever said so is believed.
    peer: Option<[u8; 32]>,
    origin: Origin,
    kept: C,
}

/// Where a badge came from, in two octets: every server has a row for each badge,
/// and some have room for no more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Origin(u16);

impl Origin {
    /// It came with the session.
    const SESSION: Origin = Origin(u16::MAX);
    /// `session_dup`.
    const DUP: Origin = Origin(u16::MAX - 1);

    /// `session_dup` on a loan, or on a copy of one: the badge at this index, whose
    /// origin is [`DUP`](Origin::DUP). It ends with that one.
    fn loan(index: usize) -> Origin {
        const { assert!(MAX_INDEXES < Origin::DUP.0 as usize) };
        Origin(index as u16)
    }

    /// The index of the loan that it ends with.
    fn lent(self) -> Option<usize> {
        (self.0 < Origin::DUP.0).then_some(self.0.into())
    }
}

/// A server's grants, sessions and badges, for up to `G` grants, `A`
/// accounts and `N` badges.
#[derive(Debug)]
pub struct Registry<C, const G: usize, const A: usize, const N: usize> {
    pub(crate) served: &'static [Served],
    pub(crate) grants: [Option<Grant<C>>; G],
    grant_rows: u8,
    badges_per_session: u8,
    /// The server takes sessions that are used from other nodes.
    takes_remote: bool,
    /// The minor of `aspis.bind` that the server speaks.
    bind_minor: u16,
    /// Whose room is whose. The reply cache and the streams charge it too.
    pub accounts: Accounts<A>,
    sessions: [Option<Session>; N],
    /// How many sessions have opened: the last one's number.
    opened: u64,
    badges: [Option<BadgeRow<C>>; N],
    /// Why each index's last badge ended.
    ended: [SessionEnd; N],
    indexes: Indexes<N>,
    /// The last badges given out, with the copies to give: how the runtime
    /// tells, when a reply carries one, whose it is ([`Registry::given`]).
    given: [Option<(Badge, C)>; MAX_CAPS as usize],
}

impl<C: Clone + 'static, const G: usize, const A: usize, const N: usize> Registry<C, G, A, N> {
    /// An empty registry, for limits that add up. `tables` gives the
    /// lengths of the server's other tables; this one's own are its const
    /// arguments.
    ///
    /// `epoch` must differ from that of every earlier run of the server on
    /// the same endpoint ([`Indexes::new`]).
    pub fn new(
        limits: &Limits,
        timing: &Timing,
        tables: Tables,
        epoch: u16,
        served: &'static [Served],
    ) -> Result<Self, NotStarted> {
        let tables = Tables {
            grants: G,
            accounts: A,
            badges: N,
            ..tables
        };
        let shared = check(limits, timing, &tables, served).map_err(NotStarted::Limits)?;
        Ok(Registry {
            served,
            grants: core::array::from_fn(|_| None),
            grant_rows: limits.grants,
            badges_per_session: limits.badges_per_session,
            takes_remote: false,
            bind_minor: 0,
            accounts: Accounts::new(limits, shared),
            sessions: [None; N],
            opened: 0,
            badges: core::array::from_fn(|_| None),
            ended: [SessionEnd::UNKNOWN; N],
            indexes: Indexes::new(epoch).map_err(NotStarted::Epoch)?,
            given: [None, None, None],
        })
    }

    /// Remembers a badge just made, and the copy to give away.
    pub(crate) fn give(&mut self, badge: Badge, cap: C) {
        self.given.rotate_right(1);
        if let Some(g) = self.given.first_mut() {
            *g = Some((badge, cap));
        }
    }

    /// The badges made since the last time.
    pub(crate) fn take_given(&mut self) -> [Option<(Badge, C)>; MAX_CAPS as usize] {
        core::mem::take(&mut self.given)
    }

    /// Whether this request has made as many badges as a reply can give.
    pub(crate) fn gave_all(&self) -> bool {
        self.given.iter().all(Option::is_some)
    }

    /// The badge of a capability that this request made. It makes at most
    /// three, as many as a reply carries.
    pub(crate) fn given(&self, cap: &C) -> Option<Badge>
    where
        C: PartialEq,
    {
        let mut of = self.given.iter().flatten();
        of.find(|(_, c)| c == cap).map(|(b, _)| *b)
    }

    /// The interface a session speaks. None only for one the server doesn't
    /// serve, which no session has.
    pub fn meta(&self, of: Of) -> Option<&'static InterfaceMeta> {
        match of {
            Of::Served(i) => self.served.get(usize::from(i)).map(|s| s.meta),
            Of::Minter => Some(&minter::META),
        }
    }

    pub fn session(&self, id: SessionId) -> Option<&Session> {
        self.sessions.get(usize::from(id.0))?.as_ref()
    }

    /// A badge's session, as it is for a message on that badge: remote if
    /// the badge is used from another node, whatever its other badges are.
    pub fn session_on(&self, badge: Badge) -> Option<(SessionId, Session)> {
        let (_, r) = self.row(badge)?;
        let s = self.session(r.session)?;
        let on = Session {
            remote: s.remote || r.exported,
            peer: r.peer,
            ..*s
        };
        Some((r.session, on))
    }

    /// Lets the server's spawner mint grants for network servers. A server
    /// that never says so refuses them, with `remote_unsupported`.
    pub fn take_remote(&mut self) {
        self.takes_remote = true;
    }

    pub(crate) fn takes_remote(&self) -> bool {
        self.takes_remote
    }

    /// `session_exported`: another node uses this badge from now on, for
    /// good. It only takes from what the badge can do, so whoever has the
    /// badge may say it. The peer is believed only on a session that a
    /// network server bound for one, and the first that is named stays: a
    /// badge that was passed on acts for the node it was bound for.
    pub fn export(&mut self, badge: Badge, peer: [u8; 32]) -> Result<(), NotExported> {
        let (index, r) = self.row(badge).ok_or(NotExported::NotLive)?;
        let s = self.session(r.session).ok_or(NotExported::NotLive)?;
        let believed = s.bound_for_peer;
        if self.meta(s.of).is_none_or(|m| m.local) {
            return Err(NotExported::Local);
        }
        if let Some(Some(r)) = self.badges.get_mut(index) {
            r.exported = true;
            if believed {
                r.peer.get_or_insert(peer);
            }
        }
        Ok(())
    }

    /// The server takes credentials with a bind, and speaks the minor of
    /// `aspis.bind` that has them. It says so before the first grant.
    pub fn take_credentials(&mut self) {
        self.bind_minor = bind::MINOR;
    }

    /// The minor of `aspis.bind` that every bind capability of this server
    /// speaks: 0 for one that takes no credentials (ADR 0072, rule 1).
    pub fn bind_minor(&self) -> u16 {
        self.bind_minor
    }

    /// The rights that a bind capability is given with: grant too, if a bind
    /// may be longer than a message.
    pub(crate) fn grant_rights(&self) -> Rights {
        bind::META.rights_at(self.bind_minor)
    }

    pub fn grant(&self, id: GrantId) -> Option<&Grant<C>> {
        self.grants.get(usize::from(id.0))?.as_ref()
    }

    /// The grant of a number.
    pub fn grant_of(&self, number: u32) -> Option<GrantId> {
        let row = self
            .grants
            .iter()
            .position(|g| g.as_ref().is_some_and(|g| g.number == number))?;
        u8::try_from(row).ok().map(GrantId)
    }

    /// The role of every grant that there is now, by the grants' rows. None is
    /// a row without a grant, or a grant without a role.
    ///
    /// A server that keeps room for each of its clients learns here how many
    /// there are, before one of them has made a call.
    pub fn roles(&self) -> [Option<u32>; G] {
        core::array::from_fn(|i| self.grants.get(i)?.as_ref()?.role)
    }

    /// The account that pays for what a grant's client does.
    pub fn payer_of(&self, id: GrantId) -> Payer {
        Payer::of_grant(id.0)
    }

    /// A free row for a grant, of the rows the limits name.
    pub(crate) fn free_grant(&self) -> Option<GrantId> {
        (0..self.grant_rows)
            .map(GrantId)
            .find(|&id| self.grant(id).is_none())
    }

    pub(crate) fn grant_rows(&self) -> u8 {
        self.grant_rows
    }

    /// Whether an account has a live session of the interface at this place
    /// in the served list. **A server isn't told when a session ends** (its
    /// authorizer is), so one that keeps something for a client between its
    /// calls asks after each message, and lets go of it.
    pub fn has_session(&self, payer: Payer, served: u8) -> bool {
        let mut all = self.sessions.iter().flatten();
        all.any(|s| s.payer == payer && s.of == Of::Served(served))
    }

    /// The numbers of the live sessions of the interface at this place in the
    /// served list that grants with this role have, in no order
    /// ([`Session::number`]). For a server that keeps something for one of
    /// them alone, and has to let go of it as soon as that ends or another
    /// begins ([`Registry::has_session`]).
    pub fn numbers(&self, served: u8, role: u32) -> impl Iterator<Item = u64> + '_ {
        let all = self.sessions.iter().flatten();
        all.filter(move |s| s.of == Of::Served(served) && s.role == Some(role))
            .map(|s| s.number)
    }

    /// Whether anybody has a live session of the interface at this place in the
    /// served list on this object, whoever pays for it. It is
    /// [`has_session`](Registry::has_session) for a server that keeps
    /// something for each object and gives all their sessions on one account:
    /// the sessions that a method makes are on its caller's.
    pub fn has_session_on(&self, object: &Object, served: u8) -> bool {
        let mut all = self.sessions.iter().flatten();
        all.any(|s| s.object == *object && s.of == Of::Served(served))
    }

    /// The session with this number, if this account pays for it.
    pub(crate) fn numbered(&self, payer: Payer, number: u64) -> Option<(SessionId, &Session)> {
        let mut all = (0u16..).map(SessionId).zip(&self.sessions);
        all.find_map(|(id, s)| {
            let s = s.as_ref()?;
            (s.number == number && s.payer == payer).then_some((id, s))
        })
    }

    /// Whose message this badge brings. It is looked up before anything
    /// else of the message is read.
    pub fn lookup(&self, badge: Badge) -> Lookup {
        match badge.kind() {
            Some(BadgeKind::Session { .. }) => match self.row(badge) {
                Some((_, r)) => Lookup::Session(r.session),
                None => Lookup::Ended(self.why(badge)),
            },
            Some(BadgeKind::Grant(n)) => match self.grant_of(n) {
                Some(g) => Lookup::Grant(g),
                None => Lookup::Ended(SessionEnd::UNKNOWN),
            },
            Some(BadgeKind::Kernel(v)) => Lookup::Kernel(v),
            None => Lookup::Ended(SessionEnd::UNKNOWN),
        }
    }

    fn row(&self, badge: Badge) -> Option<(usize, &BadgeRow<C>)> {
        let State::Live(i) = self.indexes.state(badge) else {
            return None;
        };
        let i = usize::from(i);
        Some((i, self.badges.get(i)?.as_ref()?))
    }

    fn why(&self, badge: Badge) -> SessionEnd {
        match self.indexes.state(badge) {
            State::Last(i) => self.ended.get(usize::from(i)).copied(),
            _ => None,
        }
        .unwrap_or(SessionEnd::UNKNOWN)
    }

    /// Opens a session, and makes its first badge. `asked_by`: as in
    /// [`Port::mint`].
    pub fn open<P: Port<Cap = C>>(
        &mut self,
        payer: Payer,
        asked_by: Option<Payer>,
        o: Opening,
        port: &P,
    ) -> Result<Opened<C>, NotMade> {
        let meta = self.meta(o.of).ok_or(NotMade::NotServed)?;
        let opened = self.add_badge(
            payer,
            asked_by,
            None,
            meta.rights_at(o.minor),
            LimitKind::SESSIONS,
            port,
        )?;
        // It can't run out.
        self.opened = self.opened.saturating_add(1);
        if let Some(s) = self.sessions.get_mut(usize::from(opened.session.0)) {
            *s = Some(Session {
                number: self.opened,
                of: o.of,
                minor: o.minor,
                granted: o.granted,
                object: o.object,
                remote: o.remote,
                peer: None,
                bound_for_peer: o.bound_for_peer,
                within: None,
                payer,
                badges: 1,
                role: o.role,
                label: o.label,
            });
        }
        Ok(opened)
    }

    /// Makes a session that no bind asked for, such as a process's session
    /// to its manager (ADR 0072, rule 4). It speaks the highest minor the
    /// server serves, since no bind fixed one: a client may send a newer
    /// field, which is refused with nothing run (rule 1; ADR 0065, rule 11).
    /// `asked_by`: as in [`Port::mint`].
    #[allow(clippy::too_many_arguments)]
    pub fn issue<P: Port<Cap = C>>(
        &mut self,
        payer: Payer,
        asked_by: Option<Payer>,
        served: u8,
        groups: Groups,
        object: Object,
        remote: bool,
        label: &str,
        port: &P,
    ) -> Result<Opened<C>, NotMade> {
        let s = self
            .served
            .get(usize::from(served))
            .ok_or(NotMade::NotServed)?;
        let minor = s.highest_minor;
        let granted = MethodSet::of(s.meta, minor, groups);
        if granted.is_empty() {
            return Err(NotMade::NotServed);
        }
        let o = Opening {
            of: Of::Served(served),
            minor,
            granted,
            object,
            remote,
            bound_for_peer: false,
            role: None,
            label: Label::new(label),
        };
        self.open(payer, asked_by, o, port)
    }

    /// Ties a session that a request made to the badge that the request came on,
    /// if that is a copy (`session_dup`): it ends with that badge, whoever
    /// closes it, and however. On the badge that came with the session it is
    /// tied to nothing: the client bound that one itself, and closes what it
    /// opened itself too.
    ///
    /// **Through a session that is tied itself,** the new one is tied to the same
    /// badge as that. A client that goes down a path closes each session on the
    /// way once it has the next one, and that mustn't end what it opened last. So
    /// no session is ever tied to a badge of a tied one.
    ///
    /// **On a copy that a borrower made of its loan** it is tied to the loan, and
    /// not to that copy ([`Registry::dup`]).
    pub(crate) fn tie(&mut self, id: SessionId, through: SessionId, badge: Badge) {
        let copy = self.row(badge).and_then(|(_, r)| match r.origin {
            Origin::SESSION => None,
            Origin::DUP => Some(badge),
            loan => self.indexes.live_at(loan.lent()?),
        });
        let within = self.session(through).and_then(|s| s.within);
        let within = within.or(copy.and_then(|b| NonZeroU64::new(b.0)));
        if let Some(Some(s)) = self.sessions.get_mut(id.index()) {
            s.within = within;
        }
    }

    /// Makes the session that mints this server's grants, for the server's
    /// spawner and nobody else (ADR 0072, rule 5). It speaks the newest
    /// minor this runtime knows, as a bind capability does.
    pub fn issue_minter<P: Port<Cap = C>>(&mut self, port: &P) -> Result<Opened<C>, NotMade> {
        let o = Opening {
            of: Of::Minter,
            minor: minter::MINOR,
            granted: MethodSet::of(&minter::META, minter::MINOR, Groups::All),
            object: Object::Unnamed,
            remote: false,
            bound_for_peer: false,
            role: None,
            label: Label::new("grant minter"),
        };
        self.open(Payer::SERVER, None, o, port)
    }

    /// `session_dup`: another badge of the same session, with the rights of
    /// the one it was asked on. It is as remote as that one, since whoever
    /// asked for it is where that one is used.
    ///
    /// If this server's copies are `loans`, a copy of a copy ends with the first
    /// one, which somebody lent ([`Service::copies_are_loans`](
    /// crate::server::Service::copies_are_loans)). Otherwise each lasts by itself.
    pub fn dup<P: Port<Cap = C>>(
        &mut self,
        badge: Badge,
        loans: bool,
        port: &P,
    ) -> Result<Opened<C>, NotMade> {
        let (index, r) = self.row(badge).ok_or(NotMade::NotLive)?;
        let (session, rights) = (r.session, r.rights);
        let origin = match r.origin {
            Origin::SESSION => Origin::DUP,
            Origin::DUP if loans => Origin::loan(index),
            Origin::DUP => Origin::DUP,
            loan => loan,
        };
        let (exported, peer) = (r.exported, r.peer);
        let s = self.session(session).ok_or(NotMade::NotLive)?;
        let payer = s.payer;
        if s.badges >= self.badges_per_session {
            return Err(NotMade::Limit(Limit {
                kind: LimitKind::BADGES_PER_SESSION,
                maximum: self.badges_per_session.into(),
            }));
        }
        let opened = self.add_badge(
            payer,
            Some(payer),
            Some(session),
            rights,
            LimitKind::BADGES_PER_SESSION,
            port,
        )?;
        if let Some(Some(s)) = self.sessions.get_mut(usize::from(session.0)) {
            s.badges += 1;
        }
        if let State::Live(i) = self.indexes.state(opened.badge)
            && let Some(Some(r)) = self.badges.get_mut(usize::from(i))
        {
            r.exported = exported;
            r.peer = peer;
            r.origin = origin;
        }
        Ok(opened)
    }

    /// Another copy of a live badge or a grant, for a replayed reply that
    /// gave it: with exactly the rights it was first given with. None once
    /// it has ended.
    pub fn copy_of<P: Port<Cap = C>>(
        &self,
        badge: Badge,
        port: &P,
    ) -> Option<Result<C, LocalError>> {
        match self.lookup(badge) {
            Lookup::Session(_) => {
                let (_, r) = self.row(badge)?;
                Some(port.copy(&r.kept, r.rights))
            }
            Lookup::Grant(g) => Some(port.copy(&self.grant(g)?.kept, self.grant_rights())),
            Lookup::Kernel(_) | Lookup::Ended(_) => None,
        }
    }

    /// Charges for a badge and makes it, in a session's free row when it is
    /// a new session's. `kind` is what a refusal names.
    fn add_badge<P: Port<Cap = C>>(
        &mut self,
        payer: Payer,
        asked_by: Option<Payer>,
        session: Option<SessionId>,
        rights: Rights,
        kind: LimitKind,
        port: &P,
    ) -> Result<Opened<C>, NotMade> {
        let limit = |maximum| NotMade::Limit(Limit { kind, maximum });
        self.accounts
            .charge(payer, Kind::Badge, 1)
            .map_err(|e: Short| limit(e.maximum()))?;
        // Every session has a badge, so there are rows as long as there are
        // indexes. Those run out only once some are retired.
        let session = session.or_else(|| {
            let free = self.sessions.iter().position(Option::is_none)?;
            u16::try_from(free).ok().map(SessionId)
        });
        let made = match session.and_then(|s| Some((s, self.indexes.take()?))) {
            None => Err(limit(N as u32)),
            Some((session, (i, badge))) => {
                let made = self.make(
                    usize::from(i),
                    badge,
                    session,
                    rights,
                    (payer, asked_by),
                    port,
                );
                if made.is_err() {
                    self.indexes.release(badge);
                }
                made
            }
        };
        if made.is_err() {
            self.accounts.release(payer, Kind::Badge, 1);
        }
        made
    }

    fn make<P: Port<Cap = C>>(
        &mut self,
        index: usize,
        badge: Badge,
        session: SessionId,
        rights: Rights,
        (payer, asked_by): (Payer, Option<Payer>),
        port: &P,
    ) -> Result<Opened<C>, NotMade> {
        let kept = port.mint(badge, asked_by).map_err(NotMade::Port)?;
        let cap = match port.copy(&kept, rights) {
            Ok(c) => c,
            Err(e) => {
                port.release_badge(kept, payer);
                return Err(NotMade::Port(e));
            }
        };
        if let Some(r) = self.badges.get_mut(index) {
            *r = Some(BadgeRow {
                session,
                rights,
                exported: false,
                peer: None,
                origin: Origin::SESSION,
                kept,
            });
        }
        self.give(badge, cap.clone());
        Ok(Opened {
            session,
            badge,
            cap,
        })
    }

    /// `session_close`: releases this badge, and no other but the copies that end
    /// with it ([`Registry::dup`]). The session ends with its last.
    pub fn close_badge<P: Port<Cap = C>, T: Attached<P, A>>(
        &mut self,
        badge: Badge,
        port: &P,
        attached: &mut T,
    ) -> Closed {
        let Some((index, r)) = self.row(badge) else {
            return Closed::NotLive;
        };
        let id = r.session;
        let lent = Origin::loan(index);
        let of_it = |r: &&BadgeRow<C>| r.origin == lent;
        // At most as many as a session has badges.
        let gone = 1 + self.badges.iter().flatten().filter(of_it).count() as u8;
        match self.session(id) {
            None => Closed::NotLive,
            Some(s) if s.badges <= gone => {
                self.end_session(id, SessionEnd::CLOSED, port, attached);
                Closed::Session
            }
            Some(s) => {
                let payer = s.payer;
                self.release(index, payer, SessionEnd::CLOSED, port, attached);
                for i in 0..N {
                    if let Some(Some(r)) = self.badges.get(i)
                        && r.origin == lent
                    {
                        self.release(i, payer, SessionEnd::CLOSED, port, attached);
                    }
                }
                if let Some(Some(s)) = self.sessions.get_mut(usize::from(id.0)) {
                    s.badges -= gone;
                }
                Closed::Badge
            }
        }
    }

    /// Ends a session: releases every badge of it, then ends what else
    /// hangs on it. False when there is none.
    pub fn end_session<P: Port<Cap = C>, T: Attached<P, A>>(
        &mut self,
        id: SessionId,
        why: SessionEnd,
        port: &P,
        attached: &mut T,
    ) -> bool {
        let Some(payer) = self.session(id).map(|s| s.payer) else {
            return false;
        };
        for i in 0..N {
            if let Some(Some(r)) = self.badges.get(i)
                && r.session == id
            {
                self.release(i, payer, why, port, attached);
            }
        }
        attached.end_session(id, why, payer, &mut self.accounts, port);
        if let Some(s) = self.sessions.get_mut(usize::from(id.0)) {
            *s = None;
        }
        true
    }

    /// Ends every session an account pays for, and returns how many.
    pub fn end_sessions_of<P: Port<Cap = C>, T: Attached<P, A>>(
        &mut self,
        payer: Payer,
        why: SessionEnd,
        port: &P,
        attached: &mut T,
    ) -> u16 {
        self.end_sessions(|s| s.payer == payer, why, port, attached)
    }

    /// Ends every session of the interface at this place in the served list on
    /// this object, whoever pays for them, and returns how many. The object is
    /// gone, and its sessions would keep their rows and their part of the
    /// accounts for as long as their holders like.
    pub fn end_sessions_on<P: Port<Cap = C>, T: Attached<P, A>>(
        &mut self,
        object: &Object,
        served: u8,
        why: SessionEnd,
        port: &P,
        attached: &mut T,
    ) -> u16 {
        let on = |s: &Session| s.object == *object && s.of == Of::Served(served);
        self.end_sessions(on, why, port, attached)
    }

    fn end_sessions<P: Port<Cap = C>, T: Attached<P, A>>(
        &mut self,
        which: impl Fn(&Session) -> bool,
        why: SessionEnd,
        port: &P,
        attached: &mut T,
    ) -> u16 {
        let mut n = 0;
        for i in 0..N {
            let id = SessionId(i as u16);
            if self.session(id).is_some_and(&which) {
                self.end_session(id, why, port, attached);
                n += 1;
            }
        }
        n
    }

    /// Ends every session bound through a grant, whose client is gone, and
    /// keeps the grant for the client's next run (ADR 0066, rule 5). Returns
    /// how many there were.
    ///
    /// The answers to its binds go too. Only that client could send their
    /// request IDs again, and the next one has another prefix, so nothing
    /// runs twice. If they stayed, a client that died while it was binding
    /// would fill the grant's part of the cache, and its next run couldn't
    /// bind.
    pub fn end_grant<P: Port<Cap = C>, T: Attached<P, A>>(
        &mut self,
        id: GrantId,
        port: &P,
        attached: &mut T,
    ) -> u16 {
        let Some(badge) = self.grant(id).map(|g| Badge::grant(g.number)) else {
            return 0;
        };
        let payer = Payer::of_grant(id.0);
        let n = self.end_sessions_of(payer, SessionEnd::REVOKED, port, attached);
        attached.drop_badge(badge, payer, &mut self.accounts, port);
        n
    }

    /// Whether [`Registry::end_given`] ends this badge: one of a session, or
    /// the badge of a grant that allows nothing.
    ///
    /// Who mints a grant knows its number, and a client may hold the grant from
    /// before the server's last start (ADR 0082, rule 4). So one that was
    /// allowed something after its mint has a use, whoever got the answer.
    pub(crate) fn may_end(&self, badge: Badge) -> bool {
        match self.lookup(badge) {
            Lookup::Session(_) => true,
            Lookup::Grant(id) => self
                .grant(id)
                .is_some_and(|g| g.allows.iter().all(Option::is_none)),
            _ => false,
        }
    }

    /// Ends what an answer gave and nobody has, if it [may](Self::may_end): a
    /// badge, or a grant that was just minted. A grant's row and number are
    /// free again then.
    pub(crate) fn end_given<P: Port<Cap = C>, T: Attached<P, A>>(
        &mut self,
        badge: Badge,
        port: &P,
        attached: &mut T,
    ) {
        if !self.may_end(badge) {
            return;
        }
        let Lookup::Grant(id) = self.lookup(badge) else {
            self.close_badge(badge, port, attached);
            return;
        };
        // Nobody bound with it, since it allows nothing. But a bind that was
        // refused may have left its answer, and the row's next grant mustn't
        // have that.
        self.end_grant(id, port, attached);
        if let Some(g) = self
            .grants
            .get_mut(usize::from(id.0))
            .and_then(Option::take)
        {
            port.release_badge(g.kept, Payer::SERVER);
        }
    }

    /// Releases the badge at a live index.
    fn release<P: Port<Cap = C>, T: Attached<P, A>>(
        &mut self,
        index: usize,
        payer: Payer,
        why: SessionEnd,
        port: &P,
        attached: &mut T,
    ) {
        let Some(r) = self.badges.get_mut(index).and_then(Option::take) else {
            return;
        };
        let Some(badge) = self.indexes.live_at(index) else {
            return;
        };
        port.release_badge(r.kept, payer);
        attached.drop_badge(badge, payer, &mut self.accounts, port);
        self.indexes.release(badge);
        if let Some(e) = self.ended.get_mut(index) {
            *e = why;
        }
        self.accounts.release(payer, Kind::Badge, 1);
        // What is tied to it goes too. Nothing is tied to a badge of those, so
        // this goes one level deep.
        let gone = NonZeroU64::new(badge.0);
        self.end_sessions(
            |s| s.within.is_some() && s.within == gone,
            why,
            port,
            attached,
        );
    }
}

/// Why a server didn't start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotStarted {
    Limits(StartError),
    Epoch(EpochSpent),
}
