// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A server's runtime, without its I/O: [`Core::on_message`] takes one
//! message from the endpoint and says what to answer (ADR 0064; ADR 0066;
//! ADR 0071; ADR 0072; docs/design/call-language.md).
//!
//! Every message from a client is answered, whatever it is. A client that
//! calls waits, and the kernel lets a server receive again only once it has
//! answered or given up the reply object. The server can't tell a call from
//! a send, so it answers a one-way message too, with an empty reply, which
//! the kernel drops when nobody waits.
//!
//! The kernel's own messages are the exception: no answer is made up for
//! them, since an answer would resume the thread that the message is about
//! ([`Action::Hold`]).
//!
//! The server itself is a [`Service`]: its generated dispatchers, its
//! objects and its streams. The binds and the grants are the core's.
//!
//! **Long bodies** ([`LongRoom`]). A request's body that came in a memory
//! object is copied, once every check that needs no copy has passed, and
//! only the copy is read. A long answer that isn't kept goes in one of the
//! server's own buffers, which is chosen and taken back before the method
//! runs ([`crate::loans`]). So a client whose answer has no place is
//! refused, and nothing ran. A kept answer has memory of its own
//! ([`Port::spill`]).

use aspis_interfaces::aspis::bind::{grants::v1 as minter, v1 as bind};
use idl_rt::{
    cap::{CapIn, Rights},
    channel::{
        CapOps, CapsOut, Deadline, Outgoing as Out, Refusal, Request, Responder, SessionState,
    },
    envelope,
    error::{Disposition, LocalError, Outcome, RpcError},
    meta::{CapType, Identity, InterfaceMeta, MethodMeta},
    rpc::v1::{errors::detail, types::SessionEnd},
    view::Unknown,
    wire::{EncodeCx, EncodeError, Writer},
};

use crate::{
    Error, MAX_CAPS, MAX_INLINE, MAX_MESSAGE, VERSION,
    accounts::{Accounts, Payer},
    authorize::{Authorizer, Binder, GoesOn, Objects},
    badge::Badge,
    cache::{self, Cache, ConfirmToken, Full, Kept, KeptCaps, Key, Lookup as Known, Slot, digest},
    grants::{Allowed, Groups, Minter, NotMinted},
    header::{Answer, Info, Message, Request as Asked, RequestId, ResponseHead},
    limits::{
        Caching, Limits, Served, StartError, Table, Tables, Timing, Worst, caching, check_kernel,
    },
    loans::{Loan, MAX_LOANS, pick},
    port::{Port, Unread},
    protocol::{ProtocolMethod, ProtocolReply, ProtocolRequest, is_protocol},
    session::{
        Attached, GrantId, Limit, Lookup, MethodSet, NotExported, NotMade, NotStarted, Object, Of,
        Opened, Registry, Session, SessionId,
    },
    spill::SpillRef,
    stream::{BatchWriter, EndReason, StreamEnd},
    streams::{Named, Pulled, Source, StreamTable},
};

/// How long a duplicate of a request that still runs is told to wait, in
/// nanoseconds: 1 ms (ADR 0071, rule 3). The runtime can't tell when a
/// method will end, and a retry that comes too early only waits again.
const RUNNING_RETRY: u64 = 1_000_000;

/// What the runtime serves for a server: everything but the binds, the
/// grants and the protocol's own methods.
pub trait Service<C: Clone + 'static>: Source {
    /// The objects a bind may name.
    fn objects(&self) -> &dyn Objects;

    /// Answers a request on a session of the interface at place `served` in
    /// the list the server started with, by calling its generated
    /// `dispatch`. The runtime has looked the method up in the interface's
    /// metadata, so it is one that the session has.
    fn dispatch(
        &mut self,
        host: &mut dyn Host<C>,
        served: u8,
        req: Request<'_, C>,
        resp: &mut dyn Responder<Cap = C>,
    );

    /// Whether a copy of a session (`session_dup`) is a loan: whoever made it gave
    /// it to somebody, and closes it when that one has ended. Then a copy that the
    /// borrower makes of it ends with it too. Nobody would close that one otherwise,
    /// since only the borrower had it, and it would hold a part of the lender's
    /// account.
    ///
    /// So a server says yes whose sessions are lent to programs that nobody trusts,
    /// as the desktop manager lends a person's. With any other one, each copy lasts
    /// until its own holder closes it (ADR 0066, rule 5).
    fn copies_are_loans(&self) -> bool {
        false
    }

    /// The interface that the kernel speaks about the object registered
    /// under this value ([`Badge::kernel`]). None for a value that isn't
    /// registered.
    fn kernel_interface(&self, value: u64) -> Option<&'static InterfaceMeta> {
        let _ = value;
        None
    }

    /// Answers a message the kernel sent, or leaves it unanswered, by
    /// calling the interface's generated `dispatch`.
    fn kernel(&mut self, value: u64, req: Request<'_, C>, resp: &mut dyn Responder<Cap = C>) {
        let _ = (value, req, resp);
    }
}

/// What a method may ask of the runtime while it runs.
pub trait Host<C> {
    /// The session the request came on.
    fn session(&self) -> &Session;

    /// Opens a stream on that session, and returns its ID for the opening
    /// reply. The runtime keeps the eventcount, which needs read and write,
    /// and deletes it when the stream ends ([`Source::ended`]); the server
    /// advances it once for each item. When this refuses, the eventcount is
    /// still the server's. A method that fails after it opened a stream
    /// closes it itself ([`close_stream`](Host::close_stream)).
    fn open_stream(&mut self, cookie: u64, eventcount: C) -> Result<u32, Limit>;

    /// Ends a stream of the session.
    fn close_stream(&mut self, stream: u32);

    /// Makes a session for the reply to give, with `CapArg::Move`. The
    /// caller's account pays for it. One that the reply doesn't give ends
    /// when the method returns, and the runtime deletes the capability. A
    /// request can make three, as many as a reply can give.
    fn issue(&mut self, session: Issue<'_>) -> Result<C, NotMade>;

    /// The same, for a session that one client may lend to another, with a copy
    /// (`session_dup`). If the request came on such a copy, the new session ends
    /// with that copy. Through a session that is tied so itself, the new one is
    /// tied to the same copy. On a session that the client bound itself it is as
    /// [`issue`](Host::issue).
    ///
    /// Whoever lent the copy closes it when the other has ended. What that one
    /// opened through it would stay otherwise: nobody else has those
    /// capabilities. A server that does this says yes in
    /// [`copies_are_loans`](Service::copies_are_loans) too, or a borrower's copy
    /// of its copy would hold them.
    fn issue_within(&mut self, session: Issue<'_>) -> Result<C, NotMade>;
}

/// A session that no bind asked for. It speaks the highest minor the server
/// serves of its interface (ADR 0072, rule 1), so nothing here names one.
#[derive(Debug, Clone, Copy)]
pub struct Issue<'a> {
    /// The interface, by its place in the list the server started with.
    pub served: u8,
    pub groups: Groups,
    pub object: Object,
    pub label: &'a str,
}

/// A message from the endpoint.
#[derive(Debug)]
pub struct Incoming<'a, C> {
    pub badge: u64,
    pub octets: &'a [u8],
    /// The capabilities that came, a spilled body's memory object the last.
    pub caps: &'a [CapIn<C>],
    pub long: LongRoom<'a>,
}

/// What long messages need. The program owns it, and hands the same over
/// with every message.
#[derive(Debug)]
pub struct LongRoom<'a> {
    /// The server's private copy of a request's body: as long as the
    /// longest that a method takes.
    pub room: &'a mut [u8],
    /// Who has each buffer, in the port's order: 255 of them at most.
    pub loans: &'a mut [Loan],
    /// The buffers: how many there are, how many each client account keeps,
    /// and the most that it may have.
    pub shares: Table,
}

impl LongRoom<'_> {
    /// Nothing, for a server without long messages. A method that needs
    /// some of it is refused.
    pub fn none() -> LongRoom<'static> {
        LongRoom {
            room: &mut [],
            loans: &mut [],
            shares: Table {
                total: 0,
                floor: 0,
                max: 0,
            },
        }
    }
}

/// The buffers, for one message on a badge.
struct Lender<'l> {
    loans: &'l mut [Loan],
    shares: Table,
    clients: u16,
    payer: Payer,
    badge: Badge,
}

impl Lender<'_> {
    /// Which buffer the badge may have now, or how long until it may have
    /// one, if a wait helps.
    fn pick<C: Clone + 'static, const G: usize, const A: usize, const N: usize>(
        &self,
        registry: &Registry<C, G, A, N>,
        timing: &Timing,
        now: u64,
    ) -> Result<u8, Refusal> {
        let alive = |b| !matches!(registry.lookup(b), Lookup::Ended(_));
        let (payer, badge) = (self.payer, self.badge);
        pick(
            self.loans,
            &self.shares,
            self.clients,
            payer,
            badge,
            now,
            alive,
        )
        .map_err(|wait| Refusal::Overloaded {
            retry_after: wait.map(|w| timing.nanoseconds(w)),
        })
    }

    /// Takes a buffer back for the badge's next long body. One that can't be
    /// taken back is lost, and the next is tried.
    fn take<P: Port, const G: usize, const A: usize, const N: usize>(
        &mut self,
        registry: &Registry<P::Cap, G, A, N>,
        timing: &Timing,
        port: &P,
    ) -> Result<u8, Refusal> {
        let now = port.now();
        for _ in 0..self.loans.len().min(MAX_LOANS) {
            let i = self.pick(registry, timing, now)?;
            let ready = port.ready(i);
            self.set(i, if ready { Loan::Free } else { Loan::Lost });
            if ready {
                return Ok(i);
            }
        }
        Err(Refusal::Overloaded { retry_after: None })
    }

    /// The buffer holds a body of this many octets for the badge, from now
    /// on.
    fn lent<P: Port>(&mut self, i: u8, octets: u32, timing: &Timing, port: &P) {
        let until = port.now().saturating_add(timing.loan(octets));
        let (payer, badge) = (self.payer, self.badge);
        self.set(
            i,
            Loan::Lent {
                payer,
                badge,
                until,
            },
        );
    }

    fn set(&mut self, i: u8, l: Loan) {
        if let Some(row) = self.loans.get_mut(usize::from(i)) {
            *row = l;
        }
    }
}

/// Where an answer goes that is too long for a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Long {
    /// Nowhere: it isn't one that may be so long.
    Never,
    /// To a memory object of its own, since the answer is kept.
    Kept,
    /// To this buffer, which is ready.
    Buffer(u8),
}

/// An answer to send.
#[derive(Debug, PartialEq, Eq)]
pub struct Outgoing<'b, C> {
    pub octets: &'b [u8],
    /// Its capabilities, in list order. Whatever comes of the send, the
    /// caller then deletes them, but for those of `dups`.
    pub caps: [Option<C>; MAX_CAPS as usize],
    /// A bit for each capability, by its place, that is a new badge of
    /// another server's. When nobody received the answer, nobody has those
    /// badges, and the caller closes them ([`Port::close`]). None of an
    /// answer that is kept: a replay gives the same badges.
    pub dups: u8,
    /// What to give [`Core::confirmed`] once the kernel says that the caller
    /// has the answer, or [`Core::unheard`] when it says that nobody has. None
    /// when nobody can tell, or when the answer isn't kept.
    pub confirm: Option<ConfirmToken>,
}

/// What to do about a message.
#[derive(Debug, PartialEq, Eq)]
pub enum Action<'b, C> {
    Answer(Outgoing<'b, C>),
    /// Nothing: the kernel sent it one-way, and waits for no answer.
    Nothing,
    /// The kernel waits for an answer, and the server has none yet. The
    /// reply object stays bound to the message, so the caller receives with
    /// another, and tells [`Core::released_held`] when it answered this one
    /// or gave it up.
    ///
    /// With `stall`, no other is left, and nothing can be received before
    /// one is released.
    Hold {
        stall: bool,
    },
}

/// What a server is, before it starts.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    pub limits: Limits,
    pub timing: Timing,
    /// Unlike that of any earlier run on the same endpoint
    /// ([`Registry::new`]).
    pub epoch: u16,
    pub served: &'static [Served],
    /// The rights of the endpoint capability it receives on.
    pub receive: Rights,
    /// The rights of its reply object capabilities.
    pub reply: Rights,
    /// It answers messages from the kernel that may stay unanswered, such
    /// as faults.
    pub takes_faults: bool,
}

/// What hangs on badges and sessions: the reply cache, the streams, and what
/// the authorizer knows of a session.
#[derive(Debug)]
struct Rest<C, U, const N: usize, const S: usize, const CELLS: usize, const MARKS: usize> {
    cache: Cache<C, CELLS, MARKS>,
    streams: StreamTable<C, S, N>,
    authorizer: U,
}

impl<
    P: Port,
    U: Authorizer,
    const A: usize,
    const N: usize,
    const S: usize,
    const CELLS: usize,
    const MARKS: usize,
> Attached<P, A> for Rest<P::Cap, U, N, S, CELLS, MARKS>
{
    fn drop_badge(&mut self, badge: Badge, _: Payer, accounts: &mut Accounts<A>, port: &P) {
        self.cache.drop_badge(badge, accounts, port);
    }

    fn end_session(
        &mut self,
        session: SessionId,
        _: SessionEnd,
        _: Payer,
        accounts: &mut Accounts<A>,
        port: &P,
    ) {
        self.streams.end_session(session, accounts, port);
        self.authorizer.ended(session);
    }
}

/// A server's runtime, for up to `G` grants, `A` accounts, `N` badges, `S`
/// streams, `CELLS` cached answers and `MARKS` one-way requests.
#[derive(Debug)]
pub struct Core<
    C,
    U,
    const G: usize,
    const A: usize,
    const N: usize,
    const S: usize,
    const CELLS: usize,
    const MARKS: usize,
> {
    registry: Registry<C, G, A, N>,
    rest: Rest<C, U, N, S, CELLS, MARKS>,
    timing: Timing,
    budget: u8,
    spares: u8,
    /// How many accounts there are but the server's own.
    clients: u16,
    /// Reply objects that a kernel message holds.
    held: u8,
    /// The new badges of this server's own in the last answer, when it isn't
    /// kept.
    gave: [Option<Badge>; MAX_CAPS as usize],
    /// Nobody got that answer.
    lost: bool,
}

/// An error to answer with.
enum No {
    Refusal(Refusal),
    Error(LocalError),
}

impl From<Refusal> for No {
    fn from(r: Refusal) -> No {
        No::Refusal(r)
    }
}

impl From<Error> for No {
    fn from(e: Error) -> No {
        No::Refusal(match e {
            Error::Version => Refusal::ProtocolUnsupported { highest: VERSION },
            Error::TooLarge => Refusal::TooLarge { limit: MAX_MESSAGE },
            _ => Refusal::Malformed,
        })
    }
}

/// What the buffer holds, to be sent.
struct Ready<C> {
    len: usize,
    caps: [Option<C>; MAX_CAPS as usize],
    /// [`Outgoing::dups`].
    dups: u8,
    confirm: Option<ConfirmToken>,
}

impl<C> Ready<C> {
    fn plain(len: usize) -> Self {
        Ready {
            len,
            caps: [None, None, None],
            dups: 0,
            confirm: None,
        }
    }
}

enum Step<C> {
    Answer(Ready<C>),
    Nothing,
    Hold,
}

/// Whose request it is, once its badge is known.
#[derive(Clone, Copy)]
#[allow(clippy::large_enum_variant, reason = "there is one, for a moment")]
enum Who {
    Session(SessionId, Session),
    Grant(GrantId),
}

impl<
    C: Clone + PartialEq + 'static,
    U: Authorizer,
    const G: usize,
    const A: usize,
    const N: usize,
    const S: usize,
    const CELLS: usize,
    const MARKS: usize,
> Core<C, U, G, A, N, S, CELLS, MARKS>
{
    /// A server's runtime, if what the server declares adds up.
    pub fn start(c: &Config, authorizer: U) -> Result<Self, NotStarted> {
        check_kernel(&c.limits, c.receive, c.reply, c.takes_faults).map_err(NotStarted::Limits)?;
        let tables = Tables {
            grants: G,
            accounts: A,
            badges: N,
            streams: S,
            cells: CELLS,
            marks: MARKS,
        };
        // Cells and streams are named by 16-bit places.
        if CELLS > usize::from(u16::MAX) {
            return Err(NotStarted::Limits(StartError::TableTooShort {
                need: tables,
            }));
        }
        let mut registry = Registry::new(&c.limits, &c.timing, tables, c.epoch, c.served)?;
        if authorizer.word().is_some() {
            registry.take_credentials();
        }
        Ok(Core {
            registry,
            rest: Rest {
                cache: Cache::new(&c.limits),
                streams: StreamTable::new(&c.limits, c.timing.stream_idle),
                authorizer,
            },
            timing: c.timing,
            budget: c.limits.expiry_per_message,
            spares: c.limits.spare_replies,
            clients: c.limits.accounts() - 1,
            held: 0,
            gave: [None; MAX_CAPS as usize],
            lost: false,
        })
    }

    pub fn registry(&self) -> &Registry<C, G, A, N> {
        &self.registry
    }

    pub fn cache(&self) -> &Cache<C, CELLS, MARKS> {
        &self.rest.cache
    }

    pub fn streams(&self) -> &StreamTable<C, S, N> {
        &self.rest.streams
    }

    /// The authorizer that the server started with.
    pub fn authorizer(&self) -> &U {
        &self.rest.authorizer
    }

    /// The same, to tell it something.
    pub fn authorizer_mut(&mut self) -> &mut U {
        &mut self.rest.authorizer
    }

    /// How many reply objects unanswered kernel messages hold.
    pub fn held(&self) -> u8 {
        self.held
    }

    /// Whether a badge is anyone's now.
    pub fn knows(&self, badge: u64) -> bool {
        !matches!(self.registry.lookup(Badge(badge)), Lookup::Ended(_))
    }

    /// The server's sessions may be used from other nodes: its spawner may
    /// mint grants for network servers ([`Registry::take_remote`]). A program
    /// says it once, before it serves.
    ///
    /// **It then keeps every answer on such a session for its full time,**
    /// so each needs a cell for longer. An answer that reached the network
    /// server may still be lost between the nodes, and a repeat of the
    /// request must find it (ADR 0071, rule 4).
    pub fn take_remote(&mut self) {
        self.registry.take_remote();
    }

    /// Makes the session that mints this server's grants
    /// ([`Registry::issue_minter`]).
    pub fn issue_minter<P: Port<Cap = C>>(&mut self, port: &P) -> Result<Opened<C>, NotMade> {
        self.registry.issue_minter(port)
    }

    /// Mints a grant that the server hands out itself ([`Registry::mint_own`]).
    /// Returns the bind capability, which the server keeps, and of which it
    /// makes a copy for each client. A client gets no more with a second copy
    /// than with the first: both are the same grant.
    ///
    /// [`end_grant`](Core::end_grant) ends what was bound with it, and leaves
    /// the grant for the next client.
    pub fn mint_own<P: Port<Cap = C>>(
        &mut self,
        number: u32,
        label: &str,
        allows: &[Allowed],
        port: &P,
    ) -> Result<C, NotMinted> {
        self.registry.mint_own(number, label, allows, port)
    }

    /// Opens an account for sessions that no bind makes
    /// ([`Accounts::open_issued`]).
    pub fn open_account(&mut self) -> Option<Payer> {
        self.registry.accounts.open_issued()
    }

    /// Makes a session that no bind asked for ([`Registry::issue`]).
    pub fn issue<P: Port<Cap = C>>(
        &mut self,
        payer: Payer,
        i: Issue<'_>,
        port: &P,
    ) -> Result<Opened<C>, NotMade> {
        let Issue {
            served,
            groups,
            object,
            label,
        } = i;
        self.registry
            .issue(payer, None, served, groups, object, false, label, port)
    }

    /// Ends every session bound through a grant ([`Registry::end_grant`]).
    /// None when there is no such grant.
    pub fn end_grant<P: Port<Cap = C>, V: Service<C>>(
        &mut self,
        number: u32,
        svc: &mut V,
        port: &P,
    ) -> Option<u16> {
        let id = self.registry.grant_of(number)?;
        let n = self.registry.end_grant(id, port, &mut self.rest);
        self.tell_ended(svc);
        Some(n)
    }

    /// The same for a client that runs no more, whose grant the next one gets: what
    /// it had sent with the grant, and nobody has taken yet, is canceled first. A
    /// thread's send stays in the queue when the thread is stopped, so a bind of
    /// that client would open a session in the next one's account otherwise.
    pub fn clear_grant<P: Port<Cap = C>, V: Service<C>>(
        &mut self,
        number: u32,
        svc: &mut V,
        port: &P,
    ) -> Option<u16> {
        let id = self.registry.grant_of(number)?;
        port.cancel_sends(&self.registry.grant(id)?.kept);
        self.end_grant(number, svc, port)
    }

    /// Ends one session, with all its badges and streams. False when there is
    /// none with this ID.
    pub fn end_session<P: Port<Cap = C>, V: Service<C>>(
        &mut self,
        id: SessionId,
        why: SessionEnd,
        svc: &mut V,
        port: &P,
    ) -> bool {
        let ended = self.registry.end_session(id, why, port, &mut self.rest);
        self.tell_ended(svc);
        ended
    }

    /// Has the authorizer do one piece of what is due, if anything is, and ends
    /// the session that is over ([`Authorizer::tend`]). Returns when the next
    /// is due, which may be past already.
    ///
    /// A server whose authorizer takes credentials calls it between two
    /// messages, and waits for the next no longer than until then: an idle
    /// one still ends its sessions in time.
    pub fn tend<P: Port<Cap = C>, V: Service<C>>(&mut self, svc: &mut V, port: &P) -> Option<u64> {
        let due = self.rest.authorizer.due()?;
        let now = port.now();
        if now < due {
            return Some(due);
        }
        if let Some((id, why)) = self.rest.authorizer.tend(now) {
            self.end_session(id, why, svc, port);
        }
        self.rest.authorizer.due()
    }

    /// Ends every session an account pays for, such as those of a job that
    /// has died.
    pub fn end_sessions_of<P: Port<Cap = C>, V: Service<C>>(
        &mut self,
        payer: Payer,
        svc: &mut V,
        port: &P,
    ) -> u16 {
        let why = SessionEnd::REVOKED;
        let n = self
            .registry
            .end_sessions_of(payer, why, port, &mut self.rest);
        self.tell_ended(svc);
        n
    }

    /// Ends every session on an object that is gone
    /// ([`Registry::end_sessions_on`]). A method can't: it runs on one of the
    /// sessions, so the server asks for this once the message is answered.
    pub fn end_sessions_on<P: Port<Cap = C>, V: Service<C>>(
        &mut self,
        object: &Object,
        served: u8,
        svc: &mut V,
        port: &P,
    ) -> u16 {
        let why = SessionEnd::CLOSED;
        let n = self
            .registry
            .end_sessions_on(object, served, why, port, &mut self.rest);
        self.tell_ended(svc);
        n
    }

    /// The kernel says that the caller has an answer, so no retry of its
    /// request will come.
    pub fn confirmed<P: Port<Cap = C>>(&mut self, t: ConfirmToken, port: &P) -> bool {
        self.rest
            .cache
            .confirmed(t, &mut self.registry.accounts, port)
    }

    /// The kernel says that nobody got the last answer, whose
    /// [`Outgoing::confirm`] this was. So nobody has the sessions, badges and
    /// grants that it gave, and nobody would ever end them.
    ///
    /// They end with a later message, on whoever's time that runs: at the next
    /// one, or for an answer that is kept once no retry can ask for it.
    pub fn unheard(&mut self, t: Option<ConfirmToken>) {
        match t {
            Some(t) => self.rest.cache.unheard(t),
            None => self.lost = true,
        }
    }

    /// Ends the badges that nobody has, and that nobody can ask for again.
    /// `going`: as for [`Cache::take_unheard`].
    fn end_unheard<P: Port<Cap = C>>(&mut self, port: &P, now: u64, going: Option<Badge>) {
        let gave = core::mem::take(&mut self.gave);
        let mut next = core::mem::take(&mut self.lost).then_some(gave);
        while let Some(badges) = next.or_else(|| self.rest.cache.take_unheard(now, going)) {
            next = None;
            for b in badges.into_iter().flatten() {
                self.end_badge(b, port);
            }
        }
    }

    /// Ends a badge that nobody has, after those that nobody got through it.
    ///
    /// Only a client that asks again for an answer it has can have used the
    /// badge, but what it asked for goes too, in whatever order the answers
    /// are kept.
    fn end_badge<P: Port<Cap = C>>(&mut self, badge: Badge, port: &P) {
        loop {
            let live = |b| self.registry.may_end(b);
            let mut last = badge;
            // Each was given later than the one before, so this ends.
            while let Some(b) = self.rest.cache.unheard_through(last, live) {
                last = b;
            }
            self.registry.end_given(last, port, &mut self.rest);
            if last == badge {
                return;
            }
        }
    }

    /// A reply object that a kernel message held is free again.
    pub fn released_held(&mut self) {
        self.held = self.held.saturating_sub(1);
    }

    /// Takes one message, and says what to answer. `buf` holds the answer,
    /// and must have room for [`MAX_INLINE`] octets, or for the longest
    /// reply of the server's that may spill, with its header.
    pub fn on_message<'b, P: Port<Cap = C>, V: Service<C>>(
        &mut self,
        svc: &mut V,
        port: &P,
        m: Incoming<'_, C>,
        buf: &'b mut [u8],
    ) -> Action<'b, C> {
        // One count for the whole message, so that a retry found to be in
        // time finds its answer, however long the thread stalls in between.
        let now = port.now();
        self.end_unheard(port, now, None);
        let accounts = &mut self.registry.accounts;
        self.rest.cache.expire(self.budget, now, accounts, port);
        self.rest.streams.run_down(self.budget, now, accounts, port);
        // Before the request runs: its method may open a stream under a
        // cookie that an ended one had.
        self.tell_ended(svc);
        self.registry.take_given();

        let octets = m.octets;
        let step = match self.handle(svc, port, m, now, buf) {
            Ok(s) => s,
            Err(no) => {
                let head = ResponseHead::error_to(octets);
                Step::Answer(Ready::plain(write_no(buf, head.method, &no)))
            }
        };
        // Whatever the method didn't move out of its slot is deleted. That
        // is so of a refused request too, and of a slot whose capability no
        // parameter named.
        port.delete_received();
        self.tell_ended(svc);
        match step {
            Step::Answer(r) => Action::Answer(Outgoing {
                octets: buf.get(..r.len).unwrap_or(&[]),
                caps: r.caps,
                dups: r.dups,
                confirm: r.confirm,
            }),
            Step::Nothing => Action::Nothing,
            Step::Hold => {
                self.held = self.held.saturating_add(1);
                Action::Hold {
                    stall: self.held > self.spares,
                }
            }
        }
    }

    fn tell_ended<V: Service<C>>(&mut self, svc: &mut V) {
        while let Some(cookie) = self.rest.streams.take_ended() {
            svc.ended(cookie);
        }
    }

    fn handle<P: Port<Cap = C>, V: Service<C>>(
        &mut self,
        svc: &mut V,
        port: &P,
        m: Incoming<'_, C>,
        now: u64,
        buf: &mut [u8],
    ) -> Result<Step<C>, No> {
        // The badge first: nothing of a message is read for one that is
        // nobody's.
        let badge = Badge(m.badge);
        let who = match self.registry.lookup(badge) {
            Lookup::Kernel(v) => return Ok(self.kernel(svc, port, v, &m, buf)),
            Lookup::Ended(why) => return Err(Refusal::SessionEnded(why).into()),
            Lookup::Grant(g) => Who::Grant(g),
            // As remote as the badge is, for all that follows.
            Lookup::Session(_) => match self.registry.session_on(badge) {
                Some((id, s)) => Who::Session(id, s),
                None => return Err(Refusal::SessionEnded(SessionEnd::UNKNOWN).into()),
            },
        };
        let came = u8::try_from(m.caps.len()).unwrap_or(u8::MAX);
        let msg = Message::decode(m.octets)?;
        let own = usize::from(msg.own_caps(came)?);
        let r = match msg {
            Message::Request(r) => r,
            // One thread serves the endpoint, so whatever this would cancel
            // has run, or is still queued behind it. It is answered, since
            // it may have been called.
            Message::Cancel(c) => return Ok(empty(buf, c.method)),
            Message::Response(_) => return Err(Refusal::Malformed.into()),
        };
        // Only the kernel's requests have this ID. On a session's badge it
        // is a client's own fault, whose handler the client made its
        // session: the kernel's message, but the client's mistake.
        if r.head.id == RequestId::KERNEL {
            return Err(Refusal::Malformed.into());
        }
        let deadline = (r.head.deadline != 0).then_some(r.head.deadline);
        if deadline.is_some_and(|d| now >= d) {
            return Err(Refusal::Late.into());
        }
        let caps = m.caps.get(..own).unwrap_or(&[]);
        if is_protocol(r.head.method) {
            // None of their bodies spills.
            if r.body.is_spilled() {
                return Err(Refusal::Malformed.into());
            }
            return match who {
                Who::Grant(_) => {
                    let minor = self.registry.bind_minor();
                    Err(no_such_protocol_method(r.head.method, minor))
                }
                Who::Session(id, s) => self.protocol(
                    svc,
                    port,
                    badge,
                    id,
                    &s,
                    r.head.method,
                    r.body.inline(),
                    caps,
                    m.long,
                    deadline,
                    now,
                    buf,
                ),
            };
        }
        let object = m.caps.get(own);
        self.method(
            svc, port, badge, who, &r, deadline, caps, object, m.long, now, buf,
        )
    }

    /// Asks the authorizer whether a request on this session may run now, and
    /// ends the session if it is over.
    fn goes_on<P: Port<Cap = C>>(
        &mut self,
        port: &P,
        id: SessionId,
        s: &Session,
        deadline: Option<u64>,
    ) -> Result<(), No> {
        match self.rest.authorizer.goes_on(id, s) {
            GoesOn::Yes => {}
            GoesOn::Over(why) => {
                self.registry.end_session(id, why, port, &mut self.rest);
                return Err(Refusal::SessionEnded(why).into());
            }
            GoesOn::NotNow(wait) => {
                return Err(Refusal::Overloaded {
                    retry_after: Some(wait),
                }
                .into());
            }
        }
        // An authorizer that takes credentials may have asked somebody else.
        let asks = self.registry.bind_minor() != 0;
        if asks && deadline.is_some_and(|d| port.now() >= d) {
            return Err(Refusal::Late.into());
        }
        Ok(())
    }

    /// A message the kernel sent. Nothing here refuses it, or answers for
    /// the server.
    fn kernel<P: Port<Cap = C>, V: Service<C>>(
        &mut self,
        svc: &mut V,
        port: &P,
        value: u64,
        m: &Incoming<'_, C>,
        buf: &mut [u8],
    ) -> Step<C> {
        let meta = svc.kernel_interface(value);
        let (Some(meta), Ok(Message::Request(r))) = (meta, Message::decode(m.octets)) else {
            return Step::Hold;
        };
        let method = r.head.method;
        let mut resp = Capture::new(port, buf, m.caps, method, false, Long::Never);
        resp.kernel = true;
        let req = Request {
            method,
            body: r.body.inline(),
            caps: m.caps,
            session: SessionState {
                minor: meta.minor,
                remote: false,
            },
            badge: m.badge,
            request_id: r.head.id.0,
            deadline: (r.head.deadline != 0).then_some(r.head.deadline),
        };
        svc.kernel(value, req, &mut resp);
        let (got, unsent) = (resp.got.take(), resp.unsent);
        for c in unsent.into_iter().flatten() {
            port.delete(c);
        }
        match got {
            Some(g) => Step::Answer(g.ready()),
            None if meta.method(method).is_some_and(|m| m.oneway) => Step::Nothing,
            None => Step::Hold,
        }
    }

    /// One of the protocol's own methods, on a session. None is cached.
    #[allow(clippy::too_many_arguments)]
    fn protocol<P: Port<Cap = C>, V: Service<C>>(
        &mut self,
        svc: &mut V,
        port: &P,
        badge: Badge,
        id: SessionId,
        s: &Session,
        method: u16,
        body: &[u8],
        caps: &[CapIn<C>],
        long: LongRoom<'_>,
        deadline: Option<u64>,
        now: u64,
        buf: &mut [u8],
    ) -> Result<Step<C>, No> {
        let m = ProtocolMethod::from_number(method)
            .ok_or_else(|| no_such_protocol_method(method, s.minor))?;
        let req = ProtocolRequest::decode(m, body, caps.len() as u8)?;
        if req == ProtocolRequest::SessionClose {
            // No answer is given again to a badge that is gone.
            self.end_unheard(port, now, Some(badge));
        }
        // What gives the client something. The rest only gives back.
        if matches!(
            req,
            ProtocolRequest::SessionDup
                | ProtocolRequest::StreamReady { .. }
                | ProtocolRequest::StreamNext { .. }
        ) {
            self.goes_on(port, id, s, deadline)?;
        }
        let accounts = &mut self.registry.accounts;
        match req {
            ProtocolRequest::SessionClose => {
                self.registry.close_badge(badge, port, &mut self.rest);
                Ok(empty(buf, method))
            }
            ProtocolRequest::SessionDup => {
                let loans = svc.copies_are_loans();
                let made = self.registry.dup(badge, loans, port).map_err(not_made)?;
                self.gave = [Some(made.badge), None, None];
                Ok(give(buf, method, made.cap))
            }
            ProtocolRequest::SessionExported { peer } => {
                self.registry.export(badge, peer).map_err(|e| match e {
                    NotExported::Local => Refusal::LocalOnly,
                    NotExported::NotLive => Refusal::SessionEnded(SessionEnd::UNKNOWN),
                })?;
                Ok(empty(buf, method))
            }
            ProtocolRequest::StreamClose { stream } => {
                let streams = &mut self.rest.streams;
                // One that ended already is closed.
                if !streams.close(id, stream, accounts, port)
                    && streams.find(id, stream, None) == Named::Unknown
                {
                    return Err(Refusal::NoSuchStream.into());
                }
                Ok(empty(buf, method))
            }
            ProtocolRequest::StreamReady { stream } => {
                let ec = self.rest.streams.eventcount(id, stream);
                let ec = ec.ok_or(Refusal::NoSuchStream)?;
                let copy = port.copy(ec, Rights::READ).map_err(No::Error)?;
                Ok(give(buf, method, copy))
            }
            ProtocolRequest::StreamNext {
                stream,
                after,
                max_items,
            } => {
                let streams = &mut self.rest.streams;
                streams.run_down_one(id, stream, now, accounts, port);
                let cookie = match streams.find(id, stream, Some(now)) {
                    Named::Open { cookie } => cookie,
                    Named::Ended => return Ok(end(buf, method, EndReason::CLOSED)),
                    Named::Unknown => return Err(Refusal::NoSuchStream.into()),
                };
                let mut lender = Lender {
                    loans: long.loans,
                    shares: long.shares,
                    clients: self.clients,
                    payer: s.payer,
                    badge,
                };
                let take = |l: &mut Lender<'_>| l.take(&self.registry, &self.timing, port);
                let mut item = Item {
                    method,
                    cookie,
                    after,
                    credit: max_items,
                    lender: &mut lender,
                    timing: &self.timing,
                };
                let step = match item.pull(svc, port, buf, take) {
                    Ok(ready) => return Ok(Step::Answer(ready)),
                    // Nothing of the stream moved, so the same pull can come
                    // again.
                    Err(Over::Refused(r)) => return Err(r.into()),
                    Err(Over::End(r)) => end(buf, method, r),
                    Err(Over::Error(e)) => end_error(buf, method, &e),
                };
                let accounts = &mut self.registry.accounts;
                self.rest.streams.close(id, stream, accounts, port);
                Ok(step)
            }
        }
    }

    /// A method of the session's interface, or a bind on a grant.
    #[allow(clippy::too_many_arguments)]
    fn method<P: Port<Cap = C>, V: Service<C>>(
        &mut self,
        svc: &mut V,
        port: &P,
        badge: Badge,
        who: Who,
        r: &Asked<'_>,
        deadline: Option<u64>,
        caps: &[CapIn<C>],
        object: Option<&CapIn<C>>,
        long: LongRoom<'_>,
        now: u64,
        buf: &mut [u8],
    ) -> Result<Step<C>, No> {
        let method = r.head.method;
        let (meta, state, granted, payer) = match &who {
            Who::Grant(g) => (
                Some(&bind::META),
                SessionState {
                    minor: self.registry.bind_minor(),
                    // Its answer may be lost between the nodes as any other
                    // may.
                    remote: self.registry.grant(*g).is_some_and(|g| g.remote),
                },
                None,
                self.registry.payer_of(*g),
            ),
            Who::Session(_, s) => (
                self.registry.meta(s.of),
                s.state(),
                Some(&s.granted),
                s.payer,
            ),
        };
        let no_such = |since_minor| Refusal::NoSuchMethod {
            method,
            session_minor: state.minor,
            since_minor,
        };
        let meta = meta.ok_or_else(|| no_such(None))?;
        let place = meta.methods.iter().position(|m| m.number == method);
        let (place, mm) = place
            .and_then(|i| Some((i, meta.methods.get(i)?)))
            .ok_or_else(|| no_such(None))?;
        if mm.since > state.minor {
            return Err(no_such(Some(mm.since)).into());
        }
        if granted.is_some_and(|g: &MethodSet| !g.contains(place)) {
            return Err(Refusal::MethodNotGranted.into());
        }
        // The dispatcher refuses a `[local]` method. A session of a whole
        // interface that is `[local]` can be remote only when a remote one
        // gave it.
        if state.remote && meta.local {
            return Err(Refusal::LocalOnly.into());
        }

        // Every check that needs no copy comes before the copy. The metadata is
        // the newest minor's, and a bind is short until the one that takes
        // credentials.
        let short = matches!(who, Who::Grant(_)) && state.minor == 0;
        let copy = match r.body.spill() {
            None => None,
            Some(at) if short || !mm.request.may_spill || at.length > mm.request.max => {
                return Err(Refusal::Malformed.into());
            }
            Some(at) => {
                let len = usize::try_from(at.length).ok();
                let room = len.and_then(|n| long.room.get_mut(..n));
                Some((at, room.ok_or(Refusal::Malformed)?))
            }
        };
        let keeps = caching(mm);
        let mut lender = Lender {
            loans: long.loans,
            shares: long.shares,
            clients: self.clients,
            payer,
            badge,
        };
        let served = matches!(&who, Who::Session(_, s) if matches!(s.of, Of::Served(_)));
        let lends = served && keeps == Caching::Nothing && mm.reply.is_some_and(|r| r.may_spill);
        if lends {
            lender.pick(&self.registry, &self.timing, now)?;
        }
        let body = match copy {
            None => r.body.inline(),
            Some((at, room)) => {
                // A badge of the server's own came where the object should.
                let Some(CapIn::Slot(object)) = object else {
                    return Err(Refusal::Malformed.into());
                };
                let most = self.timing.fetch(at.length);
                let until = now.saturating_add(most);
                let until = deadline.map_or(until, |d| d.min(until));
                port.fetch(object, at, room, until).map_err(|e| match e {
                    Unread::Theirs => Refusal::Malformed,
                    Unread::Ours => Refusal::Overloaded { retry_after: None },
                    Unread::Late if deadline.is_some_and(|d| port.now() >= d) => Refusal::Late,
                    // The server's own limit. A server with a small share of a
                    // core may only have had no time, so another try can go
                    // well. After a pause as long as the limit, a client whose
                    // memory is slow has the server for half of the time.
                    Unread::Late => Refusal::Overloaded {
                        retry_after: Some(self.timing.nanoseconds(most)),
                    },
                })?;
                &*room
            }
        };

        // Then the cache. A retry of a request that ran gets its answer
        // even when a session it named has ended since.
        let key = Key {
            badge,
            id: r.head.id,
        };
        let d = digest(method, caps.len() as u8, body);
        if keeps != Caching::Nothing {
            let cache = &mut self.rest.cache;
            match cache.lookup(key, &d, now, &mut self.registry.accounts, port) {
                Known::Miss => {}
                Known::Running => {
                    return Err(Refusal::Overloaded {
                        retry_after: Some(RUNNING_RETRY),
                    }
                    .into());
                }
                Known::Conflict => return Err(Refusal::RequestIdConflict.into()),
                Known::Seen => return Ok(empty(buf, method)),
                Known::Replay(kept) => {
                    let step = replay(&self.registry, port, kept, buf, method)?;
                    if let Step::Answer(Ready {
                        confirm: Some(t), ..
                    }) = &step
                    {
                        self.rest.cache.sent_again(*t);
                    }
                    return Ok(step);
                }
            }
        }
        if let Who::Session(id, s) = &who {
            self.goes_on(port, *id, s, deadline)?;
        }
        let held = self.reserve(port, key, d, payer, mm, &who, deadline, now)?;
        // The place of a long answer, before the method runs. A method that
        // lends keeps no answer, so there is nothing to give back when this
        // refuses.
        let to = if lends {
            Long::Buffer(lender.take(&self.registry, &self.timing, port)?)
        } else if served && keeps == Caching::Answer {
            Long::Kept
        } else {
            Long::Never
        };

        let mut resp = Capture::new(port, buf, caps, method, mm.stream.is_some(), to);
        for (o, c) in resp.own.iter_mut().zip(caps) {
            if let CapIn::Own(b) = c {
                *o = self.speaks(Badge(*b));
            }
        }
        let req = Request {
            method,
            body,
            caps,
            session: state,
            badge: badge.0,
            request_id: r.head.id.0,
            deadline,
        };
        self.run(svc, port, (&who, badge), req, &mut resp);
        let (got, unsent) = (resp.got.take(), resp.unsent);
        // A short answer leaves the buffer free.
        if let (
            Long::Buffer(i),
            Some(Got {
                spilled: n @ 1.., ..
            }),
        ) = (to, &got)
        {
            lender.lent(i, *n, &self.timing, port);
        }
        let ready = self.keep(port, held, got, mm, deadline, state.remote, buf);
        for c in unsent.into_iter().flatten() {
            if self.registry.given(&c).is_none() {
                port.delete(c);
            }
        }
        // A session that the method made and didn't give is nobody's. Its
        // capability still has its slot, wherever the method left it, since
        // nothing before this deletes one.
        let given = self.registry.take_given();
        for (gave, (badge, cap)) in self.gave.iter_mut().zip(given.into_iter().flatten()) {
            if !ready.caps.contains(&Some(cap.clone())) {
                port.delete(cap);
                self.registry.end_given(badge, port, &mut self.rest);
            } else if keeps == Caching::Nothing {
                *gave = Some(badge);
            }
        }
        Ok(Step::Answer(ready))
    }

    /// Makes sure that the request can be remembered, once it has run.
    #[allow(clippy::too_many_arguments)]
    fn reserve<P: Port<Cap = C>>(
        &mut self,
        port: &P,
        key: Key,
        d: cache::Digest,
        payer: Payer,
        m: &MethodMeta,
        who: &Who,
        deadline: Option<u64>,
        now: u64,
    ) -> Result<Held, No> {
        let far = deadline.is_some_and(|d| d > now.saturating_add(self.timing.window));
        let accounts = &mut self.registry.accounts;
        let kept = match caching(m) {
            Caching::Nothing => Ok(Held::Nothing),
            Caching::Seen => {
                let until = expires(&self.timing, deadline, now);
                self.rest
                    .cache
                    .mark(key, d, payer, until, far, now, accounts)
                    .map(|()| Held::Mark(key))
            }
            Caching::Answer => {
                // The bind and the minter give only badges, which the
                // registry keeps.
                let own = match who {
                    Who::Grant(_) => true,
                    Who::Session(_, s) => s.of == Of::Minter,
                };
                let worst = if own { Worst::default() } else { Worst::of(m) };
                self.rest
                    .cache
                    .reserve(key, d, payer, worst, far, now, accounts, port)
                    .map(Held::Slot)
            }
        };
        kept.map_err(|Full { until }| {
            let wait = until.map(|t| t.saturating_sub(now).saturating_add(1));
            Refusal::Overloaded {
                retry_after: wait.map(|w| self.timing.nanoseconds(w)),
            }
            .into()
        })
    }

    /// Which interface the session of a badge speaks, for a badge that came
    /// as an argument.
    fn speaks(&self, badge: Badge) -> Option<(&'static str, u16)> {
        let meta = match self.registry.lookup(badge) {
            Lookup::Session(id) => self.registry.meta(self.registry.session(id)?.of)?,
            Lookup::Grant(_) => &bind::META,
            Lookup::Kernel(_) | Lookup::Ended(_) => return None,
        };
        Some((meta.name, meta.major))
    }

    fn run<P: Port<Cap = C>, V: Service<C>>(
        &mut self,
        svc: &mut V,
        port: &P,
        (who, badge): (&Who, Badge),
        req: Request<'_, C>,
        resp: &mut Capture<'_, P>,
    ) {
        match who {
            Who::Grant(g) => {
                let (reg, auth) = (&mut self.registry, &mut self.rest.authorizer);
                let mut b = Binder::new(reg, port, auth, svc.objects(), *g);
                bind::dispatch(&mut b, req, resp);
            }
            Who::Session(id, s) => match s.of {
                Of::Minter => {
                    let mut m = Minter::new(&mut self.registry, port, &mut self.rest);
                    minter::dispatch(&mut m, req, resp);
                }
                Of::Served(i) => {
                    let mut host = Hosted {
                        registry: &mut self.registry,
                        rest: &mut self.rest,
                        port,
                        id: *id,
                        session: *s,
                        badge,
                    };
                    svc.dispatch(&mut host, i, req, resp);
                }
            },
        }
    }

    /// Keeps what a method answered, and gets it ready to send.
    #[allow(clippy::too_many_arguments)]
    fn keep<P: Port<Cap = C>>(
        &mut self,
        port: &P,
        held: Held,
        got: Option<Got<C>>,
        m: &MethodMeta,
        deadline: Option<u64>,
        remote: bool,
        buf: &mut [u8],
    ) -> Ready<C> {
        let method = m.number;
        let got = match got {
            Some(g) => g,
            // Nobody waits for what a one-way method did, but for one that
            // was called.
            None if m.oneway => return Ready::plain(reply_head(buf, method)),
            // The method stopped half way. What it did is done, so it must
            // never run again.
            None => Got::error(write_ran(buf, method, &internal().error)),
        };
        let slot = match held {
            Held::Slot(s) => s,
            Held::Nothing => return got.ready(),
            Held::Mark(key) => {
                // Refused: it didn't run.
                if got.refused {
                    self.rest.cache.unmark(key, &mut self.registry.accounts);
                }
                return got.ready();
            }
        };
        let accounts = &mut self.registry.accounts;
        if got.refused {
            self.rest.cache.refused(slot, accounts, port);
            return got.ready();
        }
        let (got, caps) = match kept_caps(&self.registry, port, &got) {
            Ok(k) => (got, k),
            // The kernel gave no second copy. The method ran, so its answer
            // is an error, which a replay can give too.
            Err(e) => {
                for c in got.caps.into_iter().flatten() {
                    match c {
                        Out::Dup(c) => port.close(c),
                        // The caller ends a session that the method made
                        // and doesn't give.
                        Out::Moved(c) if self.registry.given(&c).is_some() => {}
                        Out::Moved(c) | Out::Attenuated(c) => port.delete(c),
                    }
                }
                let len = write_ran(buf, method, &e.error);
                (Got::error(len), [None, None, None])
            }
        };
        let answer = cache::Answer {
            octets: buf.get(..got.len).unwrap_or(&[]),
            caps,
            spilled: got.spilled,
            expires: expires(&self.timing, deadline, port.now()),
            confirmable: !remote,
        };
        let accounts = &mut self.registry.accounts;
        let confirm = self.rest.cache.store(slot, answer, accounts);
        Ready {
            confirm,
            dups: 0,
            ..got.ready()
        }
    }
}

/// What remembers a request while it runs.
enum Held {
    Nothing,
    Slot(Slot),
    Mark(Key),
}

/// When no valid retry can arrive any more, for a request that is answered
/// now (ADR 0071, rule 4).
fn expires(t: &Timing, deadline: Option<u64>, now: u64) -> u64 {
    match deadline {
        Some(d) => d.saturating_add(t.allowance),
        None => now.saturating_add(t.window),
    }
}

/// A copy of each capability that an answer gives, for its replays.
fn kept_caps<P: Port, const G: usize, const A: usize, const N: usize>(
    registry: &Registry<P::Cap, G, A, N>,
    port: &P,
    got: &Got<P::Cap>,
) -> Result<KeptCaps<P::Cap>, LocalError> {
    let mut kept: KeptCaps<P::Cap> = [None, None, None];
    for i in 0..got.caps.len() {
        let Some(Some(c)) = got.caps.get(i) else {
            continue;
        };
        let cap = c.cap();
        let made = match registry.given(cap) {
            Some(b) => Ok(Kept::Own(b)),
            None => {
                let rights = port.identify(cap).map_or(Rights::NONE, |id| id.rights);
                port.copy(cap, rights).map(|cap| Kept::Copy { cap, rights })
            }
        };
        match made {
            Ok(k) => {
                if let Some(to) = kept.get_mut(i) {
                    *to = Some(k);
                }
            }
            Err(e) => {
                for k in kept.into_iter().flatten() {
                    if let Kept::Copy { cap, .. } = k {
                        port.delete(cap);
                    }
                }
                return Err(e);
            }
        }
    }
    Ok(kept)
}

/// Answers a retry with what the first request was answered, marked as a
/// replay, and with new copies of its capabilities.
fn replay<P: Port, const G: usize, const A: usize, const N: usize>(
    registry: &Registry<P::Cap, G, A, N>,
    port: &P,
    r: cache::Replay<'_, P::Cap>,
    buf: &mut [u8],
    method: u16,
) -> Result<Step<P::Cap>, No> {
    let mut caps: [Option<P::Cap>; MAX_CAPS as usize] = [None, None, None];
    for (to, k) in caps.iter_mut().zip(r.caps) {
        let copy = match k {
            None => continue,
            Some(Kept::Copy { cap, rights }) => Some(port.copy(cap, *rights)),
            Some(Kept::Own(b)) => registry.copy_of(*b, port),
        };
        match copy {
            Some(Ok(c)) => *to = Some(c),
            other => {
                for c in caps.into_iter().flatten() {
                    port.delete(c);
                }
                return match (other, k) {
                    // The answer is still there for the next retry.
                    (Some(_), _) => Err(Refusal::Overloaded { retry_after: None }.into()),
                    // The method ran, and what it gave is gone.
                    (None, Some(Kept::Own(b))) => {
                        let why = match registry.lookup(*b) {
                            Lookup::Ended(why) => why,
                            _ => SessionEnd::UNKNOWN,
                        };
                        let error = RpcError::SessionEnded(detail::SessionEnded {
                            reason: why,
                            unknown_: Unknown::default(),
                        });
                        let outcome = Outcome::Failed;
                        let len = write_no(buf, method, &No::Error(LocalError { outcome, error }));
                        Ok(Step::Answer(Ready::plain(len)))
                    }
                    (None, _) => Err(No::Error(internal())),
                };
            }
        }
    }
    let len = r.octets.len();
    if let Some(to) = buf.get_mut(..len) {
        to.copy_from_slice(r.octets);
        // Word 0's informational flags.
        if let Some(info) = to.get_mut(2) {
            *info |= Info::REPLAYED.0;
        }
    }
    Ok(Step::Answer(Ready {
        len,
        caps,
        dups: 0,
        confirm: r.confirm,
    }))
}

/// Why a pull gives no batch.
enum Over {
    /// Its stream ends.
    End(EndReason),
    Error(RpcError<'static>),
    /// Every buffer that the client may have is lent. The stream goes on.
    Refused(Refusal),
}

/// A pull of a stream's next entries.
struct Item<'i, 'l> {
    method: u16,
    cookie: u64,
    after: u64,
    credit: u32,
    lender: &'i mut Lender<'l>,
    timing: &'i Timing,
}

impl Item<'_, '_> {
    /// Asks the server for the entries. A batch goes in one message if its
    /// first entry does. Otherwise that entry goes alone in a buffer, which
    /// `take` gives, and is asked for only then. A client knows how long one
    /// entry can be, and has room for that. It doesn't know how long a buffer
    /// is, so a batch of more could be one that it can never read.
    fn pull<P: Port, V: Source>(
        &mut self,
        svc: &mut V,
        port: &P,
        buf: &mut [u8],
        take: impl Fn(&mut Lender<'_>) -> Result<u8, Refusal>,
    ) -> Result<Ready<P::Cap>, Over> {
        let failed = |_: EncodeError| Over::Error(internal().error);
        for (room, long) in [(MAX_INLINE.min(buf.len()), false), (buf.len(), true)] {
            let to = if !long {
                Long::Never
            } else if self.lender.loans.is_empty() {
                // No wait would help.
                break;
            } else {
                Long::Buffer(take(self.lender).map_err(Over::Refused)?)
            };
            let body = buf.get_mut(ResponseHead::OCTETS..room).unwrap_or(&mut []);
            let credit = if long { 1 } else { self.credit };
            let mut w = BatchWriter::with_credit(body, credit).map_err(failed)?;
            match svc.pull(self.cookie, self.after, &mut w) {
                Pulled::Batch => {}
                Pulled::End(r) => return Err(Over::End(r)),
                Pulled::Error(e) => return Err(Over::Error(e)),
            }
            if w.is_empty() && w.is_cramped() {
                continue;
            }
            let len = w.finish().map_err(failed)?;
            let (len, cap, spilled) = finish(port, buf, Answer::Item, self.method, len, to)
                .map_err(|e| Over::Error(e.error))?;
            if let (Long::Buffer(i), 1..) = (to, spilled) {
                self.lender.lent(i, spilled, self.timing, port);
            }
            return Ok(Ready {
                len,
                caps: [cap, None, None],
                dups: 0,
                confirm: None,
            });
        }
        // An entry longer than the server has room for.
        Err(Over::Error(internal().error))
    }
}

/// Writes the head before a body of `len` octets that is already in its
/// place. A body too long for a message moves to memory first, where `to`
/// says.
/// Returns the message's length, that object, and how many octets it holds.
#[allow(clippy::type_complexity)]
fn finish<P: Port>(
    port: &P,
    buf: &mut [u8],
    answer: Answer,
    method: u16,
    len: usize,
    to: Long,
) -> Result<(usize, Option<P::Cap>, u32), LocalError> {
    let head = ResponseHead {
        answer,
        info: Info::NONE,
        method,
    };
    let whole = ResponseHead::OCTETS + len;
    if whole <= MAX_INLINE {
        let mut w = Writer::new(buf);
        head.encode(&mut w, None).map_err(|_| internal())?;
        return Ok((whole, None, 0));
    }
    let body = buf.get(ResponseHead::OCTETS..whole).ok_or_else(internal)?;
    let spilled = u32::try_from(len).map_err(|_| internal())?;
    let cap = match to {
        Long::Never => return Err(internal()),
        Long::Kept => port.spill(body),
        Long::Buffer(i) => port.lend(i, body),
    }?;
    let at = SpillRef {
        offset: 0,
        length: len as u64,
    };
    let mut w = Writer::new(buf);
    match head.encode(&mut w, Some(&at)) {
        Ok(()) => Ok((w.len(), Some(cap), spilled)),
        Err(_) => {
            port.delete(cap);
            Err(internal())
        }
    }
}

fn internal() -> LocalError {
    LocalError {
        outcome: Outcome::Failed,
        error: RpcError::Internal(detail::Internal {
            unknown_: Unknown::default(),
        }),
    }
}

/// The bind capability and every session refuse the protocol methods they
/// don't have as they do any other method.
fn no_such_protocol_method(method: u16, session_minor: u16) -> No {
    Refusal::NoSuchMethod {
        method,
        session_minor,
        since_minor: None,
    }
    .into()
}

fn not_made(e: NotMade) -> No {
    match e {
        NotMade::Limit(Limit { kind, maximum }) => Refusal::ResourceLimit {
            limit: kind,
            maximum,
        }
        .into(),
        NotMade::Port(e) => No::Error(e),
        NotMade::NotLive | NotMade::NotServed | NotMade::TooMany => {
            Refusal::SessionEnded(SessionEnd::UNKNOWN).into()
        }
    }
}

/// Writes a reply with no body, and gives its length.
fn reply_head(buf: &mut [u8], method: u16) -> usize {
    let mut w = Writer::new(buf);
    let head = ResponseHead {
        answer: Answer::Reply { stream: false },
        info: Info::NONE,
        method,
    };
    match head.encode(&mut w, None) {
        Ok(()) => w.len(),
        Err(_) => 0,
    }
}

fn empty<C>(buf: &mut [u8], method: u16) -> Step<C> {
    Step::Answer(Ready::plain(reply_head(buf, method)))
}

/// The reply to a protocol method that gives one capability.
fn give<C>(buf: &mut [u8], method: u16, cap: C) -> Step<C> {
    let at = reply_head(buf, method);
    let mut w = Writer::new(buf.get_mut(at..).unwrap_or(&mut []));
    let body = ProtocolReply::Capability {
        unknown: Unknown::default(),
    };
    // Three octets, which any buffer has room for.
    let _ = body.encode(&mut w);
    let len = at + w.len();
    Step::Answer(Ready {
        len,
        caps: [Some(cap), None, None],
        dups: 0,
        confirm: None,
    })
}

fn end<C>(buf: &mut [u8], method: u16, reason: EndReason) -> Step<C> {
    write_end(buf, method, &mut |w| StreamEnd::new(reason).encode(w))
}

fn end_error<C>(buf: &mut [u8], method: u16, e: &RpcError<'_>) -> Step<C> {
    let fields = fields(Outcome::Failed, e);
    write_end(buf, method, &mut |w| {
        StreamEnd::encode_error(w, &fields, &mut |w| e.encode_detail(w, &EncodeCx::ANY))
    })
}

fn write_end<C>(
    buf: &mut [u8],
    method: u16,
    body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
) -> Step<C> {
    let head = ResponseHead {
        answer: Answer::End,
        info: Info::NONE,
        method,
    };
    Step::Answer(Ready::plain(message(buf, &head, body).unwrap_or(0)))
}

/// Writes a message that never spills.
fn message(
    buf: &mut [u8],
    head: &ResponseHead,
    body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
) -> Result<usize, EncodeError> {
    let room = MAX_INLINE.min(buf.len());
    let mut w = Writer::new(buf.get_mut(..room).unwrap_or(&mut []));
    head.encode(&mut w, None)?;
    body(&mut w)?;
    Ok(w.len())
}

fn fields(outcome: Outcome, e: &RpcError<'_>) -> envelope::Fields<'static> {
    envelope::Fields {
        outcome,
        disposition: e.disposition(),
        key: e.key(),
        cause: None,
        retry_after: None,
    }
}

/// Writes the error reply for an error of the runtime's, and gives its
/// length. A server only ever says "refused" and "failed".
fn write_no(buf: &mut [u8], method: u16, no: &No) -> usize {
    let (fields, error) = match no {
        No::Refusal(r) => {
            let e = r.error();
            let f = envelope::Fields {
                disposition: r.disposition(),
                retry_after: r.retry_after(),
                ..fields(Outcome::Refused, &e)
            };
            (f, e)
        }
        No::Error(e) => {
            let outcome = match e.outcome {
                Outcome::Refused => Outcome::Refused,
                _ => Outcome::Failed,
            };
            (fields(outcome, &e.error), e.error.clone())
        }
    };
    write_error(buf, method, &fields, &mut |w| {
        error.encode_detail(w, &EncodeCx::ANY)
    })
    // An envelope is at most 768 octets.
    .unwrap_or(0)
}

/// Writes the error reply of a method that ran and whose answer can't be
/// given, whatever the outcome of what was in the way. "Refused" would make
/// the client send the call again, and so would "retry later".
fn write_ran(buf: &mut [u8], method: u16, e: &RpcError<'_>) -> usize {
    let fields = envelope::Fields {
        disposition: Disposition::NONE,
        ..fields(Outcome::Failed, e)
    };
    write_error(buf, method, &fields, &mut |w| {
        e.encode_detail(w, &EncodeCx::ANY)
    })
    .unwrap_or(0)
}

fn write_error(
    buf: &mut [u8],
    method: u16,
    fields: &envelope::Fields<'_>,
    detail: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
) -> Result<usize, EncodeError> {
    let head = ResponseHead {
        answer: Answer::Error,
        info: Info::NONE,
        method,
    };
    message(buf, &head, &mut |w| envelope::encode(w, fields, detail))
}

fn into_cap<C>(o: Out<C>) -> C {
    match o {
        Out::Moved(c) | Out::Dup(c) | Out::Attenuated(c) => c,
    }
}

/// What a method answered.
struct Got<C> {
    len: usize,
    caps: [Option<Out<C>>; MAX_CAPS as usize],
    spilled: u32,
    /// An error that says nothing ran.
    refused: bool,
}

impl<C> Got<C> {
    fn error(len: usize) -> Self {
        Got {
            len,
            caps: [None, None, None],
            spilled: 0,
            refused: false,
        }
    }

    fn ready(self) -> Ready<C> {
        let dup = |c: &Option<Out<C>>| u8::from(matches!(c, Some(Out::Dup(_))));
        let dups = (self.caps.iter().rev()).fold(0, |all, c| all << 1 | dup(c));
        Ready {
            len: self.len,
            caps: self.caps.map(|c| c.map(into_cap)),
            dups,
            confirm: None,
        }
    }
}

/// A dispatcher's side of a call, which writes the answer into the core's
/// buffer.
struct Capture<'r, P: Port> {
    port: &'r P,
    buf: &'r mut [u8],
    caps: &'r [CapIn<P::Cap>],
    /// The interface of each capability that came as a badge of this
    /// server's, while its session lives.
    own: [Option<(&'static str, u16)>; MAX_CAPS as usize],
    method: u16,
    /// A reply opens a stream.
    stream: bool,
    /// Where a reply goes that is too long for a message.
    to: Long,
    /// The kernel sent the request, so it gets a reply or nothing.
    kernel: bool,
    got: Option<Got<P::Cap>>,
    /// What a reply that isn't sent was to move. The core deletes these: one
    /// may be a session that the method made, which it ends.
    unsent: [Option<P::Cap>; MAX_CAPS as usize],
}

impl<'r, P: Port> Capture<'r, P> {
    fn new(
        port: &'r P,
        buf: &'r mut [u8],
        caps: &'r [CapIn<P::Cap>],
        method: u16,
        stream: bool,
        to: Long,
    ) -> Self {
        Capture {
            port,
            buf,
            caps,
            own: [None; MAX_CAPS as usize],
            method,
            stream,
            to,
            kernel: false,
            got: None,
            unsent: [None, None, None],
        }
    }

    /// Releases the capabilities of a reply that isn't sent.
    fn give_up(&mut self, caps: impl IntoIterator<Item = Out<P::Cap>>) {
        for c in caps {
            match c {
                Out::Moved(c) => {
                    // More than three come only of a server that answers
                    // again and again. Their slots are lost to it.
                    if let Some(free) = self.unsent.iter_mut().find(|u| u.is_none()) {
                        *free = Some(c);
                    }
                }
                // Nobody else has the badge.
                Out::Dup(c) => self.port.close(c),
                Out::Attenuated(c) => self.port.delete(c),
            }
        }
    }

    fn write_reply(
        &mut self,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
    ) -> Result<(usize, Option<P::Cap>, u32), LocalError> {
        let room = self.buf.get_mut(ResponseHead::OCTETS..).unwrap_or(&mut []);
        let mut w = Writer::new(room);
        body(&mut w).map_err(|_| internal())?;
        let len = w.len();
        let answer = Answer::Reply {
            stream: self.stream,
        };
        finish(self.port, self.buf, answer, self.method, len, self.to)
    }
}

impl<P: Port> CapOps for Capture<'_, P> {
    type Cap = P::Cap;

    fn dup(&mut self, cap: &P::Cap, _: Deadline) -> Result<P::Cap, LocalError> {
        self.port.dup(cap)
    }

    fn attenuate(&mut self, cap: &P::Cap, rights: Rights) -> Result<P::Cap, LocalError> {
        self.port.copy(cap, rights)
    }

    fn close(&mut self, cap: P::Cap) {
        self.port.close(cap);
    }

    fn delete(&mut self, cap: P::Cap) {
        self.port.delete(cap);
    }
}

impl<P: Port> Responder for Capture<'_, P> {
    fn identify(&mut self, index: u8) -> Option<Identity<'static>> {
        let cap = self.caps.get(usize::from(index))?;
        self.port.identify(cap.slot()?)
    }

    fn check_own(&mut self, index: u8, ty: &CapType) -> Result<(), Rights> {
        ty.check(Some(Identity::OWN))?;
        let speaks = self.own.get(usize::from(index)).copied().flatten();
        let right =
            speaks.is_some_and(|s| *ty == CapType::SESSION || s == (ty.interface, ty.major));
        if right { Ok(()) } else { Err(ty.required()) }
    }

    fn reply(
        &mut self,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<P::Cap>,
    ) {
        // A dispatcher answers once.
        if self.got.is_some() {
            return self.give_up(caps);
        }
        match self.write_reply(body) {
            Ok((len, spill, spilled)) => {
                let mut out = [None, None, None];
                let all = caps.into_iter().chain(spill.map(Out::Attenuated));
                for (to, c) in out.iter_mut().zip(all) {
                    *to = Some(c);
                }
                self.got = Some(Got {
                    len,
                    caps: out,
                    spilled,
                    refused: false,
                });
            }
            Err(e) => {
                self.give_up(caps);
                if !self.kernel {
                    let len = write_ran(self.buf, self.method, &e.error);
                    self.got = Some(Got::error(len));
                }
            }
        }
    }

    fn error(
        &mut self,
        fields: &envelope::Fields<'_>,
        detail: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
    ) {
        // The kernel would resume the thread at an error too.
        if self.got.is_some() || self.kernel {
            return;
        }
        self.got = Some(match write_error(self.buf, self.method, fields, detail) {
            Ok(len) => Got {
                refused: fields.outcome == Outcome::Refused,
                ..Got::error(len)
            },
            Err(_) => Got::error(write_ran(self.buf, self.method, &internal().error)),
        });
    }
}

/// What a running method reaches of the core.
struct Hosted<
    'h,
    P: Port,
    U,
    const G: usize,
    const A: usize,
    const N: usize,
    const S: usize,
    const CELLS: usize,
    const MARKS: usize,
> {
    registry: &'h mut Registry<P::Cap, G, A, N>,
    rest: &'h mut Rest<P::Cap, U, N, S, CELLS, MARKS>,
    port: &'h P,
    id: SessionId,
    session: Session,
    /// The badge that the request came on.
    badge: Badge,
}

impl<
    P: Port,
    U: Authorizer,
    const G: usize,
    const A: usize,
    const N: usize,
    const S: usize,
    const CELLS: usize,
    const MARKS: usize,
> Host<P::Cap> for Hosted<'_, P, U, G, A, N, S, CELLS, MARKS>
{
    fn session(&self) -> &Session {
        &self.session
    }

    fn open_stream(&mut self, cookie: u64, eventcount: P::Cap) -> Result<u32, Limit> {
        self.rest.streams.open(
            self.id,
            self.session.payer,
            cookie,
            eventcount,
            self.port.now(),
            &mut self.registry.accounts,
        )
    }

    fn close_stream(&mut self, stream: u32) {
        let accounts = &mut self.registry.accounts;
        self.rest
            .streams
            .close(self.id, stream, accounts, self.port);
    }

    fn issue_within(&mut self, i: Issue<'_>) -> Result<P::Cap, NotMade> {
        let s = self.make(i)?;
        self.registry.tie(s.session, self.id, self.badge);
        Ok(s.cap)
    }

    fn issue(&mut self, i: Issue<'_>) -> Result<P::Cap, NotMade> {
        self.make(i).map(|s| s.cap)
    }
}

impl<
    P: Port,
    U: Authorizer,
    const G: usize,
    const A: usize,
    const N: usize,
    const S: usize,
    const CELLS: usize,
    const MARKS: usize,
> Hosted<'_, P, U, G, A, N, S, CELLS, MARKS>
{
    fn make(&mut self, i: Issue<'_>) -> Result<Opened<P::Cap>, NotMade> {
        if self.registry.gave_all() {
            return Err(NotMade::TooMany);
        }
        let s = self.registry.issue(
            self.session.payer,
            Some(self.session.payer),
            i.served,
            i.groups,
            i.object,
            // A session that a remote client gets is as remote as its own.
            self.session.remote,
            i.label,
            self.port,
        )?;
        self.rest.authorizer.issued(s.session, self.id);
        Ok(s)
    }
}
