// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! R19 to R29: the call protocol between real processes (C18; ADR 0064; ADR
//! 0066; ADR 0071; ADR 0072), and R40, its long messages ([`bodies`]). And R41
//! to R47 and R49, a passive server, and R48, how long the entropy service's
//! requests take (C21; [`passive`]).
//!
//! Each step spawns `programs/test-call`, as a server, as a client, or both,
//! by a mode in its environment. The program is their manager: it serves
//! `aspis.manager/1` with aspis-session's own loop, one message at a time
//! ([`Calls::hears`]), and does what a step asks for between two of them. It
//! also mints the bind grants, through the session that a server announces.
//!
//! **A child that fails says why.** It panics, and the program reads the
//! message from its memory and fails with it. No wait is without end: the
//! program's own receive gives up after [`PATIENCE_MS`] ([`Patient`]).
//!
//! **Nothing is lost.** Each step runs twice. The second run must leave the
//! program's slots and the root job's account as the first left them.

#![allow(
    clippy::result_large_err,
    reason = "a call's error is returned by value, as aspis-session returns it"
)]

mod bodies;
mod passive;

use aspis_call::{
    MAX_INLINE,
    accounts::Payer,
    authorize::{Bootstrap, Objects},
    client::Stopped,
    grants::Groups,
    limits::{Bound, Limits, Served, Table, Timing},
    server::{Host, Issue, Service},
    session::Object,
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::{
    bind::grants::v1::{self as grants, methods as minting},
    manager::v1::{
        self as manager,
        errors::{Error, detail},
        methods,
        types::Status,
    },
};
use aspis_rt::{
    exit::{self, Ending},
    interfaces::{
        address_space::v1 as space, endpoint::v1 as endpoint, sched_control::v1 as sched_control,
        thread::v1 as thread,
    },
    ipc::Delivered,
    kernel::{Endpoint, SchedControl},
    slots::{CSlot, Slots},
    time,
    untyped::{Object as Obj, Piece},
    window::CopyError,
};
use aspis_session::{
    Caller, Kernel, Parts, Rt, Server, Session, Space, Stop, Turn,
    kernel::{AT_ONCE, Caps, RecvError, ReplyError, WaitError, recv_result},
    space::Three,
};
use aspis_spawn::{Begin, Process, Sched, Start as Launch};
use idl_rt::{
    cap::{CapIn, Rights},
    channel::{CallOptions, Ctx, Deadline, Fail, Request, Responder},
    error::LocalError,
    kernel::Slot,
    meta::{Identity, Kind},
    view::{Seq, Str, Unknown},
};

use crate::{
    CHILD_BITS, CHILD_PRIORITY, CHILD_SCHED, Ended, Lab, State, WAIT_MS, after_ms, passed,
    slot_name,
};

/// The children's modes, in the environment's first octet
/// (`programs/test-call`, which documents each).
mod mode {
    pub const SERVE: u8 = b'S';
    pub const READY: u8 = b'R';
    pub const ALONE: u8 = b'A';
    pub const CONFIGURE: u8 = b'C';
    pub const BIND: u8 = b'B';
    pub const DUP: u8 = b'D';
    pub const ENDED: u8 = b'E';
    pub const TALLY: u8 = b'Y';
    pub const NEST: u8 = b'N';
    pub const AGAIN: u8 = b'G';
    pub const LATE: u8 = b'H';
    pub const WITNESS: u8 = b'W';
    pub const GOES: u8 = b'O';
    pub const READ: u8 = b'L';
    pub const PUSH: u8 = b'P';
    pub const LEFT: u8 = b'F';
    pub const TAKE: u8 = b'T';
    pub const RULES: u8 = b'K';
    pub const PASSIVE: u8 = b'V';
    pub const HOLDS: u8 = b'Q';
    pub const RUNS_OUT: u8 = b'M';
    pub const MEANWHILE: u8 = b'J';
    pub const LONG: u8 = b'Z';
    pub const CROWD: u8 = b'U';
    pub const REFUSES: u8 = b'X';
    pub const FIRST: u8 = b'I';
    pub const HUNDRED: u8 = b'1';
    pub const TIMES: u8 = b'2';
    pub const SPENDS: u8 = b'3';
    pub const BESIDE: u8 = b'4';
    pub const LENDS: u8 = b'5';
    pub const BODIES: u8 = b'6';
}

/// The interface that the children's server serves, `org.example.calls`: its
/// object ID, which both of its majors have (`programs/test-call`).
const CALLS: [u8; 32] = [
    0x0e, 0x8a, 0x3c, 0x1f, 0x5b, 0x7d, 0x8e, 0x2a, 0x9c, 0x4f, 0x6d, 0x1b, 0x3a, 0x5e, 0x7c, 0x90,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x0c, 0xa1, 0x01, 0x00, 0x06, 0xca, 0x11, 0xca, 0x11, 0xca,
];

/// How long the program waits for a child, in milliseconds: longer than a
/// child's call may take, 5 s, or 10 s
/// in the passive server's steps, so that a child whose call failed can say so.
const PATIENCE_MS: u64 = 12_000;

/// What the call children of a step share of a core, in microseconds of each
/// 10 ms: more than the other steps' children, whose work is less, and as
/// much as the job's share has room for.
const CALL_BUDGET: u64 = 6_000;

/// The program's kernel: the real one, but for a receive, which gives up
/// after [`PATIENCE_MS`] as if the thread were canceled. `aspis-session`'s own
/// waits for good, and a child that has died would hold the test up without
/// a word.
#[derive(Clone, Copy, Debug)]
struct Patient(Rt);

impl Kernel for Patient {
    type Serving = <Rt as Kernel>::Serving;
    type Copier = <Rt as Kernel>::Copier;
    type Window = <Rt as Kernel>::Window;

    fn recv(
        &self,
        on: CSlot,
        reply: CSlot,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, RecvError> {
        let patience = after_ms(PATIENCE_MS);
        let by = deadline.into_iter().chain(patience).min();
        let on = Endpoint::from(Slot(on.address));
        let slots = receive.map(|s| slot_name(&s));
        let r = endpoint::Calls::recv(&on, Slot(reply.address), &slots, by);
        match recv_result(r) {
            // Its own patience, and not the deadline that it was given.
            Err(RecvError::TimedOut) if deadline.is_none_or(|d| by < Some(d)) => {
                Err(RecvError::Canceled)
            }
            r => r,
        }
    }

    fn now(&self) -> u64 {
        self.0.now()
    }
    fn sleep_until(&self, count: u64) -> bool {
        self.0.sleep_until(count)
    }
    fn call(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, Stopped> {
        self.0.call(on, message, caps, receive, deadline)
    }
    fn send(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        deadline: Option<u64>,
    ) -> Result<(), Stopped> {
        self.0.send(on, message, caps, deadline)
    }
    fn nb_send(&self, on: CSlot, message: &[u8]) {
        self.0.nb_send(on, message);
    }
    fn reply(&self, reply: CSlot, message: &[u8], caps: &Caps) -> Result<(), ReplyError> {
        self.0.reply(reply, message, caps)
    }
    fn reply_recv(
        &self,
        on: CSlot,
        reply: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
    ) -> Result<Delivered, RecvError> {
        self.0.reply_recv(on, reply, message, caps, receive)
    }
    fn calls_only(&self, on: CSlot) -> Option<bool> {
        self.0.calls_only(on)
    }
    fn mint(&self, from: CSlot, to: CSlot, badge: u64) -> Result<(), LocalError> {
        self.0.mint(from, to, badge)
    }
    fn copy(&self, from: CSlot, to: CSlot, rights: Rights) -> Result<(), LocalError> {
        self.0.copy(from, to, rights)
    }
    fn move_to(&self, from: CSlot, to: CSlot) -> Result<(), LocalError> {
        self.0.move_to(from, to)
    }
    fn revoke(&self, slot: CSlot) -> bool {
        self.0.revoke(slot)
    }
    fn delete(&self, slot: CSlot) -> bool {
        self.0.delete(slot)
    }
    fn cancel_badged_sends(&self, on: CSlot) -> bool {
        self.0.cancel_badged_sends(on)
    }
    fn identify(&self, slot: CSlot) -> Option<Identity<'static>> {
        self.0.identify(slot)
    }
    fn advance(&self, eventcount: CSlot) -> bool {
        self.0.advance(eventcount)
    }
    fn count(&self, eventcount: CSlot) -> Option<u64> {
        self.0.count(eventcount)
    }
    fn wait_count(
        &self,
        eventcount: CSlot,
        target: u64,
        deadline: Option<u64>,
    ) -> Result<u64, WaitError> {
        self.0.wait_count(eventcount, target, deadline)
    }
    fn served_deadline(&self) -> Option<u64> {
        self.0.served_deadline()
    }
    fn serve(&self, deadline: Option<u64>) -> Self::Serving {
        self.0.serve(deadline)
    }
    fn copy_out(
        &self,
        copier: &mut Self::Copier,
        from: CSlot,
        offset: u64,
        out: &mut [u8],
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<(), CopyError> {
        self.0.copy_out(copier, from, offset, out, go_on)
    }
    fn longest(&self, copier: &Self::Copier) -> u64 {
        self.0.longest(copier)
    }
    fn write(&self, window: &Self::Window, offset: u64, data: &[u8]) -> bool {
        self.0.write(window, offset, data)
    }
    fn read(&self, window: &Self::Window, offset: u64, out: &mut [u8]) -> bool {
        self.0.read(window, offset, out)
    }

    fn window_len(&self, window: &Self::Window) -> u64 {
        self.0.window_len(window)
    }
}

static SERVED: [Served; 1] = [Served {
    meta: &manager::META,
    highest_minor: manager::MINOR,
}];

/// The most children that have a session at a time.
const CHILDREN: usize = 3;

/// A manager's: sessions that it issues, and no grants.
const LIMITS: Limits = Limits {
    slots: 40,
    runtime_slots: 16,
    grants: 0,
    issued: CHILDREN as u8,
    badges: Bound { floor: 1, max: 2 },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 16,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 2,
    cells_per_badge: 6,
    marks_per_badge: 0,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The tables that [`LIMITS`] needs.
type Small<'a> = Server<'a, Patient, Bootstrap, 0, 4, 8, 0, 16, 0>;

/// What a child said to its manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Said {
    Ready,
    /// Its grant minter is in [`Desk::minter`].
    Announced,
    Report(Status, u32),
    /// It had a scheduling context configured.
    Configured,
}

/// The manager's service.
struct Desk<'a> {
    kernel: Patient,
    space: &'a Space,
    /// One scheduling control for each core that is up.
    control: &'a [SchedControl],
    /// What the last message was, and the badge it came on.
    said: Option<(Said, u64)>,
    minter: Option<CSlot>,
}

/// The manager is one object, which has no ID.
struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

impl manager::Server for Desk<'_> {
    type Cap = CSlot;

    fn ready<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: methods::ready::Request<'a>,
    ) -> Result<methods::ready::Reply<'a>, Fail<'a, Error<'a>>> {
        self.said = Some((Said::Ready, cx.badge));
        let unknown_ = unknown();
        Ok(methods::ready::Reply { unknown_ })
    }

    fn announce<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::announce::Request<'a>,
    ) -> Result<methods::announce::Reply<'a>, Fail<'a, Error<'a>>> {
        let Some(CapIn::Slot(minter)) = cx.cap(req.grant_minter) else {
            panic!("announce brought {:?}", cx.caps);
        };
        assert!(self.minter.is_none(), "a second grant minter");
        match self.space.keep(&self.kernel, *minter) {
            Ok(c) => self.minter = Some(c),
            Err(e) => panic!("can't keep the grant minter: {e:?}"),
        }
        self.said = Some((Said::Announced, cx.badge));
        let unknown_ = unknown();
        Ok(methods::announce::Reply { unknown_ })
    }

    fn report<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::report::Request<'a>,
    ) -> Result<methods::report::Reply<'a>, Fail<'a, Error<'a>>> {
        self.said = Some((Said::Report(req.status, req.detail), cx.badge));
        let unknown_ = unknown();
        Ok(methods::report::Reply { unknown_ })
    }

    fn configure<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::configure::Request<'a>,
    ) -> Result<methods::configure::Reply<'a>, Fail<'a, Error<'a>>> {
        let Some(CapIn::Slot(context)) = cx.cap(req.context) else {
            panic!("configure brought {:?}", cx.caps);
        };
        // The context crossed without a right, and configuring it takes none.
        match self.kernel.identify(*context) {
            Some(Identity {
                kind: Kind::Object("aspis.kernel.sched_context"),
                rights: Rights::NONE,
                ..
            }) => {}
            other => panic!("the context came as {other:?}"),
        }
        let Some(control) = self.control.get(usize::from(req.core)) else {
            return Err(Fail::app(Error::InvalidArgument(detail::InvalidArgument {
                unknown_: unknown(),
            })));
        };
        let r = sched_control::Calls::configure(
            control,
            Slot(context.address),
            req.budget,
            req.period,
            req.extra_refills,
            req.badge,
            0,
        );
        if let Err(e) = r {
            panic!("can't configure the child's context: {e:?}");
        }
        self.said = Some((Said::Configured, cx.badge));
        let unknown_ = unknown();
        Ok(methods::configure::Reply { unknown_ })
    }

    fn offer<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        _: methods::offer::Request<'a>,
    ) -> Result<methods::offer::Reply<'a>, Fail<'a, Error<'a>>> {
        panic!("a child offers {:?}", cx.caps);
    }
}

/// It has no streams.
impl Source for Desk<'_> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Desk<'_> {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        manager::dispatch(self, req, resp);
    }
}

/// A child, and what it was given.
struct Child {
    process: Process,
    memory: Piece,
    /// Its manager session: the account that pays for it, and its badge.
    session: Option<(usize, u64)>,
}

/// What a child is, besides its mode and its capabilities.
#[derive(Clone, Copy)]
struct As {
    /// Whether it has a session with its manager.
    session: bool,
    core: usize,
    /// A server's.
    epoch: u8,
    /// How many milliseconds a passive server's worker works before its first
    /// receive.
    burn: u8,
}

/// One with a session, on the first core.
const MANAGED: As = As {
    session: true,
    core: 0,
    epoch: 1,
    burn: 0,
};
/// One without.
const ALONE: As = As {
    session: false,
    ..MANAGED
};

/// What the steps share: the program as a manager, and its own calls.
struct Calls<'l, 'p, 'a> {
    l: &'l mut Lab<'p>,
    caller: Caller<'a, Patient>,
    server: Small<'a>,
    desk: Desk<'a>,
    accounts: [Payer; CHILDREN],
    /// Which accounts pay for a child's session now.
    used: [bool; CHILDREN],
    /// How many children were spawned.
    spawned: u32,
    /// The most children at once in the step, which share [`CALL_BUDGET`].
    at_once: u64,
    /// Whether this is the step's first run, of two.
    first: bool,
    /// Whether it has called a passive server, which runs on its budget.
    passive: bool,
}

/// The program's own request-ID prefix.
fn prefix() -> Option<[u8; 8]> {
    Some(*b"testroot")
}

/// The options of a call that has [`WAIT_MS`].
fn soon() -> CallOptions {
    CallOptions::new(after_ms(WAIT_MS).map_or(Deadline::Inherit, Deadline::At))
}

impl<'a> Calls<'_, '_, 'a> {
    /// Spawns test-call in `mode`, with the capabilities `caps`.
    fn spawn(&mut self, mode: u8, what: As, caps: &[(&str, u64)]) -> Child {
        let given = what.session.then(|| {
            let Some(n) = self.used.iter().position(|u| !u) else {
                panic!("a fourth manager session at once");
            };
            self.used[n] = true;
            let (core, port) = self.server.split();
            let issue = Issue {
                served: 0,
                groups: Groups::All,
                object: Object::Unnamed,
                label: "test-call",
            };
            match core.issue(self.accounts[n], issue, port) {
                Ok(s) => (n, s),
                Err(e) => panic!("can't make a manager session: {e:?}"),
            }
        });
        self.spawned += 1;
        // The mode, then a prefix that no other process has, then the rest.
        let mut env = [
            mode, b'c', b'a', b'l', b'l', 0, 0, 0, 0, what.epoch, what.burn,
        ];
        env[5..9].copy_from_slice(&self.spawned.to_be_bytes());
        let sc = Sched {
            core: what.core,
            budget: CALL_BUDGET / self.at_once,
            ..CHILD_SCHED
        };

        let l = &mut *self.l;
        let memory = l.memory(CHILD_BITS);
        let begin = Begin {
            executable: l.call,
            job: l.job,
            memory,
            caller_thread: l.me,
            memory_endpoint: None,
            manager_session: given
                .as_ref()
                .map(|(_, s)| Endpoint::from(Slot(s.cap.address))),
            give_untyped: true,
            own_job: None,
        };
        let request_prefix = l.next_prefix();
        let r = (|| {
            let mut s = l.spawner.begin(begin)?;
            s.add(caps)?;
            s.environment(&env)?;
            s.start(Launch {
                priority: CHILD_PRIORITY,
                mcp: CHILD_PRIORITY,
                sc,
                id: None,
                request_prefix,
            })
        })();
        let process = match r {
            Ok(p) => p,
            Err(e) => panic!("spawn of test-call refused: {e:?}"),
        };
        // The child has its own copy.
        let session = given.map(|(n, s)| {
            self.caller.space.discard(&self.caller.kernel, s.cap);
            (n, s.badge.0)
        });
        Child {
            process,
            memory,
            session,
        }
    }

    /// Serves until the child has said something to its manager, and returns
    /// it. It must have come on the child's own session. When nothing comes,
    /// the test fails with what became of one of `all`.
    fn hears(&mut self, from: &Child, all: &[&Child]) -> Said {
        let turn = self.server.turn(&mut self.desk, &mut [0; MAX_INLINE]);
        match (turn, self.desk.said.take()) {
            (Turn::Message, Some((said, badge))) => {
                let session = from.session.map(|(_, b)| b);
                assert_eq!(Some(badge), session, "{said:?} came on another badge");
                said
            }
            (Turn::Stop(Stop::Canceled), None) => {
                // It says what the child panicked with, if one did.
                self.ends(all);
                panic!("a child exited, and didn't call its manager");
            }
            other => panic!("the manager's turn: {other:?}"),
        }
    }

    /// Waits until one of `all` ends, which must be the first, with status 0.
    /// Returns the reply object that its fault holds.
    fn ends(&mut self, all: &[&Child]) -> CSlot {
        let (i, reply) = self.one_ends(all);
        assert_eq!(i, 0, "another child ended first");
        reply
    }

    /// Waits until one of `all` ends, whichever, with status 0. Returns which
    /// that is, and the reply object that its fault holds.
    fn one_ends(&mut self, all: &[&Child]) -> (usize, CSlot) {
        let processes = all.iter().map(|c| &c.process);
        let (i, ended, reply) = self.l.wait_any(processes, after_ms(PATIENCE_MS));
        let Some(child) = all.get(i) else {
            panic!("a child that isn't there");
        };
        check(&child.process, &ended);
        (i, reply)
    }

    /// Hears that a child reports this number.
    fn reports(&mut self, from: &Child, all: &[&Child], n: u32) {
        let said = self.hears(from, all);
        assert_eq!(said, Said::Report(Status::RUNNING, n));
    }

    /// Ends the sessions that a child's account pays for: its manager
    /// session. A copy that the child has goes with them.
    fn end_session(&mut self, child: &mut Child) {
        let Some((n, _)) = child.session.take() else {
            panic!("the child has no session");
        };
        let (core, port) = self.server.split();
        let ended = core.end_sessions_of(self.accounts[n], &mut self.desk, port);
        assert_eq!(ended, 1, "the child's sessions");
        self.used[n] = false;
    }

    /// Tears a child down, whether it has ended or not, and ends its session
    /// if that hasn't. `reply` is the reply object that its fault holds.
    fn end(&mut self, mut child: Child, reply: Option<CSlot>) {
        if child.session.is_some() {
            self.end_session(&mut child);
        }
        if let Err(e) = self.l.spawner.teardown(child.process) {
            panic!("teardown: {e:?}");
        }
        if let Some(r) = reply {
            self.l.remove(r);
        }
        self.l.spare(child.memory);
    }

    /// What a step must leave as it was. A slot with a session that the program
    /// keeps, since its close failed, isn't lost: `aspis-session` frees it when
    /// it keeps the next one.
    ///
    /// Only a passive server's grant minter can be such a session, when the
    /// program's budget ends in the close. The program has one at a time, and
    /// the server's end takes its capability, so there is never a second.
    fn state(&mut self) -> (State, u64) {
        let space = self.caller.space;
        let kept = space.unclosed() as u64;
        let most = u64::from(self.passive);
        assert!(kept <= most, "the program keeps {kept} sessions");
        (self.l.state(), space.available() + kept)
    }

    /// Runs a step twice (module docs), and reports it. It has this many
    /// children at once, at most.
    fn step(&mut self, n: u64, at_once: u64, f: fn(&mut Self)) {
        self.at_once = at_once;
        self.first = true;
        f(self);
        self.first = false;
        let before = self.state();
        f(self);
        let now = self.state();
        assert!(now == before, "R{n}: {before:x?} became {now:x?}");
        passed(n);
    }

    /// Spawns a server on an endpoint of its own, and takes its grant
    /// minter.
    fn server(&mut self) -> (Child, Minter<'a>) {
        self.server_as(mode::SERVE, MANAGED, &[])
    }

    fn server_as(&mut self, mode: u8, what: As, caps: &[(&str, u64)]) -> (Child, Minter<'a>) {
        let server = self.spawn(mode, what, caps);
        let minter = self.starts(&server);
        (server, minter)
    }

    /// Hears a server announce its grant minter, and then that it is ready.
    fn starts(&mut self, server: &Child) -> Minter<'a> {
        assert_eq!(self.hears(server, &[server]), Said::Announced);
        let Some(minter) = self.desk.minter.take() else {
            panic!("no grant minter");
        };
        assert_eq!(self.hears(server, &[server]), Said::Ready);
        grants::Client {
            channel: Session::new(&self.caller, minter, grants::MINOR),
        }
    }

    /// Mints a grant that allows these majors of the server's interface, each
    /// with these action groups, or with every method.
    fn grant(
        &mut self,
        server: (&Child, &mut Minter<'a>),
        number: u32,
        allows: &[(u16, Option<&[Str<'_>]>)],
    ) -> CSlot {
        self.grant_of(CALLS, server, number, allows)
    }

    /// The same, of the interface with this object ID.
    fn grant_of(
        &mut self,
        interface: [u8; 32],
        (server, minter): (&Child, &mut Minter<'a>),
        number: u32,
        allows: &[(u16, Option<&[Str<'_>]>)],
    ) -> CSlot {
        let req = minting::mint::Request {
            number,
            object: None,
            role: None,
            label: "test-call".into(),
            remote: false,
            unknown_: unknown(),
        };
        let grant = match minter.mint(&soon(), req) {
            Ok(mut got) => got.caps.take(got.reply.grant),
            Err(e) => {
                self.ends(&[server]);
                panic!("mint: {e:?}");
            }
        };
        for &(major, groups) in allows {
            let req = minting::allow::Request {
                number,
                allows: grants::types::Allowed {
                    interface,
                    major,
                    groups: groups.map(Seq::Slice),
                    unknown_: unknown(),
                },
                unknown_: unknown(),
            };
            if let Err(e) = minter.allow(&soon(), req) {
                self.ends(&[server]);
                panic!("allow major {major}: {e:?}");
            }
        }
        match grant {
            Some(g) => g,
            None => panic!("mint gave no grant"),
        }
    }

    /// Mints a grant that allows all of major 2.
    fn grant_all(&mut self, server: &Child, minter: &mut Minter<'a>, number: u32) -> CSlot {
        self.grant((server, minter), number, &[(2, None)])
    }

    /// Ends the sessions that were bound with a grant.
    fn end_grant(&mut self, minter: &mut Minter<'a>, number: u32) {
        let unknown_ = unknown();
        let req = minting::end_sessions::Request { number, unknown_ };
        if let Err(e) = minter.end_sessions(&soon(), req) {
            panic!("end_sessions: {e:?}");
        }
    }

    /// Deletes a grant's capability. A grant isn't a session, so nothing
    /// closes it.
    fn forget(&mut self, grant: CSlot) {
        self.caller.space.discard(&self.caller.kernel, grant);
    }

    /// Runs one client of a server to its end, with one grant, which allows
    /// it group `read` of major 1 and all of major 2.
    fn one_client(&mut self, mode: u8) {
        let (server, mut minter) = self.server();
        let read = ["read".into()];
        let allows = [(1, Some(&read[..])), (2, None)];
        let grant = self.grant((&server, &mut minter), 1, &allows);
        let client = self.spawn(mode, ALONE, &[("grant", grant.address)]);
        let reply = self.ends(&[&client, &server]);
        self.end(client, Some(reply));
        self.forget(grant);
        // It closes the session, which the server answers.
        drop(minter);
        self.end(server, None);
    }
}

/// The session that mints a server's grants.
type Minter<'a> = grants::Client<Session<'a, Patient>>;

/// Checks that a child exited with status 0. One that panicked fails the
/// test with its own message, which is on its stack still.
fn check(p: &Process, ended: &Ended) {
    let text = match ended.ending() {
        Ending::Exit {
            status: exit::PANIC,
            x1: at,
            x2: len,
        } => space::Calls::read_memory(&p.address_space(), at, len.min(512) as u16),
        _ => return ended.passed("test-call"),
    };
    let Ok(text) = text else {
        panic!("test-call panicked, with no message to read");
    };
    let text = text.data.as_slice();
    let whole = match core::str::from_utf8(text) {
        Ok(t) => t,
        Err(e) => core::str::from_utf8(&text[..e.valid_up_to()]).unwrap_or_default(),
    };
    panic!("{whole}");
}

/// R19: `ready` comes from a child on the badge that was made for it. One
/// that was given no session finds none.
fn ready(c: &mut Calls<'_, '_, '_>) {
    let child = c.spawn(mode::READY, MANAGED, &[]);
    assert_eq!(c.hears(&child, &[&child]), Said::Ready);
    let reply = c.ends(&[&child]);
    c.end(child, Some(reply));

    let child = c.spawn(mode::ALONE, ALONE, &[]);
    let reply = c.ends(&[&child]);
    c.end(child, Some(reply));
}

/// R20: the child has a context configured, and then the program ends its
/// session, between two messages. The child's next call may wait in the
/// queue by then, or not have been made: it finds its session ended.
fn configure(c: &mut Calls<'_, '_, '_>) {
    let mut child = c.spawn(mode::CONFIGURE, MANAGED, &[]);
    assert_eq!(c.hears(&child, &[&child]), Said::Configured);
    c.reports(&child, &[&child], 1);
    c.end_session(&mut child);
    let reply = c.ends(&[&child]);
    c.end(child, Some(reply));
}

/// R21: binds, through a grant that the server minted for the program.
fn bind(c: &mut Calls<'_, '_, '_>) {
    c.one_client(mode::BIND);
}

/// R22: a session's duplicate.
fn dup(c: &mut Calls<'_, '_, '_>) {
    c.one_client(mode::DUP);
}

/// R23: the sessions of one grant end while the client has one, and those of
/// another grant don't. The client waits meanwhile for the answer to its
/// second report.
fn end_sessions(c: &mut Calls<'_, '_, '_>) {
    let (server, mut minter) = c.server();
    let grants = [1, 2].map(|n| c.grant_all(&server, &mut minter, n));
    let caps = [("grant", grants[0].address), ("other", grants[1].address)];
    let client = c.spawn(mode::ENDED, MANAGED, &caps);
    let all = [&client, &server];
    c.reports(&client, &all, 1);
    c.end_grant(&mut minter, 1);
    c.reports(&client, &all, 2);
    let reply = c.ends(&all);
    c.end(client, Some(reply));
    for g in grants {
        c.forget(g);
    }
    drop(minter);
    c.end(server, None);
}

/// R24: a client has one server call the other.
fn nest(c: &mut Calls<'_, '_, '_>) {
    let (relay, mut minter) = c.server();
    let (other, mut second) = c.server();
    let grants = [
        c.grant_all(&relay, &mut minter, 1),
        c.grant_all(&other, &mut second, 1),
    ];
    let caps = [("grant", grants[0].address), ("other", grants[1].address)];
    let client = c.spawn(mode::NEST, ALONE, &caps);
    let reply = c.ends(&[&client, &relay, &other]);
    c.end(client, Some(reply));
    for g in grants {
        c.forget(g);
    }
    drop((minter, second));
    c.end(relay, None);
    c.end(other, None);
}

/// R25: the server says that the client's call runs, and the program cancels
/// the client's thread, whose wait ends. The client sees to the rest. Only
/// the first run has a call time out, since that takes 1 s and leaves nothing
/// that the program could find.
fn again(c: &mut Calls<'_, '_, '_>) {
    let (server, mut minter) = c.server();
    let grant = c.grant_all(&server, &mut minter, 1);
    let late = c.first;
    let mode = if late { mode::LATE } else { mode::AGAIN };
    let client = c.spawn(mode, ALONE, &[("grant", grant.address)]);
    let all = [&client, &server];
    // The first of the methods that add to run.
    c.reports(&server, &all, 1);
    if let Err(e) = thread::Calls::cancel(&client.process.thread()) {
        panic!("can't cancel the client's wait: {e:?}");
    }
    // The third, which outlasts its caller's deadline. Had the first run
    // again, that would be the second.
    if late {
        c.reports(&server, &all, 3);
    }
    let reply = c.ends(&all);
    c.end(client, Some(reply));
    c.forget(grant);
    drop(minter);
    c.end(server, None);
}

/// R26: one client goes while the server works on its call, and the other
/// sees what the server keeps of it.
fn goes(c: &mut Calls<'_, '_, '_>) {
    let gate = c.l.make(Obj::Eventcount);
    let (server, mut minter) = c.server();
    let grants = [1, 2].map(|n| c.grant_all(&server, &mut minter, n));
    let caps = grants.map(|g| [("grant", g.address), ("gate", gate.address)]);
    let witness = c.spawn(mode::WITNESS, MANAGED, &caps[0]);
    c.reports(&witness, &[&witness, &server], 1);
    let client = c.spawn(mode::GOES, ALONE, &caps[1]);
    c.reports(&server, &[&client, &witness, &server], 1);
    c.end(client, None);
    // Nobody waits for the answer that comes now.
    assert!(c.caller.kernel.advance(gate), "no gate");
    c.reports(&witness, &[&witness, &server], 2);
    c.end_grant(&mut minter, 2);
    c.reports(&witness, &[&witness, &server], 3);
    let reply = c.ends(&[&witness, &server]);
    c.end(witness, Some(reply));
    for g in grants {
        c.forget(g);
    }
    drop(minter);
    c.end(server, None);
    c.l.remove(gate);
}

/// R27: a stream, whose reader is on another core than the server and the
/// process that has items put in, when there is one. On one core that process
/// runs only once the reader waits, so an item then comes between an empty
/// pull and the wait only in the reader's first part, which does it by hand.
/// `aspis-session`'s host tests put one there for `Pull` too.
fn stream(c: &mut Calls<'_, '_, '_>) {
    let got = c.l.make(Obj::Eventcount);
    let (server, mut minter) = c.server();
    let grant = c.grant_all(&server, &mut minter, 1);
    let caps = [("grant", grant.address), ("got", got.address)];
    let away = As {
        core: usize::from(c.l.cores > 1),
        ..ALONE
    };
    let reader = c.spawn(mode::READ, away, &caps);
    let pusher = c.spawn(mode::PUSH, ALONE, &caps);
    let (first, reply) = c.one_ends(&[&reader, &pusher, &server]);
    let (ended, last) = match first {
        0 => (reader, pusher),
        1 => (pusher, reader),
        _ => panic!("the server ended"),
    };
    c.end(ended, Some(reply));
    let reply = c.ends(&[&last, &server]);
    c.end(last, Some(reply));
    c.forget(grant);
    drop(minter);
    c.end(server, None);
    c.l.remove(got);
}

/// R28: the program holds the endpoint of a server that goes during a call,
/// and starts the next server on it. The client's call goes to that one by
/// itself: its session's capability outlives the server that minted it.
fn left(c: &mut Calls<'_, '_, '_>) {
    let (plain, endpoint) = (c.l.make(Obj::Endpoint), c.l.make(Obj::Endpoint));
    let caps = [("endpoint", endpoint.address)];
    let (server, mut minter) = c.server_as(mode::SERVE, MANAGED, &caps);
    let grant = c.grant_all(&server, &mut minter, 1);
    // While the server can still answer the close.
    drop(minter);

    // First a plain call, under which a process goes that only receives.
    let raw = [("endpoint", plain.address)];
    let taker = c.spawn(mode::TAKE, MANAGED, &raw);
    let caps_ = [raw[0], ("grant", grant.address)];
    let client = c.spawn(mode::LEFT, ALONE, &caps_);
    c.reports(&taker, &[&client, &taker, &server], 1);
    c.end(taker, None);

    // The client's call runs, and won't end.
    c.reports(&server, &[&client, &server], 1);
    c.end(server, None);
    let next = As {
        epoch: MANAGED.epoch + 1,
        ..MANAGED
    };
    let (server, minter) = c.server_as(mode::TALLY, next, &caps);
    // Two messages came on the old session: the same request, once, and the
    // close.
    c.reports(&server, &[&client, &server], 1);
    c.reports(&server, &[&client, &server], 2);
    let reply = c.ends(&[&client, &server]);
    c.end(client, Some(reply));
    c.forget(grant);
    // The third is the close of the program's own session. The server
    // answers a message before it reports it, and hears nothing until the
    // report is taken. So had there been a third one before, this close would
    // go unanswered, and a second copy of the session would outlive it.
    let k = c.caller.kernel;
    let Some(copy) = c.caller.space.alloc() else {
        panic!("no free slot");
    };
    if let Err(e) = k.copy(*minter.channel.cap(), copy, Rights(15)) {
        panic!("can't copy the program's session: {e:?}");
    }
    assert!(k.identify(copy).is_some());
    drop(minter);
    let closed = k.identify(copy).is_none();
    assert!(closed, "more than two messages came on the old session");
    c.caller.space.free(copy);
    c.reports(&server, &[&server], 3);
    c.end(server, None);
    c.l.remove(endpoint);
    c.l.remove(plain);
}

/// R29: a one-way request to a server, and then the program answers the
/// client itself, by the kernel's calls alone.
fn rules(c: &mut Calls<'_, '_, '_>) {
    let (peer, given) = (c.l.make(Obj::Endpoint), c.l.make(Obj::Eventcount));
    let answer = c.l.make(Obj::Reply);
    let kernel = c.caller.kernel;
    for _ in 0..7 {
        assert!(kernel.advance(given));
    }
    let slots = [(); 3].map(|()| c.l.slot());
    // Nobody receives on the endpoint, so a send that doesn't wait fails, and
    // leaves nothing. A receive ends at its deadline, or at once when that has
    // passed, and the reply object is free each time.
    let sent = kernel.send(peer, b"nobody", &[None; 3], Some(AT_ONCE));
    assert_eq!(sent, Err(Stopped::TimedOutBefore));
    for ms in [0, 20] {
        let by = after_ms(ms);
        assert!(by.is_some(), "no clock");
        let r = kernel.recv(peer, answer, &slots, by);
        assert_eq!(r, Err(RecvError::TimedOut), "{ms} ms");
        assert!(by.is_some_and(|by| kernel.now() >= by), "{ms} ms");
    }
    let (server, mut minter) = c.server();
    let grant = c.grant_all(&server, &mut minter, 1);
    let caps = [("grant", grant.address), ("peer", peer.address)];
    let client = c.spawn(mode::RULES, ALONE, &caps);
    // Nobody waits for the first one's answer. The reply object is as good
    // as before.
    let two = [Some(given), Some(given), None];
    let turns = [
        (&b"one-way"[..], [None; 3], Err(ReplyError::NoCaller)),
        (&b"at once"[..], [None; 3], Err(ReplyError::NoCaller)),
        (&b"raw"[..], two, Ok(())),
    ];
    for (what, caps, end) in turns {
        match kernel.recv(peer, answer, &slots, None) {
            Ok(d) => assert_eq!(d.data.as_slice(), what),
            Err(e) => {
                c.ends(&[&client, &server]);
                panic!("no message from the client: {e:?}");
            }
        }
        assert_eq!(kernel.reply(answer, b"two", &caps), end);
    }
    let reply = c.ends(&[&client, &server]);
    c.end(client, Some(reply));
    c.forget(grant);
    drop(minter);
    c.end(server, None);
    for s in [peer, given, answer].into_iter().chain(slots) {
        c.l.remove(s);
    }
}

/// A step: its number, how many children it has at once, at most, and what
/// it does.
type Step = (u64, u64, fn(&mut Calls<'_, '_, '_>));

/// Runs R19 to R29. `slots` are the program's own free root slots, and
/// `control` has a scheduling control for each core.
pub fn run(l: &mut Lab<'_>, slots: &mut Slots, control: &[SchedControl]) {
    let steps: [Step; 11] = [
        (19, 2, ready),
        (20, 2, configure),
        (21, 2, bind),
        (22, 2, dup),
        (23, 2, end_sessions),
        (24, 3, nest),
        (25, 2, again),
        (26, 3, goes),
        (27, 3, stream),
        (28, 3, left),
        (29, 2, rules),
    ];
    all(l, slots, control, &steps);
}

/// Runs R40, long messages ([`bodies`]).
pub fn run_bodies(l: &mut Lab<'_>, slots: &mut Slots, control: &[SchedControl]) {
    all(l, slots, control, &bodies::STEPS);
}

/// Runs R41 to R49, the passive server's and the entropy service's
/// ([`passive`]).
pub fn run_passive(l: &mut Lab<'_>, slots: &mut Slots, control: &[SchedControl]) {
    all(l, slots, control, &passive::STEPS);
}

/// Runs these steps, as the manager of their children, and gives the slots
/// back.
fn all(l: &mut Lab<'_>, slots: &mut Slots, control: &[SchedControl], steps: &[Step]) {
    let hz = match time::frequency() {
        Ok(hz) => hz,
        Err(e) => panic!("clock/frequency: {e:?}"),
    };
    let Some(kernel) = Rt::new().map(Patient) else {
        panic!("the program can't make calls");
    };
    let own = Space::new(slots);
    let caller = Caller {
        kernel,
        space: &own,
        prefix,
        timing: Timing::at(hz),
    };
    let (endpoint, reply) = (l.make(Obj::Endpoint), l.make(Obj::Reply));
    let parts = Parts {
        endpoint,
        reply,
        limits: LIMITS,
        epoch: 1,
        served: &SERVED,
        long: None,
    };
    let mut server: Small<'_> = match Server::start(parts, &caller, Bootstrap) {
        Ok(s) => s,
        Err(e) => panic!("the manager doesn't start: {e:?}"),
    };
    let accounts = [(); CHILDREN].map(|()| match server.split().0.open_account() {
        Some(p) => p,
        None => panic!("no account for a child"),
    });
    let mut c = Calls {
        l,
        desk: Desk {
            kernel,
            space: &own,
            control,
            said: None,
            minter: None,
        },
        caller,
        server,
        accounts,
        used: [false; CHILDREN],
        spawned: 0,
        at_once: 1,
        first: true,
        passive: false,
    };
    for &(n, at_once, f) in steps {
        c.step(n, at_once, f);
    }
    drop(c);
    l.remove(reply);
    l.remove(endpoint);
    *slots = own.into_slots();
}
