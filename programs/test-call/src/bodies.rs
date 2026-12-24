// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! R40: long messages on the real kernel (C18; ADR 0064, rule 11; docs/
//! design/call-language.md, "Spilling"), a server and its client. Bodies go in
//! memory objects both ways, through `aspis-session`'s buffers and copiers.
//!
//! **A copy is stopped, and not raced.** The server's kernel is the real one,
//! but for a copy, which can stop once before a piece that the client named
//! ([`Pausing`]). The client then takes the memory back or writes to it, and
//! lets the server go on. So what it does falls between the same two reads on
//! a machine of any speed, and on one core.
//!
//! The client also takes the memory back at times of its own, in the middle
//! of whatever the server does ([`Me::race`]). It asks only that every request is
//! accounted for.
//!
//! **Every request that the client sends is counted** ([`Seen`]): what the
//! server says of its copies must be what the client expects, each time.

use core::cell::Cell;

use aspis_call::{
    MAX_INLINE,
    authorize::{Bootstrap, Objects},
    client::Stopped,
    extension::Extensions,
    header::{Answer, Info, Message, REQUEST_WORDS, RequestHead, ResponseHead, WORD},
    limits::{Bound, Limits, Served, Table, Timing},
    loans::Loan,
    server::{Host, Service},
    spill::SpillRef,
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::manager::v1::types::Status;
use aspis_rt::{
    ipc::Delivered,
    kernel::Memory,
    slots::CSlot,
    start::Start,
    untyped::{Object as Obj, Pool},
    window::{Area, Copier, CopyError, Rw},
};
use aspis_session::{
    Binder, Buffer, Caller, Kernel, Long, LongParts, Parts, Rt, Server, Session, Space, Turn,
    Until, Want,
    ids::PROCESS,
    kernel::{Caps, RecvError, ReplyError, WaitError},
    port::Copies,
    space::Three,
};
use aspis_startup_block::MAX_PIECES;
use idl_rt::{
    cap::{CapArg, Rights},
    channel::{Ctx, Fail, Request, Responder},
    envelope,
    error::{LocalError, Outcome, RpcError},
    kernel::Slot,
    meta::Identity,
    rpc::v1::errors::detail,
    view::{Bytes, Unknown},
    wire::{EncodeCx, Writer},
};

use crate::{
    Calls,
    client::{said, three},
    interfaces::org::example::long::v1::{self, methods},
    limit, make, manager, named, opts, passes, prefix,
    server::Itself,
};

const PAGE: usize = 4_096;
/// The octets of the longest body that a method takes or gives.
const LONGEST: usize = 16_000;
/// What goes around it in the message: its length, and an empty tail.
const AROUND: usize = 8;
/// The octets of the longest request or answer, without its header.
const WHOLE: usize = LONGEST + AROUND;
/// The pages that one of those fits in.
const PAGES: usize = WHOLE.div_ceil(PAGE);
/// How many octets the kernel reads at a time, and so how many reads the
/// longest body takes.
const PIECE: usize = 512;
const PIECES: usize = WHOLE.div_ceil(PIECE);

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

/// The process's own addresses, for windows.
struct Views(Option<Area>);

impl Views {
    fn of(start: &Start<'_>) -> Views {
        Views(start.area())
    }

    /// The next `pages` pages of them.
    fn take(&mut self, pages: usize) -> Area {
        match self.0.take().map(|a| a.split(pages as u64)) {
            Some(Ok((area, rest))) => {
                self.0 = rest;
                area
            }
            _ => panic!("no addresses for {pages} pages"),
        }
    }
}

/// Memory for one long body, and a window onto it. No page of it is there yet.
fn memory(untyped: &mut Pool<MAX_PIECES>, space: &Space, views: &mut Views) -> (CSlot, Rw) {
    let Some(slot) = space.alloc() else {
        panic!("no free slot");
    };
    if let Err(e) = untyped.make_memory(PAGES as u64, &slot) {
        panic!("no memory object: {e:?}");
    }
    let memory = Memory::from(Slot(slot.address));
    match Rw::map_in(views.take(PAGES), memory, 0) {
        Ok(window) => (slot, window),
        Err((_, e)) => panic!("no window: {e:?}"),
    }
}

/// A buffer, and the slot of its memory object.
fn buffer<'a, K: Kernel<Window = Rw>>(
    k: &K,
    untyped: &mut Pool<MAX_PIECES>,
    space: &'a Space,
    views: &mut Views,
) -> (Buffer<'a, K>, CSlot) {
    let (slot, window) = memory(untyped, space, views);
    match Buffer::new(k, space, slot, window) {
        Ok(b) => (b, slot),
        Err(e) => panic!("no buffer: {e:?}"),
    }
}

// ---- The server -------------------------------------------------------------

/// Where the server's next copy stops.
struct Stop {
    /// Before this piece. None: nowhere.
    before: Cell<Option<u32>>,
    /// How many there were.
    stops: Cell<u64>,
    reached: CSlot,
    go: CSlot,
}

/// The server's kernel: the real one, but for a copy, which stops once where
/// [`Stop`] says.
#[derive(Clone, Copy)]
struct Pausing<'k, 'a> {
    caller: &'k Calls<'a>,
    stop: &'k Stop,
}

impl Pausing<'_, '_> {
    fn rt(&self) -> &Rt {
        &self.caller.kernel
    }

    /// Says that the copy has come this far, and waits until the client has
    /// done its part, for 5 s at most.
    fn wait(&self) {
        let n = self.stop.stops.get() + 1;
        self.stop.stops.set(n);
        assert!(self.rt().advance(self.stop.reached), "no client");
        passes(self.caller, self.stop.go, n);
    }
}

impl Kernel for Pausing<'_, '_> {
    type Serving = <Rt as Kernel>::Serving;
    type Copier = <Rt as Kernel>::Copier;
    type Window = <Rt as Kernel>::Window;

    fn copy_out(
        &self,
        copier: &mut Self::Copier,
        from: CSlot,
        offset: u64,
        out: &mut [u8],
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<(), CopyError> {
        let (mut before, mut piece) = (self.stop.before.take(), 0);
        let mut ask = || {
            if before == Some(piece) {
                before = None;
                self.wait();
            }
            piece += 1;
            go_on()
        };
        let r = self.rt().copy_out(copier, from, offset, out, &mut ask);
        assert!(before.is_none(), "a copy that ended before its stop: {r:?}");
        r
    }

    fn now(&self) -> u64 {
        self.rt().now()
    }
    fn sleep_until(&self, count: u64) -> bool {
        self.rt().sleep_until(count)
    }
    fn call(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, Stopped> {
        self.rt().call(on, message, caps, receive, deadline)
    }
    fn send(
        &self,
        on: CSlot,
        message: &[u8],
        caps: &Caps,
        deadline: Option<u64>,
    ) -> Result<(), Stopped> {
        self.rt().send(on, message, caps, deadline)
    }
    fn nb_send(&self, on: CSlot, message: &[u8]) {
        self.rt().nb_send(on, message);
    }
    fn recv(
        &self,
        on: CSlot,
        reply: CSlot,
        receive: &Three,
        deadline: Option<u64>,
    ) -> Result<Delivered, RecvError> {
        self.rt().recv(on, reply, receive, deadline)
    }
    fn reply(&self, reply: CSlot, message: &[u8], caps: &Caps) -> Result<(), ReplyError> {
        self.rt().reply(reply, message, caps)
    }
    fn reply_recv(
        &self,
        on: CSlot,
        reply: CSlot,
        message: &[u8],
        caps: &Caps,
        receive: &Three,
    ) -> Result<Delivered, RecvError> {
        self.rt().reply_recv(on, reply, message, caps, receive)
    }
    fn calls_only(&self, on: CSlot) -> Option<bool> {
        self.rt().calls_only(on)
    }
    fn mint(&self, from: CSlot, to: CSlot, badge: u64) -> Result<(), LocalError> {
        self.rt().mint(from, to, badge)
    }
    fn copy(&self, from: CSlot, to: CSlot, rights: Rights) -> Result<(), LocalError> {
        self.rt().copy(from, to, rights)
    }
    fn move_to(&self, from: CSlot, to: CSlot) -> Result<(), LocalError> {
        self.rt().move_to(from, to)
    }
    fn revoke(&self, slot: CSlot) -> bool {
        self.rt().revoke(slot)
    }
    fn delete(&self, slot: CSlot) -> bool {
        self.rt().delete(slot)
    }
    fn cancel_badged_sends(&self, on: CSlot) -> bool {
        self.rt().cancel_badged_sends(on)
    }
    fn identify(&self, slot: CSlot) -> Option<Identity<'static>> {
        self.rt().identify(slot)
    }
    fn advance(&self, eventcount: CSlot) -> bool {
        self.rt().advance(eventcount)
    }
    fn count(&self, eventcount: CSlot) -> Option<u64> {
        self.rt().count(eventcount)
    }
    fn wait_count(
        &self,
        eventcount: CSlot,
        target: u64,
        deadline: Option<u64>,
    ) -> Result<u64, WaitError> {
        self.rt().wait_count(eventcount, target, deadline)
    }
    fn served_deadline(&self) -> Option<u64> {
        self.rt().served_deadline()
    }
    fn serve(&self, deadline: Option<u64>) -> Self::Serving {
        self.rt().serve(deadline)
    }
    fn longest(&self, copier: &Self::Copier) -> u64 {
        self.rt().longest(copier)
    }
    fn write(&self, window: &Self::Window, offset: u64, data: &[u8]) -> bool {
        self.rt().write(window, offset, data)
    }
    fn read(&self, window: &Self::Window, offset: u64, out: &mut [u8]) -> bool {
        self.rt().read(window, offset, out)
    }
    fn window_len(&self, window: &Self::Window) -> u64 {
        self.rt().window_len(window)
    }
}

static SERVED: [Served; 1] = [Served {
    meta: &v1::META,
    highest_minor: v1::MINOR,
}];

/// How many buffers it has: one that the client's account keeps, and two that
/// it may borrow.
const BUFFERS: usize = 3;
const SHARES: Table = Table {
    total: BUFFERS as u16,
    floor: 1,
    max: BUFFERS as u8,
};

/// For one client, with four sessions of one grant. A mark stays until its
/// request's deadline and a second more, so there is one for each `pour` of a
/// run: 5 stopped copies, and [`PLAIN`] and [`ROUNDS`].
const LIMITS: Limits = Limits {
    slots: 32,
    runtime_slots: 16,
    grants: 1,
    issued: 0,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 2 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 16,
        floor: 4,
        max: 8,
    },
    marks: Table {
        total: 34,
        floor: 1,
        max: 32,
    },
    badges_per_session: 2,
    cells_per_badge: 6,
    marks_per_badge: 32,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};
const _: () = assert!(5 + PLAIN + ROUNDS <= LIMITS.marks_per_badge as u64);

/// The tables that [`LIMITS`] needs.
type Small<'s, K> = Server<'s, K, Bootstrap, 1, 2, 16, 0, 16, 34>;

/// The service.
struct Shop<'k> {
    stop: &'k Stop,
    space: &'k Space,
    times: u32,
    sum: u64,
    copies: Copies,
}

impl v1::Server for Shop<'_> {
    type Cap = CSlot;

    fn echo<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::echo::Request<'a>,
    ) -> Result<methods::echo::Reply<'a>, Fail<'a, v1::errors::Error<'a>>> {
        Ok(methods::echo::Reply {
            data: req.data,
            unknown_: unknown(),
        })
    }

    fn pour<'a>(&'a mut self, _: &Ctx<'a, CSlot>, req: methods::pour::Request<'a>) {
        self.times += 1;
        self.sum = sum(&req.data);
    }

    fn poured<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::poured::Request<'a>,
    ) -> Result<methods::poured::Reply<'a>, Fail<'a, v1::errors::Error<'a>>> {
        Ok(methods::poured::Reply {
            times: self.times,
            sum: self.sum,
            whole: self.copies.whole,
            refused: self.copies.refused,
            cut: self.copies.cut,
            unknown_: unknown(),
        })
    }

    fn stop_at<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::stop_at::Request<'a>,
    ) -> Result<methods::stop_at::Reply<'a>, Fail<'a, v1::errors::Error<'a>>> {
        self.stop.before.set(Some(req.piece));
        Ok(methods::stop_at::Reply {
            unknown_: unknown(),
        })
    }

    fn free_slots<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::free_slots::Request<'a>,
    ) -> Result<methods::free_slots::Reply<'a>, Fail<'a, v1::errors::Error<'a>>> {
        Ok(methods::free_slots::Reply {
            slots: self.space.available(),
            unknown_: unknown(),
        })
    }
}

/// It has no streams.
impl Source for Shop<'_> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Shop<'_> {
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
        v1::dispatch(self, req, resp);
    }
}

/// Serves for good (`mode::LENDS`).
#[inline(never)]
pub fn serve(start: &mut Start<'_>, caller: &Calls<'_>, epoch: u16) -> ! {
    let stop = Stop {
        before: Cell::new(None),
        stops: Cell::new(0),
        reached: named(start, "reached"),
        go: named(start, "go"),
    };
    let kernel = Pausing {
        caller,
        stop: &stop,
    };
    let space = caller.space;
    let mine = Caller {
        kernel,
        space,
        prefix,
        // A copy that stops waits for the client, which may be slow. A loan
        // is about 0.2 s then.
        timing: Timing {
            copy: 10 * caller.timing.hz,
            ..caller.timing
        },
    };
    let mut views = Views::of(start);
    let copier = Copier::new(views.take(PAGES + 1));
    let mut buffers = [(); BUFFERS].map(|()| buffer(&kernel, start.untyped, space, &mut views).0);
    let mut room = [0; PAGES * PAGE];
    let mut loans = [Loan::Free; BUFFERS];
    let parts = Parts {
        endpoint: make(start.untyped, space, Obj::Endpoint),
        reply: make(start.untyped, space, Obj::Reply),
        limits: LIMITS,
        epoch,
        served: &SERVED,
        long: Some(LongParts {
            copier,
            room: &mut room,
            buffers: &mut buffers,
            loans: &mut loans,
            shares: SHARES,
        }),
    };
    let mut server: Small<'_, _> = match Server::start(parts, &mine, Bootstrap) {
        Ok(s) => s,
        Err(e) => panic!("the server doesn't start: {e:?}"),
    };
    let (core, port) = server.split();
    let minter = match core.issue_minter(port) {
        Ok(m) => m.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    let mut manager = manager(start, caller);
    if let Err(e) = manager.announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
    if let Err(e) = manager.ready(limit()) {
        panic!("ready: {e:?}");
    }
    let mut shop = Shop {
        stop: &stop,
        space,
        times: 0,
        sum: 0,
        copies: Copies::default(),
    };
    let mut buf = [0; PAGES * PAGE];
    loop {
        match server.turn(&mut shop, &mut buf) {
            Turn::Message => shop.copies = server.split().1.copies(),
            t => panic!("the server's turn: {t:?}"),
        }
    }
}

// ---- The client -------------------------------------------------------------

/// The octets of the longest body that goes in its message: a request's, and
/// an answer's.
const ASKS: usize = MAX_INLINE - HEAD - AROUND;
const GETS: usize = MAX_INLINE - ResponseHead::OCTETS - AROUND;
/// The octets of a request's header, without extensions.
const HEAD: usize = REQUEST_WORDS as usize * WORD;

/// The rounds of [`Me::race`]: first those in which nothing is taken back.
const PLAIN: u64 = 3;
const ROUNDS: u64 = 16;

type Client<'a> = v1::Client<Session<'a, Rt, { PAGES * PAGE }>>;

fn sum(octets: &[u8]) -> u64 {
    octets.iter().map(|o| u64::from(*o)).sum()
}

/// What the server has seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
struct Seen {
    times: u32,
    sum: u64,
    copies: Copies,
}

impl Seen {
    /// Another `pour` ran, and added up to this.
    fn ran(self, sum: u64) -> Seen {
        let whole = self.copies.whole + 1;
        Seen {
            times: self.times + 1,
            sum,
            copies: Copies {
                whole,
                ..self.copies
            },
        }
    }

    /// Another request was refused before a piece of it was read.
    fn refused(mut self) -> Seen {
        self.copies.refused += 1;
        self
    }

    /// The same, after one was.
    fn cut(mut self) -> Seen {
        self.copies.cut += 1;
        self
    }
}

/// The client's end.
struct Me<'m, 'a> {
    caller: &'m Calls<'a>,
    /// What long messages need. A session has it for the time of a call.
    long: Option<Long<'a, Rt>>,
    /// The last body, and the whole of its message but for the header.
    data: &'m mut [u8; LONGEST],
    whole: &'m mut [u8; WHOLE],
    /// How many bodies there were.
    bodies: u64,
    /// What the server must have seen.
    seen: Seen,
    /// How often the server has stopped, and where it says so and waits.
    stops: u64,
    reached: CSlot,
    go: CSlot,
}

impl<'a> Me<'_, 'a> {
    fn bound(&self, b: &mut Binder<'a, Rt>) -> Client<'a> {
        match b.bind_with(&Want::all(&v1::META, "test-call"), limit()) {
            Ok(channel) => v1::Client { channel },
            Err(e) => panic!("bind: {e:?}"),
        }
    }

    /// Makes a new body of `len` octets, unlike any before.
    fn write(&mut self, len: usize) {
        self.bodies += 1;
        let mut state = self.bodies << 32;
        for piece in self.data.split_at_mut(len).0.chunks_mut(8) {
            // SplitMix64.
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            for (to, o) in piece.iter_mut().zip((z ^ (z >> 31)).to_be_bytes()) {
                *to = o;
            }
        }
    }

    /// Makes a new body for `pour`, as long as can be, and encodes it.
    /// Returns its sum.
    fn write_pour(&mut self) -> u64 {
        self.write(LONGEST);
        let req = methods::pour::Request {
            data: Bytes::Borrowed(self.data),
            unknown_: unknown(),
        };
        let mut w = Writer::new(self.whole);
        let r = req.encode(&mut w, &EncodeCx::ANY);
        assert_eq!((r, w.len()), (Ok(()), WHOLE));
        sum(self.data)
    }

    /// Has a new body echoed. Its answer came in memory if it is too long for
    /// a message, and only then.
    fn echo(&mut self, on: &mut Client<'a>, len: usize) {
        self.write(len);
        if let Some(l) = &mut self.long {
            l.answer.fill(0);
        }
        on.channel.set_long(self.long.take());
        let data = self.data.split_at(len).0;
        let req = methods::echo::Request {
            data: Bytes::Borrowed(data),
            unknown_: unknown(),
        };
        match on.echo(&opts(), req) {
            Ok(r) => assert!(*r.data == *data, "echo {len} gave other octets"),
            Err(e) => panic!("echo {len}: {e:?}"),
        }
        self.long = on.channel.set_long(None);
        let came = (self.long.iter()).any(|l| l.answer.iter().any(|o| *o != 0));
        assert_eq!(came, len > GETS, "the answer to echo {len} was in memory");
        self.seen.copies.whole += u32::from(len > ASKS);
    }

    /// The session's own buffer.
    fn out(&self) -> &Buffer<'a, Rt> {
        match self.long.as_ref().and_then(|l| l.out.as_ref()) {
            Some(b) => b,
            None => panic!("no buffer"),
        }
    }

    /// Part 2: two sessions, each of which has a buffer of the server's lent,
    /// and gets that one again. Then a third takes the last one, and a fourth
    /// waits until a loan is over, unless the host is so slow that one is
    /// already.
    ///
    /// A session has room for its longest request, so a function of their own
    /// has these: all of a step's would fill most of the stack.
    #[inline(never)]
    fn share(&mut self, binder: &mut Binder<'a, Rt>, a: &mut Client<'a>) {
        let mut b = self.bound(binder);
        for _ in 0..4 {
            self.echo(&mut b, LONGEST);
            self.echo(a, LONGEST);
        }
        let mut third = self.bound(binder);
        self.echo(&mut third, LONGEST);
        let mut fourth = self.bound(binder);
        self.echo(&mut fourth, LONGEST);
    }

    /// Part 6: the parent answers this call, with memory that isn't there. The
    /// session is none of the server's, and nobody closes it.
    #[inline(never)]
    fn bad_answer(&mut self, peer: CSlot) {
        let free = self.caller.space.available();
        let mut bad: v1::Client<Session<'_, Rt>> = v1::Client {
            channel: Session::borrowed(self.caller, peer, v1::MINOR),
        };
        bad.channel.set_long(self.long.take());
        let req = methods::echo::Request {
            data: Bytes::Borrowed(&[1]),
            unknown_: unknown(),
        };
        match bad.echo(&opts(), req) {
            Err(e) => assert_eq!(said(&e), ("malformed", Outcome::Indeterminate)),
            Ok(r) => panic!("an answer that isn't there gave {r:?}"),
        }
        self.long = bad.channel.set_long(None);
        drop(bad);
        let left = self.caller.space.available();
        assert_eq!(left, free, "the bad answer took a slot");
    }

    /// What the server has seen by now. It has seen to every message before
    /// this one.
    fn poured(&self, on: &mut Client<'a>) -> Seen {
        let unknown_ = unknown();
        match on.poured(&opts(), methods::poured::Request { unknown_ }) {
            Ok(r) => Seen {
                times: r.times,
                sum: r.sum,
                copies: Copies {
                    whole: r.whole,
                    refused: r.refused,
                    cut: r.cut,
                },
            },
            Err(e) => panic!("poured: {e:?}"),
        }
    }

    /// Checks that the server has seen what it must have, and no more.
    fn check(&self, on: &mut Client<'a>, what: &str) {
        assert_eq!(self.poured(on), self.seen, "{what}");
    }

    /// Sends `pour` with the longest body, in the memory object in this slot.
    /// It returns once the server has the message.
    fn pour(&self, on: &Client<'a>, object: CSlot) {
        let by = by();
        let m = pour_at(0, by);
        let caps = [Some(object), None, None];
        let k = &self.caller.kernel;
        if let Err(e) = k.send(*on.channel.cap(), &m, &caps, Some(by)) {
            panic!("pour: {e:?}");
        }
    }

    /// The same, from the session's own buffer.
    fn pour_out(&self, on: &Client<'a>) {
        let sent = match self.out().put(self.whole) {
            Ok(s) => s,
            Err(e) => panic!("the buffer: {e:?}"),
        };
        self.pour(on, sent);
        self.caller.space.discard(&self.caller.kernel, sent);
    }

    /// Calls `pour`, and checks that the server refuses its body.
    fn refused(&self, on: &Client<'a>, object: CSlot, offset: u64) {
        let by = by();
        let slots = three(self.caller);
        let (k, caps) = (&self.caller.kernel, [Some(object), None, None]);
        let m = pour_at(offset, by);
        let d = match k.call(*on.channel.cap(), &m, &caps, &slots, Some(by)) {
            Ok(d) => d,
            Err(e) => panic!("a call that should be refused: {e:?}"),
        };
        let e = match Message::decode(d.data.as_slice()) {
            Ok(Message::Response(r)) if r.head.answer == Answer::Error => {
                envelope::decode(r.body.inline())
            }
            r => panic!("a call that should be refused gave {r:?}"),
        };
        let unknown_ = unknown();
        let malformed = RpcError::Malformed(detail::Malformed { unknown_ }).key();
        let e = e.map(|e| (e.outcome, e.key));
        assert_eq!(e, Ok((Outcome::Refused, malformed)), "offset {offset}");
        for s in slots {
            self.caller.space.discard(k, s);
        }
    }

    /// Has the server stop before this piece of a `pour`, which `send` sends,
    /// and go on once `meanwhile` has done its part.
    fn stopped(
        &mut self,
        on: &mut Client<'a>,
        piece: usize,
        send: impl FnOnce(&mut Self, &Client<'a>),
        meanwhile: impl FnOnce(&mut Self),
    ) {
        let req = methods::stop_at::Request {
            piece: piece as u32,
            unknown_: unknown(),
        };
        if let Err(e) = on.stop_at(&opts(), req) {
            panic!("stop_at {piece}: {e:?}");
        }
        send(self, on);
        self.stops += 1;
        passes(self.caller, self.reached, self.stops);
        meanwhile(self);
        assert!(self.caller.kernel.advance(self.go), "no server");
    }

    /// Part 5: takes the body back at some moment after the server has the
    /// message, sooner or later in each round. Which moment that is depends on
    /// the host, so nothing is asked of how many copies it cuts. But a request
    /// runs once, with the octets that were sent, or it doesn't run.
    /// Returns how many of the rounds were cut, and how many refused.
    fn race(&mut self, on: &mut Client<'a>) -> (u32, u32) {
        let hz = self.caller.timing.hz;
        // From the send's return until the server has said that it is done. The
        // copy comes first of what it does, so the rounds share the first half
        // of that. 0.1 s at most, so that they take no longer on a slow host
        // than the parent waits.
        let mut took = hz / 10;
        let before = self.seen.copies;
        for round in 0..PLAIN + ROUNDS {
            let sum = self.write_pour();
            self.pour_out(on);
            let from = self.caller.kernel.now();
            if let Some(n) = round.checked_sub(PLAIN) {
                let until = from + n * took / (2 * ROUNDS);
                while self.caller.kernel.now() < until {}
                assert!(self.out().take_back(), "the buffer is lost");
            }
            let (was, now) = (self.seen, self.poured(on));
            let ran = now == was.ran(sum);
            if round < PLAIN {
                took = took.min(self.caller.kernel.now() - from);
                assert!(ran, "round {round}: {was:?} became {now:?}");
            }
            let ended = ran || now == was.refused() || now == was.cut();
            assert!(ended, "round {round}: {was:?} became {now:?}");
            self.seen = now;
        }
        let now = self.seen.copies;
        (now.cut - before.cut, now.refused - before.refused)
    }
}

/// When a call or a wait that starts now must have ended.
fn by() -> u64 {
    match limit() {
        Until::At(by) => by,
        Until::Never => panic!("a limit without a count"),
    }
}

/// A `pour` whose body is in memory, from this octet of it, under a request ID
/// that no other request has.
fn pour_at(offset: u64, by: u64) -> [u8; HEAD + SpillRef::LEN] {
    let Some(id) = prefix().and_then(|p| PROCESS.next(p)) else {
        panic!("no request ID");
    };
    let head = RequestHead {
        info: Info::NONE,
        method: methods::pour::NUMBER,
        deadline: by,
        id,
        extensions: Extensions::NONE,
    };
    let at = SpillRef {
        offset,
        length: WHOLE as u64,
    };
    let mut m = [0; HEAD + SpillRef::LEN];
    let r = head.encode(&mut Writer::new(&mut m), Some(&at));
    assert_eq!(r, Ok(()));
    m
}

/// How many slots the server has free.
fn free_slots(on: &mut Client<'_>) -> u64 {
    let unknown_ = unknown();
    match on.free_slots(&opts(), methods::free_slots::Request { unknown_ }) {
        Ok(r) => r.slots,
        Err(e) => panic!("free_slots: {e:?}"),
    }
}

/// The client (`mode::BODIES`). It says after each part that it has done it.
#[inline(never)]
pub fn call(start: &mut Start<'_>, caller: &Calls<'_>) {
    let (k, space) = (&caller.kernel, caller.space);
    let mut manager = manager(start, caller);
    let mut done = |n| {
        if let Err(e) = manager.report(Status::RUNNING, n, None, limit()) {
            panic!("report {n}: {e:?}");
        }
    };
    let mut views = Views::of(start);
    let copier = Copier::new(views.take(PAGES + 1));
    let (out, object) = buffer(k, start.untyped, space, &mut views);
    // Memory that the client writes itself. Only its first page is there.
    let (plain, window) = memory(start.untyped, space, &mut views);
    assert!(window.write(0, &[1; PAGE]), "no window");

    let (mut data, mut whole) = ([0; LONGEST], [0; WHOLE]);
    let mut answer = [0; WHOLE];
    let mut me = Me {
        caller,
        long: Some(Long {
            copier,
            answer: &mut answer,
            out: Some(out),
        }),
        data: &mut data,
        whole: &mut whole,
        bodies: 0,
        seen: Seen::default(),
        stops: 0,
        reached: named(start, "reached"),
        go: named(start, "go"),
    };
    let mut binder = Binder::new(caller, named(start, "grant"));
    let mut a = me.bound(&mut binder);
    let free = free_slots(&mut a);

    // 1. Bodies of every length: the last that goes in a message and the first
    // that doesn't, each way; the last that fills one page; none, and all.
    let page = PAGE - AROUND;
    for len in [
        0,
        1,
        ASKS,
        ASKS + 1,
        GETS,
        GETS + 1,
        page,
        page + 1,
        LONGEST,
    ] {
        me.echo(&mut a, len);
    }
    me.check(&mut a, "bodies of every length");
    done(1);

    // 2.
    me.share(&mut binder, &mut a);
    me.check(&mut a, "four sessions");
    done(2);

    // 3. What isn't memory, a range that passes the object's end, and a page
    // that nobody has touched, after some that are there.
    me.refused(&a, me.go, 0);
    me.refused(&a, plain, PAGE as u64);
    me.seen = me.seen.refused().refused();
    me.refused(&a, plain, 0);
    me.seen = me.seen.cut();
    me.check(&mut a, "bodies that can't be read");
    me.echo(&mut a, LONGEST);
    done(3);

    // 4. The body is taken back in the middle of its copy. The mapping goes
    // with it, and the server's next copies use the same addresses.
    for piece in [0, 1, PIECES / 2, PIECES - 1] {
        me.write_pour();
        me.stopped(
            &mut a,
            piece,
            |me, a| me.pour_out(a),
            |me| assert!(me.out().take_back(), "the buffer is lost"),
        );
        me.seen = match piece {
            0 => me.seen.refused(),
            _ => me.seen.cut(),
        };
        me.check(&mut a, "a body that was taken back");
        me.echo(&mut a, LONGEST);
    }
    // It is written over instead. The server runs what it read, each octet
    // once: the first half of the old body, and the second of the new one.
    let mut old = 0;
    me.stopped(
        &mut a,
        PIECES / 2,
        |me, a| {
            me.write_pour();
            assert!(window.write(0, me.whole), "no window");
            old = sum(me.data.split_at(PIECES / 2 * PIECE - 4).0);
            me.pour(a, plain);
        },
        |me| {
            me.write_pour();
            assert!(window.write(0, me.whole), "no window");
        },
    );
    let new = sum(me.data.split_at(PIECES / 2 * PIECE - 4).1);
    me.seen = me.seen.ran(old + new);
    me.check(&mut a, "a body that was written over");
    me.echo(&mut a, LONGEST);
    done(4);

    // 5.
    let (cut, refused) = me.race(&mut a);
    me.echo(&mut a, LONGEST);
    me.check(&mut a, "after the race");
    done(refused << 8 | cut);

    // 6.
    me.bad_answer(named(start, "peer"));
    me.echo(&mut a, LONGEST);

    // 7. The caller checks the client's own.
    me.check(&mut a, "all of it");
    assert_eq!(free_slots(&mut a), free, "the server lost a slot");
    drop((a, me));
    for s in [object, plain] {
        space.discard(k, s);
    }
}
