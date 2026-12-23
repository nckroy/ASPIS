// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A pager on a thread of the process's own, for one object, which the memory
//! server asks for pages (ADR 0074, rule 7; ADR 0057, rules 5 to 8).
//!
//! Its disk is a table in the process's memory, with the first and the last
//! word of each page. The rest of a page is always zero, so nothing is lost.
//!
//! **It never waits for memory itself,** since it may be the only one that
//! can free any. Its stack is there from the start, and so are the disk, the
//! page that it fills, and the tables that its own mapping of the object
//! needs.

use core::ops::ControlFlow;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use aspis_call::MAX_INLINE;
use aspis_call::authorize::{Bootstrap, Objects};
use aspis_call::badge::{Badge, BadgeKind};
use aspis_call::limits::{Bound, Limits, Table};
use aspis_call::server::{Host, Service};
use aspis_call::session::Object as Named;
use aspis_interfaces::aspis::memory::reclaim::v1::{self as reclaim, types as asks};
use aspis_pager::clock::{Object, Pages, Phase, Wanted};
use aspis_pager::registry::{Key, Registry};
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::pager::v1 as requests;
use aspis_rt::interfaces::pager_object::v1 as pager_object;
use aspis_rt::kernel::PagerObject;
use aspis_rt::slots::CSlot;
use aspis_rt::time;
use aspis_rt::untyped::Object as Kind;
use aspis_rt::window::Rw;
use aspis_session::kernel::AT_ONCE;
use aspis_session::memory::Pager;
use aspis_session::{Caller, Kernel, Parts, Rt, Server, Turn};
use idl_rt::channel::{Ctx, Request, Responder};
use idl_rt::kernel::Slot;
use idl_rt::meta::InterfaceMeta;

use crate::lent::{self, LOCK, Session, Threads, by};
use crate::waits::{Growth, now_us};
use crate::{PAGE, Process, stay, touch};

/// The most pages of the object.
pub const MOST: u64 = 1_024;
/// Where a page's last word is.
const LAST: u64 = PAGE - 8;

/// How it answers the memory server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// It evicts, and says so.
    Honestly,
    /// It receives each request, and does nothing.
    Never,
    /// It says at once that it evicted all that was asked, and does nothing.
    Falsely,
}

/// What it did.
pub static ASKED: AtomicU64 = AtomicU64::new(0);
pub static EVICTED: AtomicU64 = AtomicU64::new(0);
pub static WRITTEN: AtomicU64 = AtomicU64::new(0);
pub static SUPPLIED: AtomicU64 = AtomicU64::new(0);
/// When it was asked last, in microseconds.
pub static ASKED_US: AtomicU64 = AtomicU64::new(0);

static DISK: [[AtomicU64; 2]; MOST as usize] =
    [const { [const { AtomicU64::new(0) }; 2] }; MOST as usize];

/// What the thread starts with.
struct Seat {
    how: How,
    endpoint: CSlot,
    /// The endpoint with the registration's badge, for the server.
    reclaim: CSlot,
    key: Key,
    known: Registry<Paged, 1, 1>,
    reply: CSlot,
    /// The session with the memory server, as a pager.
    registration: CSlot,
    /// A page to fill.
    page: Rw,
}

static SEAT: Handoff<Seat> = Handoff::new();
/// 1 once the memory server knows the pager.
static KNOWN: AtomicU64 = AtomicU64::new(0);

/// The object, as the sweep sees it.
struct Paged {
    pager: PagerObject,
    pages: u64,
    /// The pager's own mapping of it.
    there: Rw,
}

/// Its pages from `first` on, with its own content.
impl Object for Paged {
    fn pages(&self) -> u64 {
        self.pages
    }

    fn query(&mut self, first: u64, count: u32, clear: bool) -> Option<Pages> {
        use pager_object::types::QueryFlags;
        let flags = QueryFlags(if clear {
            QueryFlags::CLEAR_ACCESSED.0
        } else {
            0
        });
        let q = pager_object::Calls::query(&self.pager, first, count.into(), flags).ok()?;
        Some(Pages {
            dirty: q.dirty,
            accessed: q.accessed,
            resident: q.resident,
        })
    }

    fn write_back(&mut self, first: u64, count: u32) -> bool {
        let count = u64::from(count);
        if let Err(e) = pager_object::Calls::clean(&self.pager, first, count) {
            panic!("{count} pages from {first} can't be cleaned: {e:?}");
        }
        for n in first..first + count {
            let words = [0, LAST].map(|at| self.there.read_word(n * PAGE + at));
            let Some(disk) = DISK.get(n as usize) else {
                panic!("no page {n}");
            };
            for (to, word) in disk.iter().zip(words) {
                to.store(word.unwrap_or(0), Relaxed);
            }
            WRITTEN.fetch_add(1, Relaxed);
        }
        true
    }

    fn evict(&mut self, first: u64, count: u32) {
        if let Err(e) = pager_object::Calls::evict(&self.pager, first, count.into()) {
            panic!("{count} pages from {first} can't be evicted: {e:?}");
        }
    }
}

const LIMITS: Limits = Limits {
    slots: 24,
    runtime_slots: 16,
    grants: 0,
    issued: 1,
    badges: Bound { floor: 1, max: 1 },
    held: Bound { floor: 1, max: 1 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 4,
        floor: 2,
        max: 2,
    },
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 1,
    cells_per_badge: 2,
    marks_per_badge: 0,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};
const SLOTS: u64 = LIMITS.slots as u64 + 4;
const STACK: u64 = 24 * PAGE;

/// The badge of the page requests, which is no registration's.
const REQUESTS: u64 = 1;

/// The pager, as its messages find it.
struct Pages1<'a> {
    how: How,
    key: Key,
    known: Registry<Paged, 1, 1>,
    page: Rw,
    server: Pager<'a, Rt>,
}

fn now_ms() -> u64 {
    now_us() / 1_000
}

/// The count by which the memory server must have heard a `done`. While it
/// is slow, faults and other requests wait for this thread.
fn soon() -> u64 {
    match time::Deadline::after(200_000_000) {
        Ok(d) => d.counts(),
        Err(e) => panic!("no clock: {e:?}"),
    }
}

impl Pages1<'_> {
    /// Goes on with a request, if there is one. Whether more is left of it.
    fn step(&mut self) -> bool {
        if let Some((_, done)) = self.known.step(now_ms) {
            EVICTED.fetch_add(done.evicted.into(), Relaxed);
            self.server.done(done.ask, done.evicted, soon());
        }
        self.known.has_work()
    }
}

impl Objects for Pages1<'_> {
    fn resolve(&self, _: Option<&[u8; 32]>) -> Option<Named> {
        None
    }
}

impl aspis_call::streams::Source for Pages1<'_> {
    fn pull(
        &mut self,
        _: u64,
        _: u64,
        _: &mut aspis_call::stream::BatchWriter<'_>,
    ) -> aspis_call::streams::Pulled {
        aspis_call::streams::Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Pages1<'_> {
    fn objects(&self) -> &dyn Objects {
        self
    }

    /// It has no sessions: only the kernel and the memory server send here.
    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        _: Request<'_, CSlot>,
        _: &mut dyn Responder<Cap = CSlot>,
    ) {
    }

    fn kernel_interface(&self, value: u64) -> Option<&'static InterfaceMeta> {
        match Key::from_value(value) {
            Some(_) => Some(&reclaim::META),
            None => Some(&requests::META),
        }
    }

    fn kernel(
        &mut self,
        value: u64,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        match Key::from_value(value) {
            Some(_) => reclaim::dispatch(self, req, resp),
            None => requests::dispatch(self, req, resp),
        }
    }
}

impl requests::Server for Pages1<'_> {
    type Cap = CSlot;

    /// Fills the page that is missing from the disk.
    fn page_request<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: requests::methods::page_request::Request<'a>,
    ) {
        let n = req.offset / PAGE;
        let (Some(disk), Some(of)) = (DISK.get(n as usize), self.known.objects(self.key)) else {
            panic!("no page {n}");
        };
        let Some(of) = of.get(0) else {
            panic!("no object");
        };
        for (at, word) in [0, LAST].into_iter().zip(disk) {
            self.page.write_word(at, word.load(Relaxed));
        }
        if let Err(e) = pager_object::Calls::supply(&of.pager, n, 1, self.page.address()) {
            panic!("the page {n} can't be supplied: {e:?}");
        }
        SUPPLIED.fetch_add(1, Relaxed);
        // The kernel makes the table for the pager's own mapping now, and
        // not when memory is short.
        assert!(of.there.read_word(n * PAGE).is_some());
    }
}

impl reclaim::Server for Pages1<'_> {
    type Cap = CSlot;

    fn evict<'a>(&'a mut self, cx: &Ctx<'a, CSlot>, req: reclaim::methods::evict::Request<'a>) {
        ASKED.fetch_add(1, Relaxed);
        ASKED_US.store(now_us(), Relaxed);
        match self.how {
            How::Never => return,
            How::Falsely => {
                self.server.done(req.ask, req.pages, soon());
                return;
            }
            How::Honestly => {}
        }
        let Some(BadgeKind::Kernel(value)) = Badge(cx.badge).kind() else {
            return;
        };
        let until = cx.deadline.map(time::to_nanos).and_then(Result::ok);
        let wanted = Wanted {
            pages: req.pages,
            phase: if req.phase == asks::Phase::CLEAN {
                Phase::Clean
            } else {
                Phase::Dirty
            },
            until: until.unwrap_or(0) / 1_000_000,
        };
        if let Some(key) = Key::from_value(value) {
            self.known.begin(key, req.ask, wanted);
        }
    }
}

fn serve(_: u64, caller: &Caller<'_, Rt>, _: &Session) {
    let Some(seat) = SEAT.take() else {
        panic!("the pager starts with nothing");
    };
    let mut me = Pages1 {
        how: seat.how,
        key: seat.key,
        known: seat.known,
        page: seat.page,
        server: Pager::new(caller, seat.registration, &LOCK),
    };
    let number = match me.server.register(seat.reclaim, by()) {
        Ok(n) => n,
        Err(e) => panic!("the pager isn't registered: {e:?}"),
    };
    assert!(me.known.registered(seat.key, number));
    KNOWN.store(1, Relaxed);
    let parts = Parts {
        endpoint: seat.endpoint,
        reply: seat.reply,
        limits: LIMITS,
        epoch: 0,
        // Nobody has a session with it.
        served: &[],
        long: None,
    };
    let mut server = match Server::<_, _, 0, 2, 2, 0, 4, 0>::start(parts, caller, Bootstrap) {
        Ok(s) => s,
        Err(e) => panic!("the pager doesn't start: {e:?}"),
    };
    let mut buf = [0; MAX_INLINE];
    let mut deadline = None;
    let stopped = loop {
        let turn = match server.turn_until(&mut me, &mut buf, deadline) {
            Turn::Message | Turn::Advance(_) | Turn::TimedOut => ControlFlow::Continue(()),
            Turn::Stop(why) => ControlFlow::Break(why),
        };
        if let ControlFlow::Break(why) = turn {
            break why;
        }
        // Page requests come between two steps.
        deadline = me.step().then_some(AT_ONCE);
    };
    panic!("the pager stopped: {stopped:?}");
}

/// Makes the object, of `pages`, and its pager. That has a share of `core`:
/// `PAGER_US` microseconds of every 40,000, or 1,000. Returns the process's
/// own mapping of it.
pub fn start(p: &mut Process<'_, '_>, session: Session, how: How, pages: u64, core: u16) -> Rw {
    assert!(pages <= MOST, "the disk is too small");
    let kernel = p.caller.kernel;
    let endpoint = p.make(Kind::Endpoint);
    let mut known = Registry::new();
    let Some(key) = known.reserve() else {
        panic!("no place for a registration");
    };
    let badged = |value| {
        let to = p.slot();
        let badge = Badge::kernel(value).map(|b| kernel.mint(endpoint, to, b.0));
        assert!(matches!(badge, Some(Ok(()))), "no badge {value}");
        to
    };
    let (faults, reclaim) = (badged(REQUESTS), badged(key.value()));

    let to = p.slot();
    let fetch = time::to_counts(240_000_000_000).unwrap_or(u64::MAX);
    let made = p
        .start
        .untyped
        .make_pager(faults.address, pages, fetch, &to);
    if let Err(e) = made {
        panic!("no paged object: {e:?}");
    }
    let pager = PagerObject::from(Slot(to.address));
    let object = p.slot();
    let rights = {
        use pager_object::types::Rights;
        Rights(Rights::READ.0 | Rights::WRITE.0)
    };
    if let Err(e) = pager_object::Calls::derive(&pager, object.address, rights) {
        panic!("no memory object of the pager's: {e:?}");
    }
    let (ours, there) = (p.map(object, pages), p.map(object, pages));
    let page = p.pages(1);
    touch(&page, 0..1);
    for word in DISK.iter().flatten() {
        word.store(0, Relaxed);
    }
    let paged = Paged {
        pager,
        pages,
        there,
    };
    let added = known.objects(key).map(|c| c.add(paged).is_ok());
    assert_eq!(added, Some(true));

    let mut m = session.memory(p.caller);
    let registration = match m.registration(by()) {
        Ok(s) => s,
        Err(e) => panic!("no registration: {e:?}"),
    };
    let seat = Seat {
        how,
        endpoint,
        reclaim,
        key,
        known,
        reply: p.make(Kind::Reply),
        registration,
        page,
    };
    assert!(SEAT.put(seat).is_ok(), "two pagers");
    let thread = Threads {
        count: 1,
        share: (p.text("PAGER_US").parse().unwrap_or(1_000), 40_000),
        core,
        // Above whoever waits for it.
        priority: 120,
        stack: STACK,
        slots: SLOTS,
        resident: true,
    };
    lent::start(p, session, thread, serve);
    lent::wait_until("the pager", || KNOWN.load(Relaxed) == 1);
    // The tables of both mappings, while there is memory.
    for n in (0..pages).step_by(256).chain([pages - 1]) {
        assert!(ours.read_word(n * PAGE).is_some());
    }
    ours
}

/// `OBJECT`: more pages than the job may have. A thread touches one after
/// the other until it is refused, though the job's pager was asked for some.
/// `LEAST_MS` and `MOST_MS`: how long that may take. `CORE`: where the
/// entry's share is.
pub fn refused(p: &mut Process<'_, '_>, how: How) -> ! {
    let (pages, core) = (p.number("OBJECT"), p.number("CORE") as u16);
    let session = Session::of(p);
    let there = start(p, session, how, pages, core);
    let refused = Growth::start(p, there, pages, core, (1_000, 40_000)).refused(p);
    let (has, ms) = (refused.pages, refused.waited_ms);
    let asked = ASKED.load(Relaxed);
    say!(
        p,
        "was refused a page after {ms} ms, with {has}; its pager was asked {asked} times"
    );
    assert!(asked >= 2, "for clean pages, and for dirty ones");
    let time = p.number("LEAST_MS")..p.number("MOST_MS");
    assert!(time.contains(&ms), "that isn't in {time:?}");
    p.ready();
    stay()
}
