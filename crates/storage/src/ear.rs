// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How the memory server is heard while the server works.
//!
//! The memory server asks for pages with a message that goes only to a
//! thread that is receiving at that moment, and it gives a pager 5 s (ADR
//! 0074, rules 7 and 10). The server is away from its endpoint for as long
//! as one of its turns takes, and a large commit takes much longer. So the
//! memory server has an endpoint of its own, and a thread of its own waits
//! there and does nothing else: the *ear*.
//!
//! - The ear receives with a [`Listener`], which puts each request into the
//!   [`Ear`] and rings the server's bell, an eventcount that is bound to the
//!   server's thread.
//! - The server looks into the [`Ear`] between two parts of its work, and
//!   does what it finds there (`crate::serve`). While it waits for messages,
//!   the bell wakes it.
//!
//! **Neither waits for the other.** There is room for one request, and a
//! newer one takes its place: the memory server has one out for each
//! registration, so a second one means that it has given up the first. A
//! look that meets a request on its way in goes on without it. The bell
//! rings after that, so the next look has it.
//!
//! **Nobody else has a capability to that endpoint**, so no client can keep
//! the memory server from being heard. What comes there and isn't a request
//! to evict, on a registration's badge, is dropped.

use core::sync::atomic::{AtomicU64, Ordering, fence};

use aspis_call::{
    authorize::{Bootstrap, Objects},
    limits::{Bound, Limits, Table},
    server::{Host, Service},
    session::Object,
    stream::{BatchWriter, EndReason},
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::memory::reclaim::v1::{self as reclaim, types::Phase as Which};
use aspis_pager::{
    clock::{Ms, Phase, Wanted},
    registry::Key,
};
use aspis_rt::slots::CSlot;
use aspis_session::Rt;
use idl_rt::{
    channel::{Ctx, Request, Responder},
    meta::InterfaceMeta,
};

/// A request to evict pages.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Asked {
    /// The registration that it is about.
    pub key: Key,
    /// The memory server's number for it, which the answer has.
    pub ask: u64,
    /// What it asks, in the process's milliseconds.
    pub wanted: Wanted,
    /// When the ear received it.
    pub came: Ms,
}

/// The bit that says that dirty pages may go too, above the count of pages.
const DIRTY: u64 = 1 << 32;

impl Asked {
    fn words(&self) -> [u64; 5] {
        let Wanted {
            pages,
            phase,
            until,
        } = self.wanted;
        let phase = match phase {
            Phase::Clean => 0,
            Phase::Dirty => DIRTY,
        };
        let pages = u64::from(pages) | phase;
        [self.key.value(), self.ask, pages, until, self.came]
    }

    fn of([key, ask, pages, until, came]: [u64; 5]) -> Option<Self> {
        Some(Self {
            key: Key::from_value(key)?,
            ask,
            wanted: Wanted {
                pages: pages as u32,
                phase: match pages & DIRTY {
                    0 => Phase::Clean,
                    _ => Phase::Dirty,
                },
                until,
            },
            came,
        })
    }
}

/// The newest request, on its way from the ear to the server (module docs).
/// One thread puts requests there, and one looks.
#[derive(Debug, Default)]
pub struct Ear {
    /// Twice the number of requests that were put here, and one more while
    /// one is on its way in.
    turn: AtomicU64,
    words: [AtomicU64; 5],
}

/// Which request a thread that looks has seen last.
#[derive(Clone, Copy, Debug, Default)]
pub struct Seen(u64);

impl Ear {
    /// Nothing was asked yet.
    pub const fn new() -> Self {
        Self {
            turn: AtomicU64::new(0),
            words: [const { AtomicU64::new(0) }; 5],
        }
    }

    /// Puts a request here, in place of the one before. Only the ear's thread
    /// does: two at once would mix their requests.
    pub fn put(&self, asked: &Asked) {
        let turn = self.turn.load(Ordering::Relaxed);
        self.turn.store(turn.wrapping_add(1), Ordering::Relaxed);
        // Who sees one of the words below sees the odd turn too, by the
        // fence in `take`.
        fence(Ordering::Release);
        for (to, word) in self.words.iter().zip(asked.words()) {
            to.store(word, Ordering::Relaxed);
        }
        self.turn.store(turn.wrapping_add(2), Ordering::Release);
    }

    /// The newest request, if it is another than the last one that this
    /// thread saw. None too while one is on its way in.
    pub fn take(&self, seen: &mut Seen) -> Option<Asked> {
        let turn = self.turn.load(Ordering::Acquire);
        if turn == seen.0 || turn % 2 == 1 {
            return None;
        }
        let words = self.words.each_ref().map(|w| w.load(Ordering::Relaxed));
        fence(Ordering::Acquire);
        if self.turn.load(Ordering::Relaxed) != turn {
            return None;
        }
        seen.0 = turn;
        Asked::of(words)
    }
}

/// The limits of the ear's own server, which has no client.
pub const LIMITS: Limits = Limits {
    slots: 16,
    runtime_slots: 16,
    grants: 0,
    issued: 0,
    badges: Bound { floor: 1, max: 1 },
    held: Bound { floor: 0, max: 0 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 1,
        floor: 1,
        max: 1,
    },
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 1,
    cells_per_badge: 1,
    marks_per_badge: 0,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 1,
};

/// The slots that the ear's thread needs, of its own.
pub const SLOTS: u64 = 16;

/// The call runtime's server for a [`Listener`], with the tables that
/// [`LIMITS`] needs.
pub type Sessions<'s, K = Rt> = aspis_session::Server<'s, K, Bootstrap, 0, 1, 1, 0, 1, 0>;

/// What the ear does with a message (module docs).
#[derive(Debug)]
pub struct Listener<'e, N, B> {
    ear: &'e Ear,
    /// Counts of the node's virtual timer in a second.
    hz: u64,
    now: N,
    bell: B,
}

impl<'e, N: FnMut() -> Ms, B: FnMut()> Listener<'e, N, B> {
    /// `now` is the process's clock in milliseconds, which must be the count
    /// of the node's virtual timer at `hz`, since a request says its deadline
    /// as a count. `bell` wakes the server.
    pub fn new(ear: &'e Ear, hz: u64, now: N, bell: B) -> Self {
        Self { ear, hz, now, bell }
    }

    /// A count of the node's virtual timer as the process's milliseconds.
    fn ms(&self, count: u64) -> Ms {
        let ms = u128::from(count) * 1_000 / u128::from(self.hz.max(1));
        Ms::try_from(ms).unwrap_or(Ms::MAX)
    }
}

impl<N, B> Objects for Listener<'_, N, B> {
    fn resolve(&self, _: Option<&[u8; 32]>) -> Option<Object> {
        None
    }
}

impl<N, B> Source for Listener<'_, N, B> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::End(EndReason::CLOSED)
    }

    fn ended(&mut self, _: u64) {}
}

impl<N: FnMut() -> Ms, B: FnMut()> Service<CSlot> for Listener<'_, N, B> {
    fn objects(&self) -> &dyn Objects {
        self
    }

    /// It serves no session, so nothing comes here.
    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        _: Request<'_, CSlot>,
        _: &mut dyn Responder<Cap = CSlot>,
    ) {
    }

    /// Whatever the badge says, since the runtime would take one that has no
    /// interface for a mistake of the server's.
    fn kernel_interface(&self, _: u64) -> Option<&'static InterfaceMeta> {
        Some(&reclaim::META)
    }

    fn kernel(
        &mut self,
        value: u64,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        if let Some(key) = Key::from_value(value) {
            reclaim::dispatch(&mut Reclaim { by: self, key }, req, resp);
        }
    }
}

/// A request to evict pages, for this registration.
struct Reclaim<'v, 'e, N, B> {
    by: &'v mut Listener<'e, N, B>,
    key: Key,
}

impl<N: FnMut() -> Ms, B: FnMut()> reclaim::Server for Reclaim<'_, '_, N, B> {
    type Cap = CSlot;

    fn evict<'a>(&'a mut self, cx: &Ctx<'a, CSlot>, req: reclaim::methods::evict::Request<'a>) {
        let wanted = Wanted {
            pages: req.pages,
            phase: match req.phase {
                Which::DIRTY => Phase::Dirty,
                _ => Phase::Clean,
            },
            until: cx.deadline.map_or(Ms::MAX, |at| self.by.ms(at)),
        };
        self.by.ear.put(&Asked {
            key: self.key,
            ask: req.ask,
            wanted,
            came: (self.by.now)(),
        });
        (self.by.bell)();
    }
}
