// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Display SVG as dm asks it: `aspis.screen/1` and `aspis.surface/1` behind
//! `aspis_dm`'s own trait, and the events of all their streams in one order.
//!
//! **No call waits long.** Each has 0.4 s ([`CALL`]), which is far more than one
//! takes. After one that wasn't answered in time nothing is asked for a while
//! ([`RETRY`]): so a Display SVG that hangs takes a third of a turn from the
//! shells, and never the whole of dm. dm shows then what it had to show later.
//!
//! **When Display SVG ends,** all surfaces are gone at once, and [`Glass::open`]
//! opens the screen of its next run. Its eventcounts are gone then, which wakes
//! the worker (`waker`).
//!
//! **No surface's session is closed by a call.** Display SVG ends it with the
//! surface, and all surfaces with their window manager. So a Display SVG that hangs
//! never costs a wait for each window: dm deletes the capabilities, and closes the
//! screen's session alone, within [`CALL`] too. A surface that it couldn't be told
//! to close is closed later ([`Glass::listen`]).
//!
//! **A stream is read twice a minute,** also when nothing has come
//! ([`READ_EVERY`]), since its server ends one that nobody reads.
//!
//! **One buffer for all.** Every session's long requests go through the same
//! memory, which is lent to it for the time of a call.

use alloc::boxed::Box;
use alloc::vec::Vec;

use aspis_call::stream::StreamEntry;
use aspis_display_svg::batch;
use aspis_dm::heard::{Heard, on_screen, on_surface};
use aspis_dm::limits::{BATCH, CALL, READ_EVERY, RETRY};
use aspis_dm::order::{Next, Order, pulls};
use aspis_dm::screen::{Answer, Display, Kind, No};
use aspis_dm::windows::Area;
use aspis_driver::Calls;
use aspis_interfaces::aspis::{
    screen::v1::{
        self as screen,
        errors::Error as ScreenError,
        methods as asks,
        types::{self, SurfaceKind},
    },
    surface::v1::{
        self as surface, consts,
        errors::Error as SurfaceError,
        methods as draws,
        types::{Cursor, Font, FontFamily, GenericFamily},
    },
};
use aspis_rt::slots::CSlot;
use aspis_session::stream::Pulled;
use aspis_session::{Binder, Kernel, Long, Rt, Session, Until, Want};
use aspis_svg::Op;
use idl_rt::channel::{CallOptions, Deadline};
use idl_rt::error::RpcError;
use idl_rt::rpc::v1::types::IndeterminateCause;
use idl_rt::view::{Bytes, Seq, Str, Unknown};

use crate::shared::now;
use crate::waker::Streams;

const PIXEL: i32 = consts::PIXEL as i32;
/// SVG's word for a font that isn't bold.
const REGULAR: u16 = 400;

/// How many events are read at a time.
const AT_ONCE: u32 = 16;

/// What came of a call that has no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Silence {
    /// Display SVG has ended, or its session.
    Over,
    /// It never got the call.
    NotSent,
    /// It may have done what was asked.
    Unknown,
}

fn silence(e: &RpcError<'_>) -> Silence {
    match e {
        RpcError::SessionEnded(_) | RpcError::Unreachable(_) => Silence::Over,
        RpcError::Indeterminate(d) if d.cause == IndeterminateCause::ABANDONED => Silence::Unknown,
        RpcError::Indeterminate(_) => Silence::Over,
        RpcError::Canceled(_) => Silence::Unknown,
        _ => Silence::NotSent,
    }
}

/// A stream that dm reads.
struct Stream {
    id: u32,
    /// The position that was read last.
    after: u64,
    /// What counts its events, and how many of those are read.
    ready: CSlot,
    seen: u64,
    /// When it is read again at the latest, whatever that says.
    read_at: u64,
    /// Its place in the wait set.
    entry: u8,
}

/// Room for the largest change of a picture, in the session where it is written
/// down. The memory that goes to Display SVG is one buffer for all of them.
const BUF: usize = BATCH + 4_096;
type Surface<'p> = surface::Client<Session<'p, Rt, BUF>>;

/// A surface of dm's.
struct Held<'p> {
    number: u64,
    client: Box<Surface<'p>>,
    stream: Stream,
    /// Something was sent or read since [`Glass::forgets`].
    is_used: bool,
}

/// The screen, while dm has it.
struct Open<'p> {
    client: screen::Client<Session<'p, Rt>>,
    stream: Stream,
    surfaces: Vec<Held<'p>>,
    /// Surfaces that dm has let go of, and that Display SVG wasn't told to close
    /// yet.
    unclosed: Vec<u64>,
}

pub struct Glass<'p> {
    caller: Calls<'p>,
    grant: CSlot,
    streams: Streams,
    long: Option<Long<'p, Rt>>,
    open: Option<Open<'p>>,
    order: Order<Heard>,
    /// Nothing is asked before this, in nanoseconds.
    not_before: u64,
}

/// Lends the buffer to a session for one call.
macro_rules! lent {
    ($long:expr, $client:expr, $ask:expr) => {{
        $client.channel.set_long($long.take());
        let answer = $ask;
        $long = $client.channel.set_long(None);
        answer
    }};
}

/// What came of a call of the screen's, for [`Glass::asks`].
macro_rules! came {
    ($answer:expr) => {
        match $answer {
            Ok(_) => Ok(()),
            Err(e) => Err((e.app().map(refused), e.rpc().map(silence))),
        }
    };
}

impl<'p> Glass<'p> {
    pub fn new(caller: &Calls<'p>, grant: CSlot, streams: Streams, long: Long<'p, Rt>) -> Self {
        let mut caller = caller.clone();
        let timing = &mut caller.timing;
        timing.close = timing.close.min(timing.counts(CALL));
        Glass {
            caller,
            grant,
            streams,
            long: Some(long),
            open: None,
            order: Order::new(),
            not_before: 0,
        }
    }

    pub const fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// When something can be asked again, if that isn't now.
    pub fn waits_until(&self) -> Option<u64> {
        (self.not_before > now()).then_some(self.not_before)
    }

    /// When the worker has something to do here next: to ask again, or to read a
    /// stream so that it stays.
    pub fn next(&self) -> Option<u64> {
        self.waits_until()
            .or_else(|| self.all_streams().map(|s| s.read_at).min())
    }

    /// The streams that it reads.
    fn all_streams(&self) -> impl Iterator<Item = &Stream> {
        self.open.iter().flat_map(|open| {
            let surfaces = open.surfaces.iter().map(|h| &h.stream);
            surfaces.chain([&open.stream])
        })
    }

    fn until(&self) -> Until {
        let timing = self.caller.timing;
        Until::At(self.caller.kernel.now().saturating_add(timing.counts(CALL)))
    }

    fn opts(&self) -> CallOptions {
        CallOptions::new(self.until().deadline())
    }

    /// Opens the screen, as its window manager: its size, and the surface of its
    /// console. None if that can't be yet, or dm has it.
    pub fn open(&mut self) -> Option<((i32, i32), Option<u64>)> {
        if self.open.is_some() || self.waits_until().is_some() {
            return None;
        }
        let opened = self.opens();
        if opened.is_none() {
            // The next run is ready before the root server has minted this grant
            // there again (ADR 0082, rule 4).
            self.not_before = now().saturating_add(RETRY);
        }
        opened
    }

    fn opens(&mut self) -> Option<((i32, i32), Option<u64>)> {
        let want = Want::all(&screen::META, "dm");
        let until = self.until();
        let mut binder = Binder::new(&self.caller, self.grant);
        let channel: Session<'p, Rt> = binder.bind(&want, until).ok()?;
        let mut client = screen::Client { channel };
        let opts = self.opts();
        let req = asks::open::Request {
            unknown_: Unknown::default(),
        };
        let (size, console) = {
            let got = client.open(&opts, req).ok()?;
            let side = |n| i32::try_from(n).ok();
            ((side(got.width)?, side(got.height)?), got.console)
        };
        let req = asks::events::Request {
            after: None,
            unknown_: Unknown::default(),
        };
        let (id, start) = client.events(&opts, req).ok().map(|o| (o.id, o.start))?;
        let stream = self.listens(&mut client.channel, id, start)?;
        self.order = Order::new();
        self.open = Some(Open {
            client,
            stream,
            surfaces: Vec::new(),
            unclosed: Vec::new(),
        });
        Some((size, console))
    }

    /// Waits for a stream's events from now on.
    fn listens<const N: usize>(
        &mut self,
        channel: &mut Session<'p, Rt, N>,
        id: u32,
        start: u64,
    ) -> Option<Stream> {
        let ready = channel.stream_ready(id, self.until().deadline()).ok()?;
        // What is there already hasn't been read.
        let Some(entry) = self.streams.enter(ready, 0) else {
            self.caller.space.discard(&self.caller.kernel, ready);
            return None;
        };
        Some(Stream {
            id,
            after: start,
            ready,
            seen: 0,
            read_at: now(),
            entry,
        })
    }

    fn unlistens(&mut self, stream: &Stream) {
        self.streams.leave(stream.entry);
        self.caller.space.discard(&self.caller.kernel, stream.ready);
    }

    /// Display SVG has ended, or dm gives the screen up. All that dm had of it is
    /// gone. If the close of the screen's session doesn't get through, the next one
    /// that opens the screen takes this one's place there.
    fn ends(&mut self) {
        let Some(mut open) = self.open.take() else {
            return;
        };
        self.order = Order::new();
        for held in &mut open.surfaces {
            self.unlistens(&held.stream);
            held.client.channel.let_go();
        }
        self.unlistens(&open.stream);
    }

    /// Goes by what the last call has come to. True if it may have been done.
    fn heeds(&mut self, silence: Silence) -> bool {
        match silence {
            Silence::Over => self.ends(),
            Silence::NotSent | Silence::Unknown => {
                self.not_before = now().saturating_add(RETRY);
            }
        }
        silence == Silence::Unknown
    }

    // ---- What dm hears ---------------------------------------------------

    /// Reads all streams that have counted since they were read last, or that
    /// have to be read by now, and the screen's behind them if there was any.
    /// `all` reads each.
    pub fn listen(&mut self, all: bool) {
        if self.waits_until().is_some() {
            // The worker comes again then.
            return;
        }
        self.closes_rest();
        let kernel = self.caller.kernel;
        let taken = self.streams.taken();
        let Some(open) = &self.open else {
            return;
        };
        let now = now();
        let counted =
            |s: &Stream| now >= s.read_at || kernel.count(s.ready).is_none_or(|n| n > s.seen);
        let mut each = open.surfaces.iter();
        let surfaces: Vec<u64> = each
            .by_ref()
            .filter(|h| all || counted(&h.stream))
            .map(|h| h.number)
            .collect();
        // Whatever comes on a surface, a key of dm's may be before it.
        let screens = all || !surfaces.is_empty() || counted(&open.stream);
        for stream in pulls(surfaces, screens) {
            self.pull(stream);
        }
        // Those that the other thread has taken out go in again, past what is read
        // of them by now.
        if let Some(open) = &self.open {
            let surfaces = open.surfaces.iter().map(|h| &h.stream);
            for s in surfaces.chain([&open.stream]) {
                if taken & (1 << s.entry) != 0 {
                    self.streams.again(s.entry, s.ready, s.seen);
                }
            }
        }
    }

    /// What comes next of all that was read. None once all of it is handed out.
    pub fn hears(&mut self) -> Option<Heard> {
        loop {
            match self.order.step() {
                Next::Event(heard) => return Some(heard),
                Next::Pull(surface) => self.pull(Some(surface)),
                Next::Again => self.listen(true),
                Next::Nothing => return None,
            }
        }
    }

    /// Reads what waits in one stream: a surface's, or the screen's.
    fn pull(&mut self, whose: Option<u64>) {
        loop {
            if self.waits_until().is_some() {
                return;
            }
            let deadline = self.until().deadline();
            let Some(open) = &mut self.open else {
                return;
            };
            let (kernel, order) = (self.caller.kernel, &mut self.order);
            let read = match whose {
                None => {
                    let channel = &mut open.client.channel;
                    reads(&kernel, channel, &mut open.stream, deadline, |entry| {
                        takes(order, None, entry);
                    })
                }
                Some(number) => {
                    let Some(held) = open.surfaces.iter_mut().find(|h| h.number == number) else {
                        return;
                    };
                    held.is_used = true;
                    let channel = &mut held.client.channel;
                    reads(&kernel, channel, &mut held.stream, deadline, |entry| {
                        takes(order, whose, entry);
                    })
                }
            };
            let silence = match read {
                Read::Some => continue,
                // Its server is gone, and says so only by that.
                Read::None { is_gone } => (is_gone && whose.is_none()).then_some(Silence::Over),
                // A surface's stream ends with the surface, of which the screen's
                // tells.
                Read::End => whose.is_none().then_some(Silence::Over),
                Read::Not(silence) => Some(silence),
            };
            match silence {
                // One surface may have ended without the others.
                Some(Silence::Over) if whose.is_some() => {
                    if let Some(number) = whose {
                        self.gone(number);
                    }
                }
                Some(silence) => _ = self.heeds(silence),
                None => {}
            }
            return;
        }
    }

    /// Forgets a surface that has ended by itself.
    fn gone(&mut self, surface: u64) {
        self.order.forget(surface);
        // The screen's stream says so too, and then dm asks for another one.
        self.order.screen(Heard::Ended(surface), None);
        self.lets_go(surface);
    }

    fn lets_go(&mut self, surface: u64) {
        let Some(open) = &mut self.open else {
            return;
        };
        let Some(at) = open.surfaces.iter().position(|h| h.number == surface) else {
            return;
        };
        let mut held = open.surfaces.swap_remove(at);
        held.client.channel.let_go();
        self.unlistens(&held.stream);
    }

    /// Tells Display SVG to close a surface. False if it may not have heard it.
    fn tells_closed(&mut self, surface: u64) -> bool {
        let told = self.asks(|screen, opts| {
            let req = asks::close_surface::Request {
                surface,
                unknown_: Unknown::default(),
            };
            came!(screen.close_surface(opts, req))
        });
        // Whoever has no such surface or no screen has nothing to close.
        !matches!(told, Err(No::Full))
    }

    /// Closes the surfaces that it couldn't be told of before.
    fn closes_rest(&mut self) {
        while let Some(surface) = self.open.as_mut().and_then(|o| o.unclosed.pop()) {
            if !self.tells_closed(surface) {
                if let Some(open) = &mut self.open {
                    open.unclosed.push(surface);
                }
                return;
            }
        }
    }

    /// Overwrites what was read or sent last: a key may have been in it, or all that
    /// a window showed. A session's room is large, so only those that were used are
    /// cleared. No call is under way. One that wasn't answered in time loses its
    /// long request, and Display SVG refuses it then, if it takes it up at all.
    pub fn forgets(&mut self) {
        if let Some(open) = &mut self.open {
            open.client.channel.clear_messages();
            for held in open.surfaces.iter_mut().filter(|h| h.is_used) {
                held.client.channel.clear_messages();
                held.is_used = false;
            }
        }
        if let Some(long) = &mut self.long {
            long.answer.fill(0);
            if let Some(out) = &long.out {
                // If it can't be taken back, nothing is ever written there again.
                let _ = out.clear();
            }
        }
    }

    // ---- What dm asks ----------------------------------------------------

    /// One call of the screen's. `None` has no reason but silence.
    fn asks<T>(
        &mut self,
        ask: impl FnOnce(
            &mut screen::Client<Session<'p, Rt>>,
            &CallOptions,
        ) -> Result<T, (Option<No>, Option<Silence>)>,
    ) -> Result<T, No> {
        if self.waits_until().is_some() {
            return Err(No::Full);
        }
        let opts = self.opts();
        let Some(open) = &mut self.open else {
            return Err(No::Gone);
        };
        match ask(&mut open.client, &opts) {
            Ok(done) => Ok(done),
            Err((Some(no), _)) => Err(no),
            Err((None, silence)) => {
                self.heeds(silence.unwrap_or(Silence::NotSent));
                Err(if self.is_open() { No::Full } else { No::Gone })
            }
        }
    }

    /// One call of a surface's.
    fn asks_of<T>(
        &mut self,
        surface: u64,
        ask: impl FnOnce(&mut Surface<'p>, &CallOptions) -> Result<T, (Option<Answer>, Option<Silence>)>,
    ) -> Result<T, Answer> {
        if let Some(until) = self.waits_until() {
            let after = until.saturating_sub(now());
            return Err(Answer::Later { after });
        }
        let opts = self.opts();
        let open = self.open.as_mut().ok_or(Answer::Lost)?;
        let mut all = open.surfaces.iter_mut();
        let held = all.find(|h| h.number == surface).ok_or(Answer::Lost)?;
        held.is_used = true;
        let client = &mut *held.client;
        match lent!(self.long, client, ask(client, &opts)) {
            Ok(done) => Ok(done),
            Err((Some(answer), _)) => Err(answer),
            Err((None, silence)) => {
                let is_done = self.heeds(silence.unwrap_or(Silence::NotSent));
                Err(match (self.is_open(), is_done) {
                    (false, _) => Answer::Lost,
                    // The same number asks again what came of it.
                    (true, true) => Answer::Checking,
                    (true, false) => Answer::Later { after: RETRY },
                })
            }
        }
    }

    fn sends(&mut self, surface: u64, number: u64, octets: &[u8]) -> Answer {
        let done = self.asks_of(surface, |client, opts| {
            let req = draws::change::Request {
                number,
                operations: Bytes::Borrowed(octets),
                unknown_: Unknown::default(),
            };
            match client.change(opts, req) {
                Ok(_) => Ok(()),
                Err(e) => Err((e.app().map(answered), e.rpc().map(silence))),
            }
        });
        done.err().unwrap_or(Answer::Done)
    }
}

/// What one read of a stream brought.
enum Read {
    /// Events, and there may be more.
    Some,
    /// Nothing. The eventcount may be gone.
    None {
        is_gone: bool,
    },
    End,
    Not(Silence),
}

/// Reads once what waits in a stream, and hands each event on.
fn reads<const N: usize>(
    kernel: &Rt,
    channel: &mut Session<'_, Rt, N>,
    stream: &mut Stream,
    deadline: Deadline,
    mut takes: impl FnMut(&StreamEntry<'_>),
) -> Read {
    // Before the pull, so that nothing which comes after that is missed.
    let count = kernel.count(stream.ready);
    stream.read_at = now().saturating_add(READ_EVERY);
    match channel.stream_next(stream.id, stream.after, AT_ONCE, deadline) {
        Ok(Pulled::Batch(batch)) => {
            let mut any = false;
            for entry in batch.iter() {
                any = true;
                stream.after = entry.position();
                takes(&entry);
            }
            if any {
                return Read::Some;
            }
            stream.seen = count.unwrap_or(stream.seen);
            Read::None {
                is_gone: count.is_none(),
            }
        }
        Ok(Pulled::End(_)) => {
            stream.seen = u64::MAX - 1;
            Read::End
        }
        Err(e) => Read::Not(silence(&e.error)),
    }
}

/// Puts an event where it belongs in the order.
fn takes(order: &mut Order<Heard>, whose: Option<u64>, entry: &StreamEntry<'_>) {
    match (entry, whose) {
        (StreamEntry::Item { item, .. }, None) => {
            let (heard, before) = on_screen(item);
            order.screen(heard, before);
        }
        (StreamEntry::Item { position, item }, Some(surface)) => {
            let heard = on_surface(surface, item);
            let lets_go = heard.as_ref().is_some_and(Heard::lets_go);
            order.surface(surface, *position, heard, lets_go);
        }
        (StreamEntry::Lost { .. }, None) => order.screen(Heard::Lost(None), None),
        (StreamEntry::Lost { position, .. }, Some(surface)) => {
            order.surface(surface, *position, Some(Heard::Lost(Some(surface))), false);
        }
        (StreamEntry::Progress { .. }, _) => {}
    }
}

/// What a surface says of a change.
fn answered(e: &SurfaceError<'_>) -> Answer {
    match e {
        SurfaceError::Checking(_) => Answer::Checking,
        SurfaceError::Later(d) => Answer::Later {
            after: d.after_nanoseconds,
        },
        SurfaceError::WrongNumber(_) | SurfaceError::NoSuchSurface(_) => Answer::Lost,
        _ => Answer::Refused,
    }
}

/// Why the screen doesn't do something.
fn refused(e: &ScreenError<'_>) -> No {
    match e {
        ScreenError::AttentionFirst(_) => No::AttentionFirst,
        ScreenError::OverLimit(_) | ScreenError::Later(_) => No::Full,
        _ => No::Gone,
    }
}

fn side(n: i32) -> u32 {
    u32::try_from(n).unwrap_or(0)
}

impl Display for Glass<'_> {
    fn create(&mut self, client: u32, kind: Kind, wide: i32, high: i32) -> Result<u64, No> {
        let req = asks::create_surface::Request {
            client,
            kind: match kind {
                Kind::Root => SurfaceKind::ROOT,
                Kind::Pad => SurfaceKind::PAD,
                Kind::Window => SurfaceKind::WINDOW,
            },
            width: side(wide),
            height: side(high),
            unknown_: Unknown::default(),
        };
        let (number, cap) = self.asks(|screen, opts| match screen.create_surface(opts, req) {
            Ok(mut got) => {
                let number = got.reply.surface;
                Ok((number, got.caps.take(got.reply.session)))
            }
            Err(e) => Err((e.app().map(refused), e.rpc().map(silence))),
        })?;
        let Some(cap) = cap else {
            self.close(number);
            return Err(No::Full);
        };
        let mut client: Box<Surface<'_>> = Box::new(surface::Client {
            channel: Session::new(&self.caller, cap, surface::MINOR),
        });
        let opts = self.opts();
        let req = draws::events::Request {
            after: None,
            unknown_: Unknown::default(),
        };
        let events = client.events(&opts, req).ok().map(|o| (o.id, o.start));
        let stream = events.and_then(|(id, at)| self.listens(&mut client.channel, id, at));
        let (Some(stream), Some(open)) = (stream, &mut self.open) else {
            client.channel.let_go();
            self.close(number);
            return Err(No::Full);
        };
        self.order.listens(number, stream.after);
        open.surfaces.push(Held {
            number,
            client,
            stream,
            is_used: true,
        });
        #[cfg(aspis_test_build)]
        if matches!(kind, Kind::Root) {
            crate::planted::is_root(number);
        }
        Ok(number)
    }

    fn close(&mut self, surface: u64) {
        self.order.forget(surface);
        self.lets_go(surface);
        if !self.tells_closed(surface)
            && let Some(open) = &mut self.open
        {
            open.unclosed.push(surface);
        }
    }

    fn resize(&mut self, surface: u64, wide: i32, high: i32) -> Result<(), No> {
        self.asks(|screen, opts| {
            let req = asks::resize_surface::Request {
                surface,
                width: side(wide),
                height: side(high),
                unknown_: Unknown::default(),
            };
            came!(screen.resize_surface(opts, req))
        })
    }

    fn focus(&mut self, to: Option<u64>) -> Result<(), No> {
        self.asks(|screen, opts| {
            let req = asks::focus::Request {
                surface: to,
                unknown_: Unknown::default(),
            };
            came!(screen.focus(opts, req))
        })
    }

    fn lock(&mut self) {
        // A person's logout, or a screen that is to go dark, isn't put off.
        self.not_before = 0;
        let done = self.asks(|screen, opts| {
            let req = asks::lock::Request {
                unknown_: Unknown::default(),
            };
            came!(screen.lock(opts, req))
        });
        if done.is_err() {
            // Without its window manager Display SVG shows nobody's windows.
            self.ends();
        }
    }

    fn reserve(&mut self, chords: &mut dyn Iterator<Item = u32>) {
        let chords: Vec<types::Chord> = chords
            .map(|usage| types::Chord {
                modifiers: types::u1::Modifiers(0),
                usage,
            })
            .collect();
        let done = self.asks(|screen, opts| {
            let req = asks::reserve::Request {
                chords: Seq::Slice(&chords),
                unknown_: Unknown::default(),
            };
            came!(screen.reserve(opts, req))
        });
        if done.is_err() {
            // dm's keys would go to programs. The next run of `open` asks again.
            self.ends();
        }
    }

    fn change(&mut self, _: u64, surface: u64, number: u64, ops: &[Op<'_>]) -> Answer {
        #[cfg(aspis_test_build)]
        let ops = &crate::planted::sample(surface, number, ops)[..];
        match batch::write(ops) {
            Some(octets) => self.sends(surface, number, &octets),
            // The interface has no form for it.
            None => Answer::Refused,
        }
    }

    fn answer(&mut self, _: u64, surface: u64, number: u64) -> Answer {
        self.sends(surface, number, &[])
    }

    fn measure(
        &mut self,
        _: u64,
        surface: u64,
        number: u64,
        size: i32,
    ) -> Result<Option<i32>, Answer> {
        self.asks_of(surface, |client, opts| {
            let req = draws::measure::Request {
                number,
                font: Font {
                    family: FontFamily::Generic(GenericFamily::Mono),
                    size: size.saturating_mul(PIXEL),
                    weight: REGULAR,
                },
                // All are as wide.
                text: Str::Borrowed("M"),
                at: None,
                unknown_: Unknown::default(),
            };
            match client.measure(opts, req) {
                Ok(is) => Ok(is.monospaced.then(|| (is.width + PIXEL / 2) / PIXEL)),
                Err(e) => Err((e.app().map(answered), e.rpc().map(silence))),
            }
        })
    }

    fn cursor(&mut self, _: u64, surface: u64, at: Option<Area>) -> Answer {
        let cursor = at.map(|at| Cursor {
            x: at.x.saturating_mul(PIXEL),
            y: at.y.saturating_mul(PIXEL),
            width: side(at.wide.saturating_mul(PIXEL)),
            height: side(at.high.saturating_mul(PIXEL)),
        });
        let done = self.asks_of(surface, |client, opts| {
            let req = draws::set_cursor::Request {
                cursor,
                unknown_: Unknown::default(),
            };
            match client.set_cursor(opts, req) {
                Ok(_) => Ok(()),
                Err(e) => Err((e.app().map(answered), e.rpc().map(silence))),
            }
        });
        done.err().unwrap_or(Answer::Done)
    }
}
