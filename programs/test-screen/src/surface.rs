// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A surface as its holder has it: its document, in batches, and what it is
//! told.

use alloc::vec::Vec;

use aspis_call::stream::StreamEntry;
use aspis_display_svg::batch;
use aspis_driver::{Calls, Process, limit, now_ms, opts, sleep_ms};
use aspis_interfaces::aspis::surface::v1::{self as surface, errors::Error, methods, types};
use aspis_rt::kernel::Memory;
use aspis_rt::slots::CSlot;
use aspis_rt::time::Deadline;
use aspis_rt::window::{Area, Copier, Rw};
use aspis_session::stream::Pulled;
use aspis_session::{Buffer, Kernel, Long, Pull, Rt, Session};
use aspis_svg::Op;
use idl_rt::channel::{Errors, call};
use idl_rt::error::{CallError, RpcError};
use idl_rt::kernel::Slot;
use idl_rt::view::{Bytes, Str, Unknown};
use idl_rt::wire::{DecodeCx, Mode, decode_all};

use crate::look::Rect;

const PAGE: usize = 4096;

/// How soon the holder asks again for what isn't done yet.
pub const AGAIN_MS: u64 = 10;
/// How long it goes on asking. The whole boot test may be on a host that is
/// four times slower than a laptop.
const PATIENCE_MS: u64 = 120_000;

/// A pixel, in the interface's units.
const PIXEL: u32 = 4096;
/// The size of the console's letters, in 1/4096 of a pixel, and their weight.
const FONT_SIZE: i32 = 16 << 12;
const FONT_WEIGHT: u16 = 400;

/// The server's run is over, and every session with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lost;

pub type Got<T> = Result<T, Lost>;

/// Whether an error says that: nobody answers any more.
pub fn is_over(e: Option<&RpcError<'_>>) -> bool {
    matches!(
        e,
        Some(
            RpcError::SessionEnded(_)
                | RpcError::Unreachable(_)
                | RpcError::Indeterminate(_)
                | RpcError::Canceled(_)
        )
    )
}

/// What a surface is told, for a holder that goes by all of it.
pub enum Event<'a> {
    Is(types::Happening<'a>),
    /// So many keys and movements are missing.
    Lost(u64),
}

/// What a surface was told, as far as most here care.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Told {
    /// A frame that shows this change is on the screen, with all before it.
    Shown(u64),
    Focus(bool),
    /// A key went down that types this letter.
    Typed(char),
    Other,
}

/// Until when to go on asking.
pub struct Patience(u64);

impl Patience {
    pub fn new() -> Self {
        Patience(now_ms() + PATIENCE_MS)
    }

    /// Sleeps for a moment, or ends the program.
    pub fn wait(&self, what: &str) {
        self.wait_for(what, AGAIN_MS);
    }

    /// The same for so long, which may be not at all.
    fn wait_for(&self, what: &str, ms: u64) {
        assert!(now_ms() < self.0, "{what}: not in time");
        if ms > 0 {
            sleep_ms(ms);
        }
    }
}

/// What a surface is made of. The main thread makes it, and may give it to
/// another one, which draws.
pub struct Ends {
    pub number: u64,
    cap: CSlot,
    /// The memory for long requests, and the addresses to read long answers at.
    memory: CSlot,
    window: Rw,
    answers: Area,
}

impl Ends {
    /// Of the surface that this capability is the session of, with room for
    /// requests of so many octets.
    pub fn new(p: &mut Process<'_, '_>, (number, cap): (u64, CSlot), room: usize) -> Self {
        let pages = room.div_ceil(PAGE) as u64;
        let memory = p.slot();
        if let Err(e) = p.start.untyped.make_memory(pages, &memory) {
            panic!("no memory for a buffer: {e:?}");
        }
        let object = Memory::from(Slot(memory.address));
        let window = match Rw::map_in(p.addresses(pages), object, 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("can't map a buffer: {e:?}"),
        };
        Ends {
            number,
            cap,
            memory,
            window,
            answers: p.addresses(1),
        }
    }
}

/// `BUF` is the room for a request.
pub struct Surface<'p, const BUF: usize> {
    pub number: u64,
    client: surface::Client<Session<'p, Rt, BUF>>,
    /// Its last change, and the last text that it measured.
    change: u64,
    measure: u64,
}

/// What became of a change that was sent once.
enum Sent {
    Taken,
    /// It waits to be checked.
    Checked,
    /// It is to come again later.
    Later,
    Refused(&'static str),
}

impl<'p, const BUF: usize> Surface<'p, BUF> {
    /// For the calling thread.
    pub fn new(calls: &Calls<'p>, ends: Ends) -> Self {
        let Ends {
            number,
            cap,
            memory,
            window,
            answers,
        } = ends;
        let mut channel = Session::new(calls, cap, surface::MINOR);
        let out = match Buffer::new(&calls.kernel, calls.space, memory, window) {
            Ok(b) => b,
            Err(e) => panic!("no buffer: {e:?}"),
        };
        let long = Long {
            copier: Copier::new(answers),
            answer: &mut [],
            out: Some(out),
        };
        assert!(channel.set_long(Some(long)).is_none(), "it had one");
        Surface {
            number,
            client: surface::Client { channel },
            change: 0,
            measure: 0,
        }
    }

    /// Sends these operations and waits until the document has them. Its
    /// number.
    pub fn draws(&mut self, ops: &[Op<'_>]) -> Got<u64> {
        self.changes(&written(ops))
    }

    pub fn changes(&mut self, octets: &[u8]) -> Got<u64> {
        match self.tries(octets, AGAIN_MS)? {
            Ok(number) => Ok(number),
            Err(why) => panic!("a change is refused: {why}"),
        }
    }

    /// The same for operations that may be refused.
    pub fn tries_ops(&mut self, ops: &[Op<'_>], again_ms: u64) -> Got<Result<u64, &'static str>> {
        self.tries(&written(ops), again_ms)
    }

    /// The same for a batch that may be refused, with the error's name. It asks
    /// again after so many milliseconds, or without a pause.
    pub fn tries(&mut self, octets: &[u8], again_ms: u64) -> Got<Result<u64, &'static str>> {
        let number = self.change + 1;
        let patience = Patience::new();
        let answer = loop {
            match self.sends(number, octets)? {
                Sent::Taken => break Ok(number),
                Sent::Refused(why) => break Err(why),
                Sent::Checked | Sent::Later => patience.wait_for("a change", again_ms),
            }
        };
        // One that is refused has its number too.
        self.change = number;
        Ok(answer)
    }

    /// Sends the next change and doesn't wait until it is checked. Whoever
    /// hears that it is on the screen knows that it was taken.
    pub fn sends_once(&mut self, ops: &[Op<'_>]) -> Got<u64> {
        let number = self.change + 1;
        let octets = written(ops);
        let patience = Patience::new();
        loop {
            match self.sends(number, &octets)? {
                Sent::Taken | Sent::Checked => break,
                Sent::Later => patience.wait("a change"),
                Sent::Refused(why) => panic!("a change is refused: {why}"),
            }
        }
        self.change = number;
        Ok(number)
    }

    fn sends(&mut self, number: u64, octets: &[u8]) -> Got<Sent> {
        let req = methods::change::Request {
            number,
            operations: Bytes::Borrowed(octets),
            unknown_: Unknown::default(),
        };
        match self.client.change(&opts(), req) {
            Ok(_) => Ok(Sent::Taken),
            Err(e) if is_over(e.rpc()) => Err(Lost),
            Err(e) => match e.app() {
                Some(Error::Checking(_)) => Ok(Sent::Checked),
                Some(Error::Later(_)) => Ok(Sent::Later),
                _ => Ok(Sent::Refused(name(&e))),
            },
        }
    }

    /// Asks how wide a text is, without a pause, until the answer is there.
    pub fn measures(&mut self, text: &str) -> Got<()> {
        let number = self.measure + 1;
        let font = types::Font {
            family: types::FontFamily::Generic(types::GenericFamily::Mono),
            size: FONT_SIZE,
            weight: FONT_WEIGHT,
        };
        let patience = Patience::new();
        loop {
            let req = methods::measure::Request {
                number,
                font: font.clone(),
                text: Str::Borrowed(text),
                at: None,
                unknown_: Unknown::default(),
            };
            match self.client.measure(&opts(), req) {
                Ok(_) => break,
                Err(e) if is_over(e.rpc()) => return Err(Lost),
                Err(e) => match e.app() {
                    Some(Error::Checking(_) | Error::Later(_)) => {}
                    _ => panic!("a text isn't measured: {}", name(&e)),
                },
            }
            patience.wait_for("a text", 0);
        }
        self.measure = number;
        Ok(())
    }

    /// Sends a batch without looking at its length first, as the generated
    /// client would. The name of the error that comes back.
    pub fn sends_unchecked(&mut self, octets: &[u8]) -> &'static str {
        let number = self.change + 1;
        let answer = call(
            &mut self.client.channel,
            &methods::change::INFO,
            &opts(),
            &|w, _, _| {
                w.u64(number)?;
                w.bytes(octets, u32::MAX)?;
                w.tail()?.finish(w)
            },
            methods::change::Reply::decode,
            &Errors {
                interface: &surface::ID,
                major: surface::META.major,
                decode: Error::decode,
            },
        );
        match answer {
            Ok(_) => panic!("a batch that is too long is taken"),
            Err(e) => name(&e),
        }
    }

    /// The same through the generated client, which refuses it itself.
    pub fn sends_too_long(&mut self, octets: &[u8]) -> &'static str {
        let req = methods::change::Request {
            number: self.change + 1,
            operations: Bytes::Borrowed(octets),
            unknown_: Unknown::default(),
        };
        match self.client.change(&opts(), req) {
            Ok(_) => panic!("a batch that is too long is taken"),
            Err(e) => name(&e),
        }
    }

    /// Has the server keep its events for this holder from now on.
    pub fn listens(&mut self) -> Got<Listening> {
        self.listens_after(None)
    }

    /// The same for the events behind this position. Without one, those that
    /// were read come again.
    pub fn listens_after(&mut self, after: Option<u64>) -> Got<Listening> {
        let req = methods::events::Request {
            after,
            unknown_: Unknown::default(),
        };
        match self.client.events(&opts(), req) {
            Ok(o) => Ok(Listening::new(o.id, o.start)),
            Err(e) if is_over(e.rpc()) => Err(Lost),
            Err(e) => panic!("no events: {}", name(&e)),
        }
    }

    /// Reads what has come, each with its position, without waiting. Whether there
    /// was anything.
    pub fn reads(&mut self, l: &mut Listening, mut hears: impl FnMut(u64, Event<'_>)) -> Got<bool> {
        l.pull(&mut self.client.channel, |entry| match entry {
            StreamEntry::Item { position, item } => hears(position, Event::Is(happening(item))),
            StreamEntry::Lost { position, count } => hears(position, Event::Lost(count)),
            StreamEntry::Progress { .. } => {}
        })
    }

    /// The same, but it waits until something has come, for a tenth of a second at
    /// the most.
    pub fn awaits(&mut self, l: &mut Listening, mut hears: impl FnMut(Told)) -> Got<()> {
        const WAITS_NS: u64 = 100_000_000;
        let Some(kernel) = Rt::new() else {
            panic!("no kernel for this thread");
        };
        let ready = match l.ready {
            Some(ec) => ec,
            None => match self.client.channel.stream_ready(l.id, limit().deadline()) {
                Ok(ec) => *l.ready.insert(ec),
                Err(e) if is_over(Some(&e.error)) => return Err(Lost),
                Err(e) => panic!("no eventcount: {:?}", e.error),
            },
        };
        // Read before the pull, so that nothing which comes after that is missed.
        let count = kernel.count(ready).unwrap_or(0);
        let any = self.reads(l, |_, e| {
            if let Event::Is(what) = e {
                hears(told(&what));
            }
        })?;
        if !any {
            let until = Deadline::after(WAITS_NS).map(|d| d.counts()).ok();
            // Whatever comes of it, the next pull says what there is.
            let _ = kernel.wait_count(ready, count + 1, until);
        }
        Ok(())
    }

    /// Overwrites what was read or sent last.
    pub fn forgets(&mut self) {
        self.client.channel.clear_messages();
    }

    /// Says where the text cursor is, or that there is none.
    pub fn puts_cursor(&mut self, at: Option<Rect>) -> Got<()> {
        let patience = Patience::new();
        loop {
            let place = |n: u32| i32::try_from(n * PIXEL).unwrap_or(i32::MAX);
            let cursor = at.map(|[x, y, width, height]| types::Cursor {
                x: place(x),
                y: place(y),
                width: width * PIXEL,
                height: height * PIXEL,
            });
            let req = methods::set_cursor::Request {
                cursor,
                unknown_: Unknown::default(),
            };
            match self.client.set_cursor(&opts(), req) {
                Ok(_) => return Ok(()),
                Err(e) if is_over(e.rpc()) => return Err(Lost),
                Err(e) if matches!(e.app(), Some(Error::Later(_))) => {}
                Err(e) => panic!("no text cursor: {}", name(&e)),
            }
            patience.wait("the text cursor");
        }
    }

    /// Reads its events until `is` says that this was the one.
    pub fn hears(&mut self, what: &str, is: impl Fn(Told) -> bool) -> Got<()> {
        let l = self.listens()?;
        self.hears_on(l, what, is).map(|_| ())
    }

    /// The same, for whoever listened before the event could come. The event's
    /// position.
    pub fn hears_on(&mut self, l: Listening, what: &str, is: impl Fn(Told) -> bool) -> Got<u64> {
        l.waits(&mut self.client.channel, what, |item| {
            is(told(&happening(item)))
        })
    }
}

/// Events, opened ([`Surface::listens`]).
#[derive(Clone, Copy, Debug)]
pub struct Listening {
    id: u32,
    /// The position that was read last.
    start: u64,
    /// What counts the events, once somebody waited for one.
    ready: Option<CSlot>,
}

/// How many events a holder that doesn't wait reads at a time.
const AT_ONCE: u32 = 16;

impl Listening {
    pub fn new(id: u32, start: u64) -> Self {
        Listening {
            id,
            start,
            ready: None,
        }
    }

    /// The position behind which it reads on.
    pub const fn after(&self) -> u64 {
        self.start
    }

    /// Reads until `is` says that this was the event, and returns its position.
    pub fn waits<const BUF: usize>(
        self,
        session: &mut Session<'_, Rt, BUF>,
        what: &str,
        is: impl Fn(&[u8]) -> bool,
    ) -> Got<u64> {
        let mut pull = Pull::new(session, self.id, self.start, AT_ONCE);
        let patience = Patience::new();
        loop {
            match pull.next(limit()) {
                Ok(Pulled::Batch(b)) => {
                    for entry in b.iter() {
                        if let StreamEntry::Item { position, item } = entry
                            && is(item)
                        {
                            return Ok(position);
                        }
                    }
                }
                Ok(Pulled::End(e)) => panic!("{what}: the events end: {:?}", e.reason),
                Err(e) if is_over(Some(&e.error)) => return Err(Lost),
                // The time is over.
                Err(_) => {}
            }
            patience.wait_for(what, 0);
        }
    }

    /// Asks once what has come, and hands on each entry. Whether there was one.
    /// The session may make other calls in between.
    pub fn pull<const BUF: usize>(
        &mut self,
        session: &mut Session<'_, Rt, BUF>,
        mut takes: impl FnMut(StreamEntry<'_>),
    ) -> Got<bool> {
        match session.stream_next(self.id, self.start, AT_ONCE, limit().deadline()) {
            Ok(Pulled::Batch(b)) => {
                for entry in b.iter() {
                    self.start = entry.position();
                    takes(entry);
                }
                Ok(!b.is_empty())
            }
            Ok(Pulled::End(e)) => panic!("the events end: {:?}", e.reason),
            Err(e) if is_over(Some(&e.error)) => Err(Lost),
            Err(e) => panic!("no events: {:?}", e.error),
        }
    }
}

fn written(ops: &[Op<'_>]) -> Vec<u8> {
    match batch::write(ops) {
        Some(octets) => octets,
        None => panic!("the interface has no form for a batch"),
    }
}

fn happening(octets: &[u8]) -> types::Happening<'_> {
    let mut cx = DecodeCx::new(surface::MINOR, Mode::Tolerant, 0);
    match decode_all(octets, &mut cx, types::Event::decode) {
        Ok(e) => e.what,
        Err(_) => panic!("an event that can't be read"),
    }
}

fn told(what: &types::Happening<'_>) -> Told {
    match what {
        types::Happening::Shown(s) => Told::Shown(s.change),
        types::Happening::Focus(f) => Told::Focus(f.held),
        types::Happening::Key(k) if k.action == types::KeyAction::DOWN => {
            k.text.chars().next().map_or(Told::Other, Told::Typed)
        }
        _ => Told::Other,
    }
}

/// An error by its name.
fn name(e: &CallError<'_, Error<'_>>) -> &'static str {
    let app = e.app().and_then(Error::name);
    app.or_else(|| e.rpc().and_then(|e| e.name()))
        .unwrap_or("an error without a name")
}

/// Fills a batch with operations that change nothing, up to this length: texts
/// of an element that shows nothing.
pub fn fill(octets: &mut Vec<u8>, element: u32, length: usize) {
    const LONGEST: usize = 4_000;
    let one = |long: usize| {
        let text = [b'x'; LONGEST];
        let text = text.get(..long).and_then(|t| core::str::from_utf8(t).ok());
        let text = text.unwrap_or_default();
        batch::write(&[Op::Text { element, text }]).unwrap_or_default()
    };
    let least = one(0).len();
    while octets.len() < length {
        let left = length - octets.len();
        // What is left after this one has room for another, or there is none.
        let long = match left {
            l if l <= LONGEST + least => l.saturating_sub(least),
            l => LONGEST.min(l - 2 * least),
        };
        octets.extend(one(long));
    }
    assert!(octets.len() == length, "a batch of {}", octets.len());
}
