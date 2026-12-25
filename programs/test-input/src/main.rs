// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server of `aspis.input.source` in the boot test, in Display SVG's place
//! (C86; ADR 0100). It takes what the drivers of the keyboard and the tablet
//! hand in with the logic that Display SVG will have, `aspis-input`.
//!
//! The variable `does` says what it does. It may name several, with a
//! comma between: one for each run of the program, and the last for all later
//! runs too.
//!
//! | Behavior | Does |
//! |---|---|
//! | `order` | Logs each key and each event of the pointer, and how many keys are held at each loss and each new session |
//! | `slow` | Holds its answer to the first key for [`SLOW_MS`], and says what came of all that was typed meanwhile, once Enter is pressed ([`flood`]) |
//! | `too-fast` | The same, but refuses every call for that long |
//! | `quiet` | Logs counts only, for the run that searches the memory for keys |
//! | `show` | Shows a person each key that arrives, on the screen and in the log, and how fast the host repeats it ([`show`]) |
//!
//! **It logs what is typed,** which is why it is for tests alone: it doesn't
//! build for a production image, and `cargo xtask check-production` looks for
//! [`MARKER`].

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value: there is no allocator to box it in.
#![allow(clippy::result_large_err)]

#[cfg(not(aspis_test_build))]
compile_error!("test-input logs what is typed: `cargo xtask boot-test` builds it");

#[allow(dead_code, reason = "another program uses the rest")]
#[path = "../../test-display/src/display.rs"]
mod display;
mod flood;
mod lines;
mod names;
mod paper;
#[allow(dead_code, reason = "another program uses the rest")]
#[path = "../../test-display/src/screen.rs"]
mod screen;
mod show;

use aspis_call::MAX_INLINE;
use aspis_call::accounts::Payer;
use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_crypto::stack;
use aspis_driver::server::{Itself, giving};
use aspis_driver::{Process, no_streams, say, sleep_ms, with};
use aspis_input::input::{Input, Output};
use aspis_input::source::{Refusal, Source};
use aspis_input::usage::{BUTTON, Usage, keys};
use aspis_interfaces::aspis::input::source::v1 as source;
use aspis_rt::buffer::Page;
use aspis_rt::slots::CSlot;
use aspis_rt::start::Start;
use aspis_rt::time;
use aspis_session::Turn;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::view::Unknown;
use zeroize::Zeroize;

use flood::Flood;
use lines::{Line, Lines};
use paper::Paper;
use show::Shown;
use source::errors::Error;
use source::methods::{describe, lost, submit};
use source::types::Lights;

/// What `cargo xtask check-production` looks for in a production image. The
/// program's first line of the log has it, so that it stays in the program.
const MARKER: &str = "ASPIS-TEST-INPUT";

/// The press of a key that no test types, in each form that an event has on
/// its way: the device's, a message's, and the two that a program may have it
/// in. The run that searches the memory must find them, or its search is no
/// good (`xtask/src/typed.rs`).
#[rustfmt::skip]
static PLANTED: [[u8; 8]; 4] = [
    [0x01, 0x00, 0xbf, 0x00, 0x01, 0x00, 0x00, 0x00],
    [0x00, 0x07, 0x00, 0x70, 0x00, 0x00, 0x00, 0x01],
    [0x01, 0x00, 0x00, 0x00, 0x07, 0x00, 0x70, 0x00],
    [0x07, 0x00, 0x70, 0x00, 0x01, 0x00, 0x00, 0x00],
];

/// How long `slow` and `too-fast` take, in milliseconds: longer than the
/// driver waits for an answer.
const SLOW_MS: u64 = 3_000;
/// When a driver may come again that was too fast.
const AGAIN_MS: u32 = 50;
/// How long after a key `quiet` says its count, and the memory is searched. The
/// driver has 1 ms in 20 of a core, and has overwritten its copies by then. Its
/// next call comes a second after the last (`aspis_driver::input::CALM_MS`), and
/// goes over a part of what this one left.
const QUIET_MS: u64 = 300;
/// How soon the server looks again whether the log takes a line.
const LOG_MS: u64 = 50;

/// How much of the stack is overwritten after each turn. The thread's has
/// 512 KiB.
const WIPED: usize = 64 << 10;

/// The pointer's screen.
const SCREEN: (u32, u32) = (1000, 1000);

static SERVED: [Served; 1] = [Served {
    meta: &source::META,
    highest_minor: source::MINOR,
}];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Behavior {
    Order,
    Slow,
    TooFast,
    Quiet,
    Show,
}

impl Behavior {
    /// The one of this run.
    fn of(p: &Process<'_, '_>) -> Behavior {
        let mut all = p.text("does").split(',');
        let run = usize::from(p.run.saturating_sub(1));
        let name = all.clone().nth(run).or(all.next_back());
        match name {
            Some("order") => Behavior::Order,
            Some("slow") => Behavior::Slow,
            Some("too-fast") => Behavior::TooFast,
            Some("quiet") => Behavior::Quiet,
            Some("show") => Behavior::Show,
            _ => panic!("no such behavior"),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Behavior::Order => "order",
            Behavior::Slow => "slow",
            Behavior::TooFast => "too-fast",
            Behavior::Quiet => "quiet",
            Behavior::Show => "show",
        }
    }

    fn floods(self) -> bool {
        matches!(self, Behavior::Slow | Behavior::TooFast)
    }
}

/// One grant's device.
struct Device {
    payer: Payer,
    source: Source,
    /// The number and the badge of the session that has it, if there is one.
    session: Option<(u64, u64)>,
    /// For `show`.
    shown: Shown,
}

/// The keys and the buttons that are down, as the clients have them.
#[derive(Default)]
struct Held {
    keys: [u128; 2],
    buttons: u16,
}

impl Held {
    fn set(&mut self, usage: Usage, down: bool) {
        let id = usize::from(usage.id());
        if usage.page() == BUTTON {
            let bit = 1 << (id % 16);
            assert!((self.buttons & bit == 0) == down, "a button twice");
            self.buttons ^= bit;
        } else if let Some(word) = self.keys.get_mut(id / 128) {
            let bit = 1 << (id % 128);
            assert!((*word & bit == 0) == down, "a key twice");
            *word ^= bit;
        }
    }

    fn count(&self) -> u32 {
        self.keys.iter().map(|w| w.count_ones()).sum::<u32>() + self.buttons.count_ones()
    }
}

struct Keyboards {
    behavior: Behavior,
    input: Input,
    devices: [Option<Device>; giving::GRANTS],
    held: Held,
    lines: Lines,
    flood: Flood,
    /// Whose flood goes on, and until when, in milliseconds, once it began.
    until: Option<(Payer, u64)>,
    /// Whether the server said that it is over.
    over: bool,
    /// How many keys went down, and what it logged last: how many did, and how
    /// many were down.
    keys: u32,
    logged: (u32, u32),
    /// When it says that, in milliseconds.
    count_at: Option<u64>,
}

/// The time since the machine started, in nanoseconds.
fn now() -> u64 {
    match time::now().and_then(time::to_nanos) {
        Ok(ns) => ns,
        Err(e) => panic!("no clock: {e:?}"),
    }
}

impl Keyboards {
    /// Runs `f` for the device of this grant, and handles what comes out.
    fn with<R>(
        &mut self,
        payer: Payer,
        f: impl FnOnce(&mut Device, &mut Input, u64, &mut dyn FnMut(Output)) -> R,
    ) -> R {
        let Keyboards {
            behavior,
            input,
            devices,
            held,
            lines,
            flood,
            keys,
            ..
        } = self;
        let is = |d: &Option<Device>| d.as_ref().is_some_and(|d| d.payer == payer);
        let free = |d: &Option<Device>| d.as_ref().is_none_or(|d| d.session.is_none());
        let at = devices.iter().position(is);
        let at = at.or_else(|| devices.iter().position(free));
        let Some(place) = at.and_then(|at| devices.get_mut(at)) else {
            panic!("more grants than there can be");
        };
        if !is(place) {
            *place = None;
        }
        let device = place.get_or_insert_with(|| Device {
            payer,
            source: Source::new(),
            session: None,
            shown: Shown::new(),
        });
        let behavior = *behavior;
        let mut out = |mut output: Output| {
            let line = match output {
                Output::Down(press) => {
                    held.set(press.usage, true);
                    flood.down(press.usage);
                    *keys += 1;
                    if behavior.floods() && press.usage == keys::ENTER {
                        let sum = flood.sum(held.count() - 1);
                        lines.push(Line::Flood(behavior.name(), sum));
                    }
                    Some(Line::Key {
                        key: press.usage,
                        down: true,
                    })
                }
                Output::Up { usage, .. } => {
                    held.set(usage, false);
                    Some(Line::Key {
                        key: usage,
                        down: false,
                    })
                }
                Output::Button { number, down, .. } => {
                    held.set(Usage::new(BUTTON, number), down);
                    Some(Line::Button { number, down })
                }
                Output::Moved { x, y } => Some(Line::Place { x, y }),
                Output::Wheel { steps } => Some(Line::Wheel(steps)),
                Output::Lost => {
                    flood.lost();
                    Some(Line::Missing)
                }
                // F12, which this server takes for a key like any other.
                Output::Attention => Some(Line::Key {
                    key: keys::F12,
                    down: true,
                }),
                Output::Repeat(_) => None,
            };
            match (behavior, line) {
                (Behavior::Order, Some(line)) => lines.push(line),
                // It has the keys from the driver's own events.
                (Behavior::Show, Some(line @ (Line::Button { .. } | Line::Missing))) => {
                    lines.offer(line);
                }
                _ => {}
            }
            output.zeroize();
        };
        f(device, input, now(), &mut out)
    }

    fn say(&mut self, line: Line) {
        match self.behavior {
            Behavior::Quiet => {}
            Behavior::Show => self.lines.offer(line),
            _ => self.lines.push(line),
        }
    }

    /// A call came. Whether it is refused, since a flood goes on.
    fn refuses(&mut self, payer: Payer, has_events: bool) -> Result<(), Refusal> {
        let now = now() / 1_000_000;
        if self.behavior != Behavior::TooFast {
            return Ok(());
        }
        if has_events && self.until.is_none() {
            self.until = Some((payer, now + SLOW_MS));
        }
        match self.until {
            Some((_, until)) if now < until => Err(Refusal::TooFast {
                retry_after_ms: AGAIN_MS,
            }),
            _ => Ok(()),
        }
    }

    /// The call is over, which had events, or none. Its driver has none left
    /// then.
    fn after(&mut self, payer: Payer, had_events: bool) {
        let is_flooded = self.until.is_some_and(|(p, _)| p == payer);
        let name = self.behavior.name();
        if self.behavior == Behavior::Slow && had_events && self.until.is_none() {
            self.until = Some((payer, 0));
            sleep_ms(SLOW_MS);
        } else if self.behavior.floods() && !had_events && is_flooded && !self.over {
            self.over = true;
            self.lines.push(Line::Quiet(name));
        }
        let count = (self.keys, self.held.count());
        if self.behavior == Behavior::Quiet && self.logged != count {
            self.logged = count;
            self.count_at = Some(now() / 1_000_000 + QUIET_MS);
        }
    }

    /// `show` looks at the events of a call that was taken.
    fn show(&mut self, payer: Payer, req: &submit::Request<'_>) {
        if self.behavior != Behavior::Show {
            return;
        }
        let of = |d: &&mut Device| d.payer == payer;
        let Some(device) = self.devices.iter_mut().flatten().find(of) else {
            return;
        };
        if !device.shown.is_new(req.sequence) {
            return;
        }
        // A time that can't be told is no time at all.
        let at = time::to_nanos(req.at).unwrap_or(0);
        for e in req.events.iter() {
            let key = Usage::new(e.page, e.usage);
            (device.shown).event(key, e.value, at, |line| self.lines.offer(line));
        }
    }

    /// Says the count once it is time. Whether it still has to.
    fn count(&mut self) -> bool {
        if self.count_at.is_some_and(|at| now() / 1_000_000 >= at) {
            self.count_at = None;
            let (keys, held) = self.logged;
            self.lines.push(Line::Count { keys, held });
        }
        self.count_at.is_some()
    }

    /// Ends the sessions that `knows` doesn't know by their badge.
    fn settle(&mut self, knows: impl Fn(u64) -> bool) {
        for at in 0..self.devices.len() {
            let Some(Some(d)) = self.devices.get(at) else {
                continue;
            };
            let (payer, Some((number, badge))) = (d.payer, d.session) else {
                continue;
            };
            if !knows(badge) {
                self.with(payer, |d, input, now, mut out| {
                    d.source.end(input, now, number, &mut out);
                    d.session = None;
                    d.shown.clear();
                });
                let held = self.held.count();
                self.say(Line::Ended { held });
            }
        }
    }
}

/// One call, by the session of this number and account.
struct Call<'d> {
    keyboards: &'d mut Keyboards,
    session: u64,
    payer: Payer,
}

no_streams!(Keyboards);

impl Service<CSlot> for Keyboards {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        let session = host.session();
        let mut call = Call {
            session: session.number,
            payer: session.payer,
            keyboards: self,
        };
        source::dispatch(&mut call, req, resp);
    }
}

type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

fn no<'a>(why: Refusal) -> Fail<'a, Error<'a>> {
    Fail::app(why.into())
}

impl source::Server for Call<'_> {
    type Cap = CSlot;

    fn describe<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: describe::Request<'a>,
    ) -> Answer<'a, describe::Reply<'a>> {
        let (session, badge) = (self.session, cx.badge);
        let lights = self
            .keyboards
            .with(self.payer, |d, input, now, mut out| {
                let r = d.source.describe(input, now, session, &req, &mut out);
                if r.is_ok() {
                    d.session = Some((session, badge));
                    d.shown = Shown::new();
                }
                r
            })
            .map_err(no)?;
        let held = self.keyboards.held.count();
        let has_session = |d: &&Option<Device>| d.as_ref().is_some_and(|d| d.session.is_some());
        let devices = self.keyboards.devices.iter().filter(has_session).count();
        self.keyboards.say(Line::Session {
            keyboard: req.keyboard,
            pointer: req.pointer,
            held,
            devices,
        });
        Ok(describe::Reply {
            lights,
            unknown_: Unknown::default(),
        })
    }

    fn submit<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: submit::Request<'a>,
    ) -> Answer<'a, submit::Reply<'a>> {
        let session = self.session;
        let any = !req.events.is_empty();
        self.keyboards.refuses(self.payer, any).map_err(no)?;
        let lights: Lights = self
            .keyboards
            .with(self.payer, |d, input, now, mut out| {
                d.source.submit(input, now, session, &req, &mut out)
            })
            .map_err(no)?;
        self.keyboards.show(self.payer, &req);
        self.keyboards.after(self.payer, any);
        Ok(submit::Reply {
            lights,
            unknown_: Unknown::default(),
        })
    }

    fn lost<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: lost::Request<'a>,
    ) -> Answer<'a, lost::Reply<'a>> {
        let session = self.session;
        self.keyboards.refuses(self.payer, false).map_err(no)?;
        let lights = self
            .keyboards
            .with(self.payer, |d, input, now, mut out| {
                d.shown.clear();
                d.source.lost(input, now, session, &req, &mut out)
            })
            .map_err(no)?;
        let (reason, held) = (req.reason, self.keyboards.held.count());
        self.keyboards.say(Line::Lost { reason, held });
        Ok(lost::Reply {
            lights,
            unknown_: Unknown::default(),
        })
    }
}

fn run(p: &mut Process<'_, '_>) -> u64 {
    let behavior = Behavior::of(p);
    let mut keyboards = Keyboards {
        behavior,
        input: Input::new(SCREEN.0, SCREEN.1),
        devices: [const { None }; giving::GRANTS],
        held: Held::default(),
        lines: Lines::new(p.log()),
        flood: Flood::default(),
        until: None,
        over: false,
        keys: 0,
        logged: (0, 0),
        count_at: None,
    };
    // Before it has a client: what it draws first is the whole screen.
    let mut paper = match behavior {
        Behavior::Show => Paper::open(p),
        _ => None,
    };
    let mut server = giving::start(p, "main", &SERVED);
    p.ready();
    // It reads them, so that they stay in the program.
    let planted = core::hint::black_box(&PLANTED).len();
    let name = behavior.name();
    say!(p, "ready: {name}, for tests alone, {MARKER}, {planted}");
    if behavior == Behavior::Show {
        say!(
            p,
            "all that is pressed is shown and logged: type no passphrase"
        );
    }
    let mut buf = [0; MAX_INLINE];
    let mut waits = false;
    loop {
        let soon = time::Deadline::after(LOG_MS * 1_000_000).map(|d| d.counts());
        let deadline = soon.ok().filter(|_| waits);
        let turn =
            stack::wiped::<WIPED, _>(|| server.turn_until(&mut keyboards, &mut buf, deadline));
        match turn {
            Turn::Message | Turn::Advance(_) | Turn::TimedOut => {}
            Turn::Stop(why) => panic!("the server stopped: {why:?}"),
        }
        // What was typed came in a message, and copies of it were on the stack.
        buf.zeroize();
        if let Some(page) = Page::current() {
            page.clear_message();
        }
        // A session's end is a message, so what it held goes up in its turn.
        let (core, _) = server.split();
        keyboards.settle(|badge| core.knows(badge));
        let counts = keyboards.count();
        // The driver has its answer, and doesn't wait for the screen.
        if let Some(on) = &mut paper
            && !keyboards.lines.fresh().all(|line| on.add(line))
        {
            paper = None;
            say!(p, "the screen is gone, and the log goes on");
        }
        waits = keyboards.lines.flush() || counts;
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "test-input", run)
}

aspis_rt::entry!(main);
