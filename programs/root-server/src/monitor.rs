// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! M: the boot monitor (ADR 0073, rule 11), in test builds alone. It reads
//! commands from the serial line (`aspis_boot::command`), and answers on the
//! log ring under its own badge ([`Writer::Monitor`]).
//!
//! It is a thread of the lowest priority, so it takes no time that an entry
//! wants. **It uses no capability of an entry.** What it wants done goes to
//! B through its own cell of the entry's row ([`Asker::Monitor`]), and B
//! does it as the plan allows. What it shows, B has told it:
//!
//! - what the plan knows of an entry, each time B goes round ([`serve`]);
//! - what the entry reported, which S wrote for B;
//! - a job's accounts, when M asks for them ([`SURVEY`]).
//!
//! **M waits where the root server's other threads drop a line.** The ring
//! refuses a writer that has written too much lately, and an answer of many
//! lines comes to that. So M tries again, for [`PATIENCE_MS`] at most.

use core::fmt;
use core::sync::atomic::{AtomicU8, Ordering::Relaxed};

use aspis_boot::ENTRIES;
use aspis_boot::badge::Writer;
use aspis_boot::cells::{Asker, NODE, Pages, Survey, Want};
use aspis_boot::check::MONITOR_SHARE;
use aspis_boot::command::{self, Bad, Command, Got, HELP, Input, MAX_LOG, Part};
use aspis_boot::manifest::consts::MAX_CONDITIONS;
use aspis_boot::manifest::types::Manifest;
use aspis_boot::plan::Plan;
use aspis_boot::shutdown::{Kind, Reason};
use aspis_rt::handoff::Handoff;
use aspis_rt::interfaces::cnode::v1::types::Rights;
use aspis_rt::interfaces::log_ring::v1::{self as log_ring, types::Level};
use aspis_rt::kernel::LogRing;
use aspis_rt::slots::Slots;
use aspis_rt::untyped::Pool;
use aspis_rt::{testing, time};
use idl_rt::error::CallError;
use idl_rt::kernel::Slot;

use crate::boot::{after_ms, now};
use crate::cells::{KERNEL, SHUTDOWN, TABLE, news};
use crate::entry::{Names, Starts, names, text};
use crate::threads::{Maker, Spec};
use crate::{jobs, log, shutdown, slots};

/// The mark of a root server that has the monitor, which
/// `cargo xtask check-production` refuses in a production image. M's first
/// line begins with it.
#[used]
static MARKER: [u8; 18] = *b"ASPIS-BOOT-MONITOR";

/// The marks of a root server that can be made to panic and to hang, for the
/// same check. The lines that say so begin with them.
#[used]
static PANIC_MARKER: [u8; 19] = *b"ASPIS-MONITOR-PANIC";
#[used]
static HANG_MARKER: [u8; 18] = *b"ASPIS-MONITOR-HANG";

/// The part of the root server that is to hang, by its number, or 0.
static HANGS: AtomicU8 = AtomicU8::new(0);

/// B, K and P, once in each turn: hangs for good, if the monitor was told so.
/// A thread that waits, and one that spins at its priority, are the same for
/// those that wait for it.
pub fn hang_here(part: Part) {
    if HANGS.load(Relaxed) == part as u8 {
        log!(NOTICE, "{}: {part} hangs", mark(&HANG_MARKER));
        loop {
            let _ = time::sleep(1_000_000_000);
        }
    }
}

fn mark(marker: &'static [u8]) -> &'static str {
    core::str::from_utf8(marker).unwrap_or("?")
}

/// How often M looks for input. The UART keeps 32 octets, so nobody may type
/// more in that time.
const EVERY_NS: u64 = 50_000_000;

/// How long M tries to write a line, or waits for B to tell it something. B
/// may be waiting for an entry's answer, for some seconds.
const PATIENCE_MS: u64 = 30_000;
/// How long it waits between two tries.
const AGAIN_NS: u64 = 100_000_000;

/// The octets of records that one `log` shows at most, so that it leaves
/// the ring's limit room for what follows.
const SHOWN: usize = 2048;

/// The accounts that M asks B for.
static SURVEY: Survey = Survey::new();

/// The address of M's capability to the log ring.
static START: Handoff<u64> = Handoff::new();
static KNOWN: Handoff<Known> = Handoff::new();

/// What the manifest says.
struct Known {
    names: Names,
    conditions: [&'static str; MAX_CONDITIONS as usize],
}

const SPEC: Spec = Spec {
    name: "monitor",
    stack: 64 << 10,
    priority: 1,
    share: MONITOR_SHARE,
    entry,
};

/// B: starts M. `free` are M's own slots, and `ring` is the boot's
/// capability to the log ring. The rest is as [`Maker::start`] has it.
pub fn start(maker: &mut Maker, mut free: Slots, ring: u64, own: &mut Slots, from: &mut Pool<1>) {
    debug_assert_eq!(free.remaining(), slots::MONITOR_SLOTS);
    let (Some(to), Some(badge)) = (free.alloc(), Writer::Monitor.badge()) else {
        panic!("the monitor has no slot or no badge");
    };
    if let Err(e) = slots::copy(ring, &to, Rights::READ | Rights::WRITE, badge) {
        panic!("can't copy the log ring's capability for the monitor: error {e}");
    }
    if START.put(to.address).is_err() {
        panic!("the monitor was started twice");
    }
    maker.start(&SPEC, None, own, from);
}

/// B: tells M what the manifest says.
pub fn know(m: &Manifest<'static>) {
    let mut conditions = [""; MAX_CONDITIONS as usize];
    for (c, name) in m.conditions.iter().zip(&mut conditions) {
        *name = text(c.name);
    }
    let names = names(m);
    if KNOWN.put(Known { names, conditions }).is_err() {
        panic!("the monitor was told the manifest twice");
    }
}

/// B, each time it goes round: shows M every entry as the plan has it, and
/// answers what M has asked.
pub fn serve(plan: &Plan, starts: &Starts<'_>) {
    for n in 0..ENTRIES {
        if let (Some(row), Some(view)) = (TABLE.row(n), plan.view(n)) {
            row.show(view.into());
        }
    }
    if let Some(q) = SURVEY.waiting() {
        let jobs = jobs::accounts(starts, q.entry);
        SURVEY.tell(q, jobs);
    }
}

extern "C" fn entry(_: u64) -> ! {
    let Some(ring) = START.take() else {
        panic!("the monitor has nothing to start with");
    };
    let mut m = Monitor {
        ring: LogRing::from(Slot(ring)),
        dropped: 0,
        known: None,
        latest: Latest::default(),
    };
    let marker = mark(&MARKER);
    m.say(format_args!("{marker}: the boot monitor listens; try help"));
    let mut input = Input::new();
    loop {
        let _ = time::sleep(EVERY_NS);
        let got = testing::uart_read();
        for &octet in got.octets.iter().take(got.len) {
            match input.take(octet) {
                None => {}
                Some(Got::Line(line)) => m.obey(line),
                Some(Got::Dropped) => m.say(format_args!(
                    "a line was too long or came too fast, and is dropped"
                )),
            }
        }
        // After these octets (`testing::UartInput::overrun`).
        if got.overrun {
            input.lost();
        }
    }
}

type ReadError = CallError<'static, log_ring::errors::Error<'static>>;

/// Where the newest records of the ring begin.
#[derive(Default)]
struct Latest {
    /// The position before each, as a reader takes it, the newest last.
    before: [Option<u64>; MAX_LOG as usize],
    /// How many there are.
    count: usize,
    /// The position after the newest.
    end: Option<u64>,
}

struct Monitor {
    ring: LogRing,
    /// The lines dropped since the last that was written.
    dropped: u32,
    known: Option<Known>,
    latest: Latest,
}

impl Monitor {
    /// Writes a line of an answer.
    fn say(&mut self, text: fmt::Arguments<'_>) {
        let until = after_ms(PATIENCE_MS);
        while !log::write_to(&self.ring, Level::INFO, self.dropped, text) {
            if now() >= until {
                self.dropped = self.dropped.saturating_add(1);
                return;
            }
            let _ = time::sleep(AGAIN_NS);
        }
        self.dropped = 0;
    }

    /// Does what a line says.
    fn obey(&mut self, line: &[u8]) {
        let command = match command::parse(line) {
            Ok(c) => c,
            // Someone pressed Enter.
            Err(Bad::Empty) => return,
            Err(bad) => return self.say(format_args!("{bad}")),
        };
        match command {
            Command::Help => {
                for (typed, does) in HELP {
                    self.say(format_args!("{typed}: {does}"));
                }
            }
            Command::Entries => self.entries(),
            Command::Jobs => self.jobs(),
            Command::Log(n) => self.log(n.into()),
            Command::Start(name) => self.ask(name, Want::Start, "start"),
            Command::Stop(name) => self.ask(name, Want::Stop, "stop"),
            Command::Restart(name) => self.ask(name, Want::Restart, "restart"),
            Command::Fault(name) => self.ask(name, Want::Fault, "fault"),
            Command::Press(ms) => {
                self.say(format_args!("the power key was pressed {ms} ms ago"));
                shutdown::press(ms);
            }
            Command::Panic => {
                self.say(format_args!("{}: this thread panics", mark(&PANIC_MARKER)));
                panic!("the boot monitor was told to");
            }
            Command::Hang(part) => {
                self.say(format_args!("asking {part} to hang"));
                HANGS.store(part as u8, Relaxed);
                match part {
                    Part::Boot => news(),
                    Part::Kernel => KERNEL.ring(),
                    Part::Shutdown => SHUTDOWN.ring(),
                }
            }
            Command::PowerOff => self.power(Kind::Off, "poweroff"),
            Command::Reboot => self.power(Kind::Reset, "reboot"),
        }
    }

    /// Asks for a shutdown, as an operator would.
    fn power(&mut self, kind: Kind, verb: &str) {
        // The line first, so that it comes before those of the shutdown.
        self.say(format_args!("asking for a {verb}"));
        shutdown::request(kind, Reason::OPERATOR);
    }

    /// The manifest's names. None, and it says so, before B has read it.
    fn known(&mut self) -> Option<(Names, [&'static str; MAX_CONDITIONS as usize])> {
        self.known = self.known.take().or_else(|| KNOWN.take());
        let known = self.known.as_ref().map(|k| (k.names, k.conditions));
        if known.is_none() {
            self.say(format_args!("the boot manifest isn't read yet"));
        }
        known
    }

    fn entries(&mut self) {
        let Some((names, conditions)) = self.known() else {
            return;
        };
        for (n, name) in named(names) {
            let Some(row) = TABLE.row(n) else { continue };
            let Some(shown) = row.shown() else {
                self.say(format_args!("entry {name}: the plan hasn't begun"));
                continue;
            };
            let is = shown.text(&names, &conditions);
            match row.last(shown.run) {
                Some(report) => self.say(format_args!("entry {name}: {is}; says {report}")),
                None => self.say(format_args!("entry {name}: {is}; has said nothing")),
            }
        }
    }

    /// Asks B for something. B's own line says what comes of it.
    fn ask(&mut self, name: &str, want: Want, verb: &str) {
        let Some((names, _)) = self.known() else {
            return;
        };
        let found = names.iter().position(|n| *n == name);
        let Some(row) = found.and_then(|n| TABLE.row(n)) else {
            return self.say(format_args!("no entry is named {name}"));
        };
        // The line first, so that it comes before B's.
        self.say(format_args!("asking for {verb} {name}"));
        row.ask(Asker::Monitor, want);
        news();
    }

    fn jobs(&mut self) {
        let Some((names, _)) = self.known() else {
            return;
        };
        for (n, name) in core::iter::once((NODE, "the root server")).chain(named(names)) {
            let asked = SURVEY.ask(n);
            news();
            let until = after_ms(PATIENCE_MS);
            let answer = loop {
                let answer = SURVEY.answer(asked);
                if answer.is_some() || now() >= until {
                    break answer;
                }
                let _ = time::sleep(EVERY_NS / 10);
            };
            match answer {
                None => {
                    self.say(format_args!("the boot thread is busy; try again"));
                    return;
                }
                Some([None, ..]) => self.say(format_args!("jobs of {name}: none")),
                Some([Some(first), run, cache]) => self.say(format_args!(
                    "jobs of {name}: {}{}{}",
                    Account(first),
                    More("run", run),
                    More("cache", cache),
                )),
            }
        }
    }

    /// Shows the last `n` records of the ring.
    fn log(&mut self, n: usize) {
        // M's reads are the only ones of this capability.
        if let Err(e) = self.latest.find(&self.ring) {
            return self.say(format_args!("the log can't be read: {e:?}"));
        }
        let Latest { before, count, end } = self.latest;
        let shown = n.min(count);
        let from = before.get(count - shown).copied().flatten();
        let Ok(mut records) = log_ring::Calls::read(&self.ring, from) else {
            return;
        };
        for _ in 0..shown {
            // What M writes comes after `end`.
            let r = match records.try_next() {
                Ok(Some(r)) if Some(r.position) <= end => r,
                _ => return,
            };
            let (level, tag, text) = (level(r.value.level), &r.value.tag, &r.value.text);
            let text = cut(text.as_str(), SHOWN / n.max(1));
            let sequence = r.value.sequence;
            self.say(format_args!(
                "log {sequence}, {} {level}: {text}",
                tag.as_str()
            ));
        }
    }
}

impl Latest {
    /// Reads on from the newest record that it knows to the newest there is.
    fn find(&mut self, ring: &LogRing) -> Result<(), ReadError> {
        let mut records = log_ring::Calls::read(ring, self.end)?;
        // Another record may come for each one that is read.
        let until = after_ms(PATIENCE_MS);
        while now() < until
            && let Some(r) = records.try_next()?
        {
            if self.count == self.before.len() {
                self.before.rotate_left(1);
                self.count -= 1;
            }
            if let Some(to) = self.before.get_mut(self.count) {
                *to = self.end;
                self.count += 1;
            }
            self.end = Some(r.position);
        }
        Ok(())
    }
}

/// The entries there are, by their places.
fn named(names: Names) -> impl Iterator<Item = (usize, &'static str)> {
    let all = names.into_iter().enumerate();
    all.filter(|(_, name)| !name.is_empty())
}

fn level(l: Level) -> &'static str {
    match l {
        Level::DEBUG => "debug",
        Level::INFO => "info",
        Level::NOTICE => "notice",
        Level::WARNING => "warning",
        Level::ERROR => "error",
        Level::PANIC => "panic",
        _ => "?",
    }
}

/// As much of `text` as fits in `octets`, in whole characters.
fn cut(text: &str, octets: usize) -> &str {
    text.get(..text.floor_char_boundary(octets)).unwrap_or(text)
}

/// The accounts of a job inside an entry's, as text: whose it is, and nothing
/// if it isn't there.
struct More(&'static str, Option<Pages>);

impl fmt::Display for More {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.1 {
            Some(is) => write!(f, "; its {}'s: {}", self.0, Account(is)),
            None => Ok(()),
        }
    }
}

/// A job's accounts, as text.
struct Account(Pages);

impl fmt::Display for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Pages {
            free,
            reserved,
            borrowed,
            limit,
        } = self.0;
        write!(
            f,
            "{free} pages free, {reserved} reserved, {borrowed} borrowed, "
        )?;
        match limit {
            u64::MAX => f.write_str("no limit"),
            n => write!(f, "limit {n}"),
        }
    }
}
