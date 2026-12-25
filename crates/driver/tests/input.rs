// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver of virtio's input devices, between a model of QEMU's keyboard
//! and tablet, honest or not, and the server's own logic, `aspis-input`,
//! behind a server that answers late, not at all, or with a refusal.
//!
//! The promise: once all is quiet, nothing is down that the hands don't hold,
//! and no event is missing without a `lost`. Then nothing that was typed is
//! left in the shared memory or in the driver.

mod common;

use std::collections::{BTreeSet, VecDeque};
use std::rc::Rc;

use aspis_driver::input::{
    BATCH, CALL_MS, CALM_MS, Ended, HELD_MS, Input, LINES, News, No, OPEN_MS, PATIENCE_MS, RESETS,
    Reason, SHAPE, Server, field, kind,
};
use aspis_input::evdev::GROUP;
use aspis_input::input::{self, Output};
use aspis_input::room::BUFFERS;
use aspis_input::source::{Refusal, Source};
use aspis_interfaces::aspis::input::source::v1::methods::{describe, lost, submit};
use aspis_interfaces::aspis::input::source::v1::types::{Event, Lights};
use aspis_virtio::Fault;
use common::{Back, Bus, Inside, Model, Request, each};

/// Linux's codes for the letters A, B and C, the left Shift and Caps Lock, and
/// HID's for the same.
const KEYS: [(u16, u16); 5] = [(30, 4), (48, 5), (46, 6), (42, 0xe1), (58, 0x39)];
const A: usize = 0;
const B: usize = 1;
const C: usize = 2;
const CAPS: usize = 4;
/// The left button of a pointer.
const LEFT: u16 = 0x110;
const WHEEL: u16 = 8;

type Octets = [u8; 8];

fn event(kind: u16, code: u16, value: i32) -> Octets {
    let mut octets = [0; 8];
    octets[..2].copy_from_slice(&kind.to_le_bytes());
    octets[2..4].copy_from_slice(&code.to_le_bytes());
    octets[4..].copy_from_slice(&value.to_le_bytes());
    octets
}

const SYN: Octets = [0; 8];

fn key(key: usize, down: bool) -> Vec<Octets> {
    vec![event(kind::KEY, KEYS[key].0, down.into()), SYN]
}

/// The octets that say that these codes are there.
fn bits(codes: &[u16]) -> Vec<u8> {
    let most = codes.iter().max().map_or(0, |c| usize::from(c / 8) + 1);
    let mut octets = vec![0; most];
    for c in codes {
        octets[usize::from(c / 8)] |= 1 << (c % 8);
    }
    octets
}

fn range(min: i32, max: i32) -> Vec<u8> {
    let all = [min, max, 0, 0, 0];
    all.iter().flat_map(|n| n.to_le_bytes()).collect()
}

/// QEMU's keyboard or tablet, or something worse.
#[derive(Default)]
struct Hardware {
    /// What it answers, by `select` and `subsel`.
    answers: Vec<((u8, u8), Vec<u8>)>,
    /// What it says that an answer's size is, if that isn't true.
    size: Option<u8>,
    asked: (u8, u8),
    /// The buffers that it has.
    free: VecDeque<Request>,
    /// Groups that happen as soon as it works.
    groups: VecDeque<Vec<Octets>>,
    /// How many groups it dropped.
    dropped: usize,
    /// What it was told on the status queue.
    lit: Vec<Octets>,
    /// Whether it never finishes that, and how often it breaks a queue.
    stuck: bool,
    held: Vec<Request>,
    breaks: u32,
    /// How many octets of an event it says it wrote.
    short: bool,
    /// How many octets it says it wrote for a light, of which it reads 8.
    counted: u32,
}

impl Hardware {
    fn keyboard() -> Hardware {
        let codes = KEYS.map(|(code, _)| code);
        Hardware::of(&[
            ((field::EV_BITS, 1), bits(&codes)),
            ((field::EV_BITS, 0x11), bits(&[0, 1, 2])),
        ])
    }

    fn tablet() -> Hardware {
        Hardware::of(&[
            ((field::EV_BITS, 1), bits(&[LEFT])),
            ((field::EV_BITS, 2), bits(&[WHEEL])),
            ((field::EV_BITS, 3), bits(&[0, 1])),
            ((field::ABS_INFO, 0), range(0, 0x7fff)),
            ((field::ABS_INFO, 1), range(0, 0x7fff)),
        ])
    }

    /// A keyboard with a wheel, which numbers its groups.
    fn both() -> Hardware {
        let mut both = Hardware::keyboard();
        let more = ((field::EV_BITS, 2), bits(&[0, 1, WHEEL]));
        both.answers.push(more);
        both
    }

    fn of(answers: &[((u8, u8), Vec<u8>)]) -> Hardware {
        Hardware {
            answers: answers.to_vec(),
            // As QEMU's do. The standard has 0 there.
            counted: 8,
            ..Hardware::default()
        }
    }
}

impl Back for Hardware {
    fn configuration(&mut self) -> Vec<u8> {
        let of = self.answers.iter().find(|(of, _)| *of == self.asked);
        let answer = of.map_or(Vec::new(), |(_, answer)| answer.clone());
        let mut all = vec![0; 8 + 128];
        (all[0], all[1]) = self.asked;
        all[2] = self.size.unwrap_or(answer.len() as u8);
        all[8..8 + answer.len()].copy_from_slice(&answer);
        all
    }

    fn configure(&mut self, at: usize, value: u8) {
        match at {
            0 => self.asked.0 = value,
            1 => self.asked.1 = value,
            _ => panic!("a write at {at}"),
        }
    }

    fn work(&mut self, bus: &mut Bus<'_>, _: u64) {
        while let Some(r) = bus.take(0) {
            let [(at, 8, true)] = r.parts[..] else {
                panic!("a buffer for one event: {r:?}");
            };
            assert_eq!(bus.load(at, 8), [0; 8], "it was overwritten");
            self.free.push_back(r);
        }
        while let Some(r) = bus.take(1) {
            let [(at, 8, false)] = r.parts[..] else {
                panic!("one event to read: {r:?}");
            };
            self.lit.push(bus.load(at, 8).try_into().unwrap());
            match self.stuck {
                true => self.held.push(r),
                false => bus.finish(&r, self.counted),
            }
        }
        if self.breaks > 0
            && let Some(mut r) = self.free.pop_front()
        {
            self.breaks -= 1;
            r.misname();
            r.misname();
            // The buffer after the next is still the device's: named twice,
            // it isn't.
            bus.finish(&r, 8);
            bus.finish(&r, 8);
        }
        while let Some(group) = self.groups.pop_front() {
            if group.len() > self.free.len() {
                self.dropped += 1;
                continue;
            }
            for (octets, r) in group.iter().zip(self.free.drain(..group.len())) {
                bus.store(r.parts[0].0, octets);
                bus.finish(&r, if self.short { 7 } else { 8 });
            }
        }
    }

    fn reset(&mut self) {
        self.free.clear();
        self.held.clear();
        self.asked = (0, 0);
    }
}

/// What the server does with a call.
#[derive(Clone, Copy, Debug)]
enum Mood {
    /// It runs, and is answered, as with no mood.
    Takes,
    TooFast(u32),
    /// No answer comes in time, and whether it took the call.
    Late(bool),
    /// The session ends, and whether the server starts anew.
    Over(bool),
    /// No answer that makes sense.
    Odd,
}

/// A call that the server took.
#[derive(Clone, Debug, PartialEq)]
enum Called {
    Describe,
    Submit(u64, usize),
    Lost(u64, u8),
}

struct Host {
    inside: Rc<Inside<Hardware>>,
    /// Whether there is one to connect to.
    up: bool,
    source: Source,
    input: input::Input,
    session: u64,
    moods: VecDeque<Mood>,
    /// What happens on the device while the server works on a call.
    meanwhile: VecDeque<Vec<Octets>>,
    /// And while the driver connects.
    connecting: Vec<Vec<Octets>>,
    calls: Vec<Called>,
    news: Vec<News>,
    /// What the clients have down, and what they were told of keys.
    down: BTreeSet<u16>,
    keys: Vec<(u16, bool)>,
    other: Vec<Output>,
    /// The number of the last call that was taken, and of the wheel's last
    /// group. None: some may be missing.
    last: u64,
    group: Option<i32>,
    /// How many calls ago groups were missing, if no loss was told since. A
    /// small group can still find buffers after a larger one was dropped, and
    /// the driver tells the loss after both.
    owed: Option<u32>,
}

impl Host {
    fn new(inside: Rc<Inside<Hardware>>) -> Host {
        Host {
            inside,
            up: true,
            source: Source::new(),
            input: input::Input::new(1000, 1000),
            session: 0,
            moods: VecDeque::new(),
            meanwhile: VecDeque::new(),
            connecting: Vec::new(),
            calls: Vec::new(),
            news: Vec::new(),
            down: BTreeSet::new(),
            keys: Vec::new(),
            other: Vec::new(),
            last: 0,
            group: None,
            owed: None,
        }
    }

    fn ns(&self) -> u64 {
        self.inside.now.get() * 1_000_000
    }

    /// Runs `f` on the server's logic, and keeps what comes out.
    fn logic<R>(
        &mut self,
        f: impl FnOnce(&mut Source, &mut input::Input, u64, &mut dyn FnMut(Output)) -> R,
    ) -> R {
        let now = self.ns();
        let mut all = Vec::new();
        let r = f(&mut self.source, &mut self.input, now, &mut |o| all.push(o));
        for o in all {
            match o {
                Output::Down(press) => {
                    assert!(self.down.insert(press.usage.id()), "down twice");
                    self.keys.push((press.usage.id(), true));
                }
                Output::Up { usage, .. } => {
                    assert!(self.down.remove(&usage.id()), "up twice");
                    self.keys.push((usage.id(), false));
                }
                other => self.other.push(other),
            }
        }
        r
    }

    /// The server starts anew, and so do its clients.
    fn restart(&mut self) {
        self.source = Source::new();
        self.input = input::Input::new(1000, 1000);
        self.down.clear();
    }

    /// What a call meets. None: it runs, and is answered.
    fn mood(&mut self) -> Option<Mood> {
        while let Some(group) = self.meanwhile.pop_front() {
            self.inside.back(|b| b.groups.push_back(group));
        }
        self.inside.work();
        let mood = self.moods.pop_front();
        match mood {
            Some(Mood::Late(_)) => {
                let now = &self.inside.now;
                now.set(now.get() + CALL_MS);
            }
            Some(Mood::Over(anew)) => {
                let session = self.session;
                self.logic(|s, i, now, mut out| s.end(i, now, session, &mut out));
                if anew {
                    self.restart();
                }
            }
            _ => {}
        }
        mood
    }

    /// The server knows that groups are missing.
    fn told(&mut self) {
        self.group = None;
        self.owed = None;
    }

    /// Whether the call with this number counts, which must be the next one,
    /// or the same again.
    fn counts(&mut self, sequence: u64) -> bool {
        assert!(sequence >= 1 && sequence <= self.last + 2, "{sequence}");
        if sequence > self.last + 1 {
            self.told();
        }
        let counts = sequence > self.last;
        self.last = self.last.max(sequence);
        counts
    }

    fn answer(&mut self, mood: Option<Mood>, r: Result<Lights, Refusal>) -> Result<Lights, No> {
        match (mood, r) {
            (Some(Mood::Late(_)), _) => Err(No::Late),
            (_, Ok(lights)) => Ok(lights),
            (_, Err(Refusal::TooFast { retry_after_ms })) => Err(No::TooFast(retry_after_ms)),
            (_, Err(Refusal::BadDevice | Refusal::TooManyDevices)) => Err(No::Unfit),
            (_, Err(_)) => Err(No::Over),
        }
    }
}

/// Answers for the call, if its mood is that it doesn't run.
macro_rules! unless_run {
    ($mood:expr) => {
        match $mood {
            Some(Mood::TooFast(ms)) => return Err(No::TooFast(ms)),
            Some(Mood::Late(false)) => return Err(No::Late),
            Some(Mood::Over(_) | Mood::Odd) => return Err(No::Over),
            Some(Mood::Late(true) | Mood::Takes) | None => {}
        }
    };
}

impl Server for Host {
    fn count(&self) -> u64 {
        self.ns()
    }

    fn connect(&mut self) -> bool {
        let groups = std::mem::take(&mut self.connecting);
        self.inside.back(|b| b.groups.extend(groups));
        self.inside.work();
        let old = self.session;
        self.logic(|s, i, now, mut out| s.end(i, now, old, &mut out));
        self.session += u64::from(self.up);
        self.last = 0;
        self.told();
        self.up
    }

    fn describe(&mut self, what: &describe::Request<'_>) -> Result<Lights, No> {
        let mood = self.mood();
        unless_run!(mood);
        self.calls.push(Called::Describe);
        let session = self.session;
        let r = self.logic(|s, i, now, mut out| s.describe(i, now, session, what, &mut out));
        self.answer(mood, r)
    }

    fn submit(&mut self, sequence: u64, at: u64, events: &[Event]) -> Result<Lights, No> {
        assert!(at <= self.ns() && at > 0);
        let mood = self.mood();
        unless_run!(mood);
        let session = self.session;
        let request = submit::Request {
            sequence,
            at,
            events: events.into(),
            unknown_: Default::default(),
        };
        let r = self.logic(|s, i, now, mut out| s.submit(i, now, session, &request, &mut out));
        if r.is_ok() && self.counts(sequence) {
            self.calls.push(Called::Submit(sequence, events.len()));
            self.owed = self.owed.map(|calls| calls + 1);
            assert!(self.owed < Some(2), "missing without a word");
            for n in events.iter().filter(|e| (e.page, e.usage) == (1, 0x38)) {
                if self.group.is_some_and(|last| n.value != last + 1) {
                    self.owed.get_or_insert(0);
                }
                self.group = Some(n.value);
            }
        }
        self.answer(mood, r)
    }

    fn lost(&mut self, sequence: u64, reason: Reason) -> Result<Lights, No> {
        let mood = self.mood();
        unless_run!(mood);
        let session = self.session;
        let request = lost::Request {
            sequence,
            reason,
            unknown_: Default::default(),
        };
        let r = self.logic(|s, i, now, mut out| s.lost(i, now, session, &request, &mut out));
        if r.is_ok() && self.counts(sequence) {
            self.calls.push(Called::Lost(sequence, reason.0));
            self.told();
        }
        self.answer(mood, r)
    }

    fn tell(&mut self, news: News) {
        self.news.push(news);
    }
}

type Driver = Input<Model<Hardware, 2>, Host>;

fn try_start(hardware: Hardware) -> Result<Driver, Ended> {
    let model = Model::new(SHAPE, hardware, 0);
    let host = Host::new(model.inside());
    Input::start(model, host)
}

/// A driver whose device was described.
fn started(hardware: Hardware) -> Driver {
    let mut driver = try_start(hardware).unwrap();
    driver.turn().unwrap();
    assert_eq!(driver.server.calls, [Called::Describe]);
    driver.server.calls.clear();
    driver
}

/// These groups happen on the device, all at once.
fn happen(driver: &Driver, groups: impl IntoIterator<Item = Vec<Octets>>) {
    driver.device.back(|b| b.groups.extend(groups));
    driver.device.work();
}

/// Turns and waits this often.
fn turns(driver: &mut Driver, n: usize) {
    for _ in 0..n {
        driver.turn().unwrap();
        driver.wait();
    }
}

/// Whether the press of this key is in the memory that the device writes.
fn is_in_memory(driver: &Driver, k: usize) -> bool {
    let memory = driver.device.memory();
    memory.chunks(8).any(|octets| octets == key(k, true)[0])
}

/// Nothing that was typed is left.
#[track_caller]
fn clean(driver: &Driver) {
    assert_eq!(driver.device.memory()[..512], [0; 512]);
    assert!(driver.is_clean());
}

fn press(k: usize) -> [(u16, bool); 2] {
    [(KEYS[k].1, true), (KEYS[k].1, false)]
}

#[test]
fn a_keyboard() {
    let mut driver = started(Hardware::keyboard());
    let what = *driver.what();
    assert!(what.keyboard && !what.pointer && what.area.is_none());
    assert_eq!(what.lights, Lights(7));
    assert_eq!(driver.server.news, [News::Taken]);
    for k in [A, B, C] {
        happen(&driver, [key(k, true)]);
        driver.turn().unwrap();
        clean(&driver);
        happen(&driver, [key(k, false)]);
        driver.turn().unwrap();
        clean(&driver);
    }
    assert_eq!(driver.server.keys, [press(A), press(B), press(C)].concat());
    let calls: Vec<_> = (1..=6).map(|n| Called::Submit(n, 1)).collect();
    assert_eq!(driver.server.calls, calls);
    assert!(driver.device.lines.is_empty());
}

#[test]
fn a_tablet() {
    let mut driver = started(Hardware::tablet());
    let what = *driver.what();
    assert!(what.pointer && !what.keyboard);
    assert_eq!(what.area, Some([(0, 0x7fff); 2]));
    let place = vec![
        event(kind::ABS, 0, 0x7fff),
        event(kind::ABS, 1, 0),
        event(kind::KEY, LEFT, 1),
        SYN,
    ];
    let wheel = vec![event(kind::REL, WHEEL, -1), SYN];
    happen(&driver, [place, wheel]);
    driver.turn().unwrap();
    clean(&driver);
    let [
        Output::Moved { x: 999, y: 0 },
        Output::Button {
            number: 1,
            down: true,
            ..
        },
        Output::Wheel { steps: -1 },
    ] = driver.server.other[..]
    else {
        panic!("{:?}", driver.server.other);
    };
}

#[test]
fn what_is_no_device_for_it() {
    let mut empty = Hardware::tablet();
    empty.answers[3].1 = range(5, 5);
    let mut cut = Hardware::tablet();
    cut.answers[4].1.truncate(7);
    // A key that means nothing here.
    let odd = Hardware::of(&[((field::EV_BITS, 1), bits(&[0x19f]))]);
    for hardware in [Hardware::default(), empty, cut, odd] {
        let e = try_start(hardware).err();
        assert_eq!(e, Some(Ended::Useless));
        assert!(e.unwrap().is_final());
    }
    let mut long = Hardware::keyboard();
    long.size = Some(129);
    let e = try_start(long).err().unwrap();
    assert!(matches!(e, Ended::Fault(_)), "{e:?}");
}

/// More happened than there are buffers. All that the device took arrives,
/// in full batches, and then the loss.
#[test]
fn a_flood() {
    let mut driver = started(Hardware::both());
    let groups = (0..40).map(|n| vec![event(kind::REL, WHEEL, n), SYN]);
    happen(&driver, groups);
    assert_eq!(driver.device.back(|b| b.dropped), 8);
    driver.turn().unwrap();
    clean(&driver);
    let calls = [
        Called::Submit(1, BATCH),
        Called::Lost(2, Reason::NO_BUFFERS.0),
    ];
    assert_eq!(driver.server.calls, calls);
}

/// A group goes whole or not at all, also at the end of a batch.
#[test]
fn groups_stay_whole() {
    let mut driver = started(Hardware::both());
    let groups = (0..12).map(|n| {
        let mut group = vec![event(kind::REL, 0, 1); 2];
        group.extend([event(kind::REL, WHEEL, n), SYN]);
        group
    });
    happen(&driver, groups);
    driver.turn().unwrap();
    // The poll took 48 buffers: none can be missing.
    let calls = [Called::Submit(1, 30), Called::Submit(2, 6)];
    assert_eq!(driver.server.calls, calls);
}

#[test]
fn what_it_cannot_read() {
    let mut driver = started(Hardware::keyboard());
    let mut long = vec![event(kind::KEY, KEYS[B].0, 1); 16];
    long.push(SYN);
    happen(&driver, [key(A, true), long]);
    driver.turn().unwrap();
    clean(&driver);
    let lost = Called::Lost(2, Reason::UNREADABLE.0);
    assert_eq!(driver.server.calls, [Called::Submit(1, 1), lost]);
    assert_eq!(driver.server.keys, press(A));
    // And an event that isn't whole.
    driver.device.back(|b| b.short = true);
    happen(&driver, [key(C, true)]);
    driver.device.back(|b| b.short = false);
    happen(&driver, [vec![SYN], key(C, true)]);
    turns(&mut driver, 2);
    let lost = Called::Lost(3, Reason::UNREADABLE.0);
    assert_eq!(driver.server.calls[2], lost);
}

#[test]
fn a_reset() {
    let mut driver = started(Hardware::keyboard());
    happen(&driver, [key(A, true)]);
    driver.turn().unwrap();
    driver.device.back(|b| b.breaks = 1);
    driver.device.work();
    turns(&mut driver, 2);
    let lost = Called::Lost(2, Reason::RESET.0);
    assert_eq!(driver.server.calls[..2], [Called::Submit(1, 1), lost]);
    assert!(driver.server.down.is_empty());
    assert_eq!(driver.device.lines.len(), 1);
    happen(&driver, [key(B, true), key(B, false)]);
    driver.turn().unwrap();
    assert_eq!(driver.server.keys, [press(A), press(B)].concat());
}

#[test]
fn one_reset_after_the_other() {
    let mut driver = started(Hardware::keyboard());
    driver.device.back(|b| b.breaks = u32::MAX);
    let mut ended = None;
    for _ in 0..100 {
        // A key is typed just as the queue breaks.
        happen(&driver, [key(A, true)]);
        assert!(is_in_memory(&driver, A));
        if let Err(e) = driver.turn() {
            ended = Some(e);
            break;
        }
    }
    assert_eq!(ended, Some(Ended::Unsteady));
    // The last one is there to leave it.
    assert_eq!(driver.device.resets, 1 + RESETS + 1);
    clean(&driver);
}

/// A driver that gives up leaves nothing that was typed, also in a device that
/// can't be reset any more.
#[test]
fn a_reset_that_fails() {
    let mut driver = started(Hardware::keyboard());
    driver.device.ring(|r| r.reset_looks = u32::MAX);
    driver.device.back(|b| b.breaks = 1);
    happen(&driver, [key(A, true)]);
    assert!(is_in_memory(&driver, A));
    assert_eq!(driver.turn(), Err(Ended::Fault(Fault::Reset)));
    clean(&driver);
}

/// A device that asks for a reset gets one, and works again.
#[test]
fn a_device_that_asks_for_a_reset() {
    let mut driver = started(Hardware::keyboard());
    happen(&driver, [key(A, true)]);
    driver.turn().unwrap();
    // Its status (register 0x14) says so at one look: it is acknowledged, has
    // its features and its driver, works, and needs a reset.
    const ASKS: [u8; 8] = [5 | 1 << 3, 0, 0x14, 0, 0x4f, 0, 0, 0];
    driver.device.ring(|r| r.next_step(&ASKS));
    turns(&mut driver, 2);
    assert_eq!(driver.device.resets, 2);
    assert_eq!(driver.device.lines.len(), 1);
    let lost = Called::Lost(2, Reason::RESET.0);
    assert_eq!(driver.server.calls[..2], [Called::Submit(1, 1), lost]);
    assert!(driver.server.down.is_empty());
    happen(&driver, [key(B, true), key(B, false)]);
    driver.turn().unwrap();
    assert_eq!(driver.server.keys, [press(A), press(B)].concat());
    clean(&driver);
}

/// With fewer buffers than [`Room`](aspis_input::room::Room) counts on, a loss
/// couldn't be noticed.
#[test]
fn a_queue_that_is_too_small() {
    for (size, fits) in [(32, false), (64, true)] {
        let model = Model::new(SHAPE, Hardware::keyboard(), 0);
        model.ring(|r| r.queue_size = size);
        let host = Host::new(model.inside());
        let e = Input::start(model, host).err();
        assert_eq!(e, (!fits).then_some(Ended::Small), "{size}");
        assert!(e.is_none_or(Ended::is_final));
    }
}

/// A group whose end doesn't come is told as lost, soon, and is never kept for
/// a later server.
#[test]
fn a_group_without_an_end() {
    let half = || vec![key(A, true)[0]];
    let is_lost = |c: &Called| matches!(c, Called::Lost(_, r) if *r == Reason::UNREADABLE.0);

    // The end comes in time: the group counts.
    let mut driver = started(Hardware::keyboard());
    happen(&driver, [half()]);
    driver.turn().unwrap();
    assert!(!driver.is_clean());
    happen(&driver, [vec![SYN]]);
    driver.turn().unwrap();
    assert_eq!(driver.server.keys, [(KEYS[A].1, true)]);
    clean(&driver);

    // It doesn't.
    let mut driver = started(Hardware::keyboard());
    happen(&driver, [half()]);
    let begin = driver.device.now();
    while driver.device.now() < begin + OPEN_MS {
        driver.turn().unwrap();
        driver.wait();
    }
    driver.turn().unwrap();
    clean(&driver);
    let lost = |driver: &Driver| driver.server.calls.iter().filter(|c| is_lost(c)).count();
    assert_eq!(lost(&driver), 1);
    // It isn't told again and again, and what comes of it later is no group.
    turns(&mut driver, 20);
    assert_eq!(lost(&driver), 1);
    happen(&driver, [vec![key(B, true)[0], SYN], key(C, true)]);
    driver.turn().unwrap();
    assert_eq!(driver.server.keys, []);
    turns(&mut driver, 2);
    assert_eq!(lost(&driver), 2);
    happen(&driver, [key(CAPS, true)]);
    driver.turn().unwrap();
    assert_eq!(driver.server.keys, [(KEYS[CAPS].1, true)]);

    // The server goes meanwhile: nothing of the group is kept for the next.
    let mut driver = started(Hardware::keyboard());
    driver.server.moods = [Mood::TooFast(10), Mood::Over(true)].into();
    happen(&driver, [key(B, true), half()]);
    driver.turn().unwrap();
    driver.wait();
    assert!(!driver.is_clean());
    driver.turn().unwrap();
    clean(&driver);
    turns(&mut driver, 5);
    assert_eq!(driver.server.calls[0], Called::Describe);
    typed_for_nobody(driver);

    // Or it begins while there is none.
    let mut driver = try_start(Hardware::keyboard()).unwrap();
    driver.server.connecting = vec![half()];
    driver.turn().unwrap();
    clean(&driver);
    assert_eq!(driver.server.calls, [Called::Describe]);
    typed_for_nobody(driver);
}

/// The end of a group that began when nobody served brings no key, and the
/// next group does.
fn typed_for_nobody(mut driver: Driver) {
    happen(&driver, [vec![SYN]]);
    turns(&mut driver, 2);
    assert_eq!(driver.server.keys, []);
    happen(&driver, [key(CAPS, true)]);
    driver.turn().unwrap();
    assert_eq!(driver.server.keys, [(KEYS[CAPS].1, true)]);
    clean(&driver);
}

/// With calm between them, there may be any number, and few lines of them.
#[test]
fn resets_with_calm_between() {
    let mut driver = started(Hardware::keyboard());
    for _ in 0..2 * LINES {
        driver.device.back(|b| b.breaks = 1);
        driver.device.work();
        driver.turn().unwrap();
        driver.device.pass(60_000);
    }
    assert_eq!(driver.device.lines.len(), LINES as usize);
}

#[test]
fn another_device_after_a_reset() {
    let mut driver = started(Hardware::keyboard());
    driver.device.back(|b| {
        b.breaks = 1;
        b.answers = Hardware::tablet().answers;
    });
    driver.device.work();
    assert_eq!(driver.turn(), Err(Ended::Changed));
}

/// Whichever call the server refuses for a while, all arrives.
#[test]
fn too_fast_at_any_call() {
    for at in 0..6 {
        let mut driver = started(Hardware::keyboard());
        for n in 0..6 {
            if n == at {
                driver.server.moods = [Mood::TooFast(20), Mood::TooFast(0)].into();
            }
            let k = [A, B, C][n / 2];
            happen(&driver, [key(k, n % 2 == 0)]);
            driver.turn().unwrap();
            // The device is served meanwhile, and the driver waits.
            assert_eq!(driver.device.back(|b| b.free.len()), 64);
            assert!(driver.server.moods.len() < 2);
        }
        turns(&mut driver, 5);
        let all = [press(A), press(B), press(C)].concat();
        assert_eq!(driver.server.keys, all, "{at}");
        clean(&driver);
    }
}

/// The server refuses for good: it gets few calls, whatever it says, and what
/// waited isn't kept.
#[test]
fn too_fast_for_good() {
    for ms in [0, u32::MAX] {
        let mut driver = started(Hardware::keyboard());
        driver.server.moods = vec![Mood::TooFast(ms); 1000].into();
        happen(&driver, [key(A, true)]);
        let begin = driver.device.now();
        while driver.device.now() < begin + HELD_MS + 2 * PATIENCE_MS {
            driver.turn().unwrap();
            driver.wait();
        }
        let calls = 1000 - driver.server.moods.len();
        assert!(calls <= 30, "{calls}");
        clean(&driver);
        driver.server.moods.clear();
        turns(&mut driver, 3);
        let lost = Called::Lost(2, Reason::TOO_FAST.0);
        assert_eq!(driver.server.calls[0], lost);
        assert!(driver.server.keys.is_empty());
    }
}

/// What waits behind a call that the server put off doesn't wait anew once that
/// is over: it is thrown away as old as it is.
#[test]
fn too_fast_one_after_the_other() {
    let mut driver = started(Hardware::keyboard());
    let begin = driver.device.now();
    let until = |driver: &mut Driver, ms| {
        while driver.device.now() < begin + ms {
            driver.turn().unwrap();
            driver.wait();
        }
    };
    driver.server.moods = vec![Mood::TooFast(100); 1000].into();
    happen(&driver, [key(A, true)]);
    driver.turn().unwrap();
    happen(&driver, [key(B, true)]);
    until(&mut driver, HELD_MS - 1_000);
    assert!(!driver.is_clean());
    // It takes A, and refuses what comes after it.
    driver.server.moods = vec![Mood::TooFast(100); 1000].into();
    driver.server.moods.push_front(Mood::Takes);
    until(&mut driver, HELD_MS + 200);
    assert_eq!(driver.server.keys, [(KEYS[A].1, true)]);
    clean(&driver);
    driver.server.moods.clear();
    turns(&mut driver, 5);
    let calls = [Called::Submit(1, 1), Called::Lost(3, Reason::TOO_FAST.0)];
    assert_eq!(driver.server.calls[..2], calls);
    let b = KEYS[B].1;
    assert!(driver.server.keys.iter().all(|(k, _)| *k != b));
}

/// The same, if the turn that would hand it in comes late.
#[test]
fn a_turn_that_comes_late() {
    let mut driver = started(Hardware::keyboard());
    driver.server.moods = [Mood::TooFast(100)].into();
    happen(&driver, [key(A, true)]);
    driver.turn().unwrap();
    driver.device.pass(HELD_MS);
    driver.turn().unwrap();
    assert_eq!(driver.server.calls, [Called::Lost(2, Reason::TOO_FAST.0)]);
    assert!(driver.server.keys.is_empty());
    clean(&driver);
}

/// More came than fits while the server refused.
#[test]
fn a_flood_while_it_is_too_fast() {
    let mut driver = started(Hardware::both());
    driver.server.moods = [Mood::TooFast(500)].into();
    for n in 0..100 {
        happen(&driver, [vec![event(kind::REL, WHEEL, n), SYN]]);
        driver.turn().unwrap();
        driver.device.pass(1);
    }
    driver.device.pass(500);
    driver.turn().unwrap();
    let calls = [
        Called::Submit(1, 1),
        Called::Submit(2, BATCH),
        Called::Lost(3, Reason::TOO_FAST.0),
    ];
    assert_eq!(driver.server.calls, calls);
}

/// An answer doesn't come in time, whether the server took the call or not:
/// the same call again, which counts once.
#[test]
fn late_answers() {
    for took in [false, true] {
        let mut driver = started(Hardware::keyboard());
        driver.server.moods = [Mood::Late(took)].into();
        driver.server.meanwhile = [key(A, false)].into();
        happen(&driver, [key(A, true)]);
        turns(&mut driver, 3);
        assert_eq!(driver.server.keys, press(A));
        clean(&driver);

        // It took the call, or not, and then refuses for as long as the
        // driver holds the events. What it was told counts anyway.
        driver.server.calls.clear();
        driver.server.moods = [Mood::Late(took)].into();
        driver.server.moods.extend([Mood::TooFast(1000); 9]);
        driver.server.meanwhile = [key(B, false)].into();
        happen(&driver, [key(B, true)]);
        turns(&mut driver, 40);
        assert!(driver.server.down.is_empty(), "{took}");
        let lost = |c: &Called| matches!(c, Called::Lost(_, reason) if *reason == 3);
        assert!(driver.server.calls.iter().any(lost));
    }
}

/// The server goes at any call, with the session or as a whole. No key stays
/// down, what was typed without it never comes, and the next key does.
#[test]
fn it_goes_at_any_call() {
    for at in 0..6 {
        for mood in [Mood::Over(false), Mood::Over(true), Mood::Odd] {
            let mut driver = started(Hardware::keyboard());
            for n in 0..6 {
                if n == at {
                    driver.server.moods = [mood].into();
                    driver.server.up = false;
                }
                let k = [A, B, C][n / 2];
                happen(&driver, [key(k, n % 2 == 0)]);
                turns(&mut driver, 1);
                clean(&driver);
            }
            turns(&mut driver, 10);
            assert!(driver.server.down.is_empty());
            driver.server.keys.clear();
            driver.server.calls.clear();
            driver.server.up = true;
            for _ in 0..5 {
                turns(&mut driver, 1);
            }
            assert!(driver.server.keys.is_empty());
            assert_eq!(driver.server.calls[0], Called::Describe);
            happen(&driver, [key(CAPS, true), key(CAPS, false)]);
            driver.turn().unwrap();
            assert_eq!(driver.server.keys, press(CAPS));
        }
    }
}

/// What is typed before the server knows the device never comes.
#[test]
fn typed_while_it_connects() {
    let mut driver = try_start(Hardware::keyboard()).unwrap();
    driver.server.connecting = vec![key(A, true); 40];
    happen(&driver, [key(B, true)]);
    driver.turn().unwrap();
    clean(&driver);
    turns(&mut driver, 3);
    assert_eq!(driver.server.calls[0], Called::Describe);
    assert!(driver.server.keys.is_empty());
}

/// A server that refuses the device isn't asked all the time, and one that
/// goes again and again gets few lines.
#[test]
fn a_server_that_is_no_good() {
    let mut driver = started(Hardware::keyboard());
    driver.server.moods = vec![Mood::Odd; 10_000].into();
    turns(&mut driver, 2_000);
    let asked = 10_000 - driver.server.moods.len();
    assert!(asked <= 1_000, "{asked}");
    assert!(driver.server.news.len() <= LINES as usize);

    let mut driver = started(Hardware::keyboard());
    for _ in 0..2 * LINES {
        driver.server.moods.push_back(Mood::Odd);
        turns(&mut driver, 10);
    }
    assert_eq!(driver.server.news.len(), LINES as usize);
    assert_eq!(driver.server.news.last(), Some(&News::NoMore));
}

fn led(code: u16, on: bool) -> Octets {
    event(kind::LED, code, on.into())
}

#[test]
fn lights() {
    let mut driver = started(Hardware::keyboard());
    let lit = |driver: &Driver| driver.device.back(|b| std::mem::take(&mut b.lit));
    // Num Lock is on from the start: that is the server's choice.
    let shows = |caps| vec![led(0, true), led(1, caps), led(2, false), SYN];
    assert_eq!(lit(&driver), shows(false));
    happen(&driver, [key(CAPS, true), key(CAPS, false)]);
    driver.turn().unwrap();
    assert_eq!(lit(&driver), shows(true));
    turns(&mut driver, 5);
    assert!(lit(&driver).is_empty());
    // The device keeps the next ones: there are no more then, and keys go on.
    driver.device.back(|b| b.stuck = true);
    for _ in 0..3 {
        happen(&driver, [key(CAPS, true), key(CAPS, false)]);
        turns(&mut driver, 3);
    }
    assert_eq!(lit(&driver), shows(false));
    assert_eq!(driver.server.keys, press(CAPS).repeat(4));
    // After a reset they are what the server wants last.
    driver.device.back(|b| {
        b.stuck = false;
        b.breaks = 1;
    });
    driver.device.work();
    turns(&mut driver, 3);
    assert_eq!(lit(&driver), shows(false));
}

/// The device may say of a light that it wrote nothing, or as much as it read,
/// and nothing else.
#[test]
fn what_a_device_says_of_a_light() {
    for (counted, resets) in [(0, 0), (8, 0), (9, 1)] {
        let mut hardware = Hardware::keyboard();
        hardware.counted = counted;
        let mut driver = started(hardware);
        happen(&driver, [key(CAPS, true)]);
        turns(&mut driver, 5);
        let lost = |c: &&Called| matches!(c, Called::Lost(..));
        let lost = driver.server.calls.iter().filter(lost).count();
        assert_eq!(lost.min(1), resets, "{counted}");
    }
}

/// It gets no light that it doesn't have.
#[test]
fn no_lights() {
    let mut hardware = Hardware::keyboard();
    hardware.answers.truncate(1);
    let mut driver = started(hardware);
    happen(&driver, [key(CAPS, true), key(CAPS, false)]);
    turns(&mut driver, 5);
    assert!(driver.device.back(|b| b.lit.is_empty()));
}

/// The driver notices within a second or so that the server is gone, and gets
/// changes of the lights that another keyboard made.
#[test]
fn it_asks_now_and_then() {
    let mut driver = started(Hardware::keyboard());
    let begin = driver.device.now();
    while driver.device.now() < begin + 10 * CALM_MS {
        driver.turn().unwrap();
        driver.wait();
    }
    let calls = &driver.server.calls;
    assert!((9..=10).contains(&calls.len()), "{calls:?}");
    assert!(calls.iter().all(|c| matches!(c, Called::Submit(_, 0))));
}

/// Interrupts for nothing don't keep the core busy.
#[test]
fn interrupts_for_nothing() {
    let mut driver = started(Hardware::keyboard());
    driver.device.wakes = Some(0);
    let begin = driver.device.now();
    turns(&mut driver, 2_000);
    assert!(driver.device.now() >= begin + 1_990);
}

/// A device that floods or breaks, with a server that does all it can.
#[test]
fn seeded_runs() {
    each(2_000, |rng| {
        let mut driver = try_start(Hardware::both()).unwrap();
        let mut hands = BTreeSet::new();
        let mut number = 0;
        let steps = 20 + rng.below(60);
        for _ in 0..steps {
            for _ in 0..rng.below(4) {
                let mood = match rng.below(12) {
                    0 | 1 => Mood::TooFast([0, 1, 40, 5_000][rng.below(4) as usize]),
                    2 => Mood::Late(true),
                    3 => Mood::Late(false),
                    4 => Mood::Over(true),
                    5 => Mood::Over(false),
                    6 => Mood::Odd,
                    _ => break,
                };
                driver.server.moods.push_back(mood);
            }
            driver.server.up = !rng.once_in(8);
            let many = match rng.below(10) {
                0 => 60,
                1..4 => 12,
                _ => 3,
            };
            // What no call was there for happens now, in its order.
            let mut groups: Vec<_> = driver.server.meanwhile.drain(..).collect();
            happen(&driver, groups.drain(..));
            let all_free = driver.device.back(|b| b.free.len()) == BUFFERS;
            if all_free && rng.once_in(20) {
                // One that is too long to be read, with a number that will be
                // missing.
                number += 1;
                let mut long = vec![event(kind::REL, WHEEL, number); GROUP];
                long.push(SYN);
                happen(&driver, [long]);
            }
            if rng.once_in(15) {
                // One that lacks its end, until the next one's comes or the
                // driver gives it up.
                number += 1;
                happen(&driver, [vec![event(kind::REL, WHEEL, number)]]);
            }
            for _ in 0..rng.below(many) {
                let k = rng.below(3) as usize;
                let down = !hands.remove(&k) && hands.insert(k);
                number += 1;
                let mut group = key(k, down);
                group.insert(1, event(kind::REL, WHEEL, number));
                if rng.once_in(30) {
                    let odd = event(rng.below(6) as u16, rng.next() as u16, rng.next() as i32);
                    // Not one that changes a key, or a number.
                    let odd = [odd[0] & 4, 0, odd[2], odd[3], 1, 0, 0, 0];
                    if odd[0] == 4 {
                        // The longest group that a driver can count on: a
                        // drop of a longer one can go unnoticed.
                        let more = rng.below(GROUP as u64 - 2) as usize;
                        group.splice(0..0, vec![odd; more]);
                    }
                }
                groups.push(group);
            }
            if rng.once_in(3) {
                driver.server.meanwhile.extend(groups);
            } else {
                happen(&driver, groups);
            }
            if rng.once_in(40) {
                driver.device.back(|b| b.breaks = 1);
                driver.device.work();
            }
            match driver.turn() {
                Ok(()) => {}
                // It would start again, with a new session.
                Err(Ended::Unsteady) => return,
                Err(e) => panic!("{e:?}"),
            }
            if rng.once_in(2) {
                driver.wait();
            }
        }
        // All is quiet, for long enough, and no group lacks its end.
        happen(&driver, [vec![SYN]]);
        driver.server.moods.clear();
        driver.server.up = true;
        let mut tries = 0;
        while tries < 60 {
            driver.turn().unwrap();
            driver.wait();
            tries += 1;
        }
        clean(&driver);
        let held: BTreeSet<_> = hands.iter().map(|k| KEYS[*k].1).collect();
        assert!(driver.server.down.is_subset(&held), "a key stays down");
        // And the next key arrives, with nothing missing before it that
        // nobody heard of.
        driver.server.keys.clear();
        let mut next = key(CAPS, true);
        next.insert(1, event(kind::REL, WHEEL, number + 1));
        happen(&driver, [next]);
        driver.turn().unwrap();
        assert_eq!(driver.server.keys, [(KEYS[CAPS].1, true)]);
        assert_eq!(driver.server.group, Some(number + 1));
        assert_eq!(driver.server.owed, None, "missing without a word");
    });
}
