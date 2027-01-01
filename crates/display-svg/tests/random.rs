// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Seeded runs of both halves against a plain model of the rules. The model
//! knows the limits as numbers of its own, keeps each document as a list, and
//! counts rates as a bucket of tokens. Of the crate it uses only the names of
//! the answers, and the test document's operations.
//!
//! Four sessions of two grants open the screen, end and come back. Surfaces are
//! made, resized and closed at random, for the window manager and four
//! clients. Their holders send batches and texts with right and wrong numbers,
//! good and bad ones, small ones and ones past every bound but the count of
//! elements. The two halves run in turns of random lengths, with their
//! messages late or at once.
//!
//! After each step the surfaces are those of the model with its numbers and
//! sizes, and each answer, each document and the sum of the memory are what it
//! says. Whatever is told to be shown is the picture of that change, whole. In
//! the end all rests: nobody waits, and each surface on the screen shows its
//! last change.
//!
//! Of four runs one makes surfaces until there are too many, and one fills the
//! memory.
//!
//! The studio always shows clients here, whatever the desk says. Who sees what
//! and when, and who gets the keys, is `whole.rs`' to test. Whole frames come to
//! the screen at once or some turns later.
//!
//! 2,000 seeds per change, `KSCHED_RUNS_SCALE` times as many nightly, as for the
//! other seeded host tests.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use aspis_display_svg::{
    Bound, Desk, Document, Font, Kind, Limit, NotDone, Owner, PIXEL, Problem, Refusal, Size,
    Studio, ToDesk, ToStudio, TooMany, Turn, Unchanged, Whose, Width,
    testing::{Drawn, Element, Flat, Op, What, batch},
};
use common::{PATIENCE, Pictures, Reader, Rng, rect, shows, text};

const STEPS: u32 = 300;

fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    2_000u64.saturating_mul(scale)
}

type List = Vec<(u32, Element)>;

/// Tokens, in billionths of one.
struct Bucket {
    tokens: u128,
    at: u64,
    per_second: u128,
    burst: u128,
}

const ONE: u128 = 1_000_000_000;

impl Bucket {
    fn new(per_second: u128, burst: u128) -> Bucket {
        Bucket {
            tokens: burst * ONE,
            at: 0,
            per_second,
            burst,
        }
    }

    /// How long until there are `n`.
    fn wait(&mut self, now: u64, n: u128) -> u64 {
        let more = u128::from(now - self.at) * self.per_second;
        self.at = now;
        self.tokens = (self.tokens + more).min(self.burst * ONE);
        let missing = (n * ONE).saturating_sub(self.tokens);
        missing.div_ceil(self.per_second) as u64
    }

    fn take(&mut self, n: u128) {
        self.tokens -= n * ONE;
    }
}

struct Pending {
    number: u64,
    ops: Vec<Op>,
    junk: bool,
}

/// A surface as its holder has it.
struct Held {
    client: u32,
    kind: Kind,
    size: Size,
    change: u64,
    changed: Option<Result<(), Unchanged>>,
    sent: Option<Pending>,
    measure: u64,
    measured: Option<Width>,
    /// The width that the question that waits must get.
    asked: Option<Width>,
    shown: u64,
    changes: Bucket,
    octets: Bucket,
    measures: Bucket,
}

/// A document as the studio has it.
struct Doc {
    client: u32,
    kind: Kind,
    size: Size,
    list: List,
    pending: Option<Pending>,
    /// What it was after each change that was done, from the empty one.
    versions: BTreeMap<u64, List>,
}

fn pixels(size: Size) -> u64 {
    u64::from(size.width) * u64::from(size.height)
}

fn price(list: &List) -> u64 {
    let of = |e: &Element| match e.what {
        What::Text(n) => 128 + u64::from(n),
        _ => 128,
    };
    512 + list.iter().map(|(_, e)| of(e)).sum::<u64>()
}

#[derive(Default)]
struct Model {
    manager: Option<(u64, u64, u8)>,
    held: BTreeMap<u64, Held>,
    ending: BTreeSet<u64>,
    /// Those that ended by themselves, which the window manager hasn't read.
    unread: BTreeSet<u64>,
    docs: BTreeMap<u64, Doc>,
    last: u64,
    /// The newest session that ever had the screen.
    newest: u64,
    /// Those that are windows, of all that there ever were.
    windows: BTreeSet<u64>,
}

impl Model {
    /// The pixels of all windows but this one.
    fn pixels(&self, without: Option<u64>) -> u64 {
        let all = self.held.iter();
        let windows = all.filter(|(s, h)| h.kind == Kind::Window && Some(**s) != without);
        windows.map(|(_, h)| pixels(h.size)).sum()
    }

    /// Whether there may be so many pixels more.
    fn fits(&self, kind: Kind, size: Size, whose: Option<u64>) -> Result<(), NotDone> {
        let (sum, most) = match kind {
            Kind::Window => (self.pixels(whose), 6_291_456),
            Kind::Pad => (0, 786_432),
            _ => return Ok(()),
        };
        if sum + pixels(size) > most {
            let most = most as u32;
            return Err(NotDone::OverLimit(TooMany::Pixels { most }));
        }
        Ok(())
    }

    /// What a batch must be answered with, and the document after it.
    fn judge(&self, surface: u64, p: &Pending) -> Result<List, Unchanged> {
        let doc = &self.docs[&surface];
        let mut list = doc.list.clone();
        let mut at = 0;
        for op in &p.ops {
            let bad = |problem| Unchanged::Bad { problem, at };
            let find = |list: &List, h: u32| list.iter().position(|(x, _)| *x == h);
            at += match op {
                Op::Create(h, e) => {
                    if find(&list, *h).is_some() {
                        return Err(bad(Problem::ElementExists));
                    }
                    if matches!(e.what, What::Surface(_)) && doc.kind != Kind::Root {
                        return Err(bad(Problem::NotAllowed));
                    }
                    list.push((*h, *e));
                    33
                }
                Op::Remove(h) => {
                    list.remove(find(&list, *h).ok_or(bad(Problem::NoSuchElement))?);
                    5
                }
                Op::Move(h, x, y) => {
                    let i = find(&list, *h).ok_or(bad(Problem::NoSuchElement))?;
                    (list[i].1.x, list[i].1.y) = (*x, *y);
                    13
                }
            };
        }
        if p.junk {
            let problem = Problem::Malformed;
            return Err(Unchanged::Bad { problem, at });
        }
        let all = price(&list);
        let letters = all - 512 - 128 * list.len() as u64;
        let work = 1 + list.iter().map(|(_, e)| u64::from(e.cost)).sum::<u64>();
        let of = |b, maximum| {
            let limit = Limit::Document(b);
            Err(Unchanged::Over { limit, maximum })
        };
        if letters > 1_048_576 {
            return of(Bound::Text, 1_048_576);
        }
        if work > 1_000_000 {
            return of(Bound::Work, 1_000_000);
        }
        let others = || self.docs.iter().filter(|(s, _)| **s != surface);
        let mine = others().filter(|(_, d)| d.client == doc.client);
        let mine = mine.map(|(_, d)| price(&d.list)).sum::<u64>() + all;
        let most = if doc.client == 0 {
            4_194_304
        } else {
            2_097_152
        };
        if mine > most {
            return Err(Unchanged::Over {
                limit: Limit::ClientMemory,
                maximum: most,
            });
        }
        let beyond = |n: u64| n.saturating_sub(32_768);
        let shared = others().filter(|(_, d)| d.client != 0);
        let shared = shared.map(|(_, d)| beyond(price(&d.list))).sum::<u64>() + beyond(all);
        // 4 MiB without 31 times 32 KiB.
        if doc.client != 0 && shared > 3_178_496 {
            return Err(Unchanged::Over {
                limit: Limit::SharedMemory,
                maximum: 3_178_496,
            });
        }
        Ok(list)
    }

    fn end(&mut self, surface: u64) {
        if self.held.remove(&surface).is_some() {
            self.ending.insert(surface);
        }
    }

    fn end_all(&mut self) {
        self.manager = None;
        self.unread.clear();
        self.ending
            .extend(std::mem::take(&mut self.held).into_keys());
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mood {
    Mixed,
    /// Many surfaces, and few ends.
    Crowd,
    /// Large texts, and few ends.
    Greed,
}

struct Run {
    rng: Rng,
    mood: Mood,
    desk: Desk<u8>,
    /// The window manager.
    reader: Option<Reader>,
    studio: Studio<Flat>,
    pictures: Pictures,
    /// What each surface showed when the frame that is on the screen was done,
    /// and when the one was that the program still has.
    glass: BTreeMap<u64, Option<Drawn>>,
    whole: Option<BTreeMap<u64, Option<Drawn>>>,
    model: Model,
    now: u64,
    /// The sessions, by badge.
    sessions: BTreeMap<u64, (u64, u8)>,
    newest: u64,
    /// How often each answer came.
    seen: BTreeMap<String, u64>,
}

impl Run {
    fn new(seed: u64) -> Run {
        Run {
            rng: Rng::new(seed),
            mood: match seed % 4 {
                1 => Mood::Crowd,
                2 => Mood::Greed,
                _ => Mood::Mixed,
            },
            desk: Desk::new(),
            reader: None,
            studio: {
                let mut studio = Studio::new();
                let (epoch, clients) = (1, true);
                let show = ToStudio::Show { epoch, clients };
                studio.take(show, &mut Pictures::default());
                studio
            },
            pictures: Pictures::default(),
            glass: BTreeMap::new(),
            whole: None,
            model: Model::default(),
            now: 0,
            sessions: BTreeMap::new(),
            newest: 0,
            seen: BTreeMap::new(),
        }
    }

    fn saw(&mut self, what: impl std::fmt::Debug) {
        let all = format!("{what:?}");
        let name = all.split(['{', ',']).next().unwrap_or("").trim();
        let name = name.trim_matches('"');
        *self.seen.entry(name.into()).or_default() += 1;
    }

    /// All that the desk has to say goes over.
    fn send(&mut self) {
        if self.model.manager.is_some()
            && let Some(reader) = &mut self.reader
        {
            reader.read(&mut self.desk);
        }
        self.model.unread.clear();
        while let Some(s) = self.desk.next_ended() {
            assert!(self.model.ending.contains(&s), "{s} hasn't ended");
        }
        while let Some(m) = self.desk.next_message() {
            if !matches!(m, ToStudio::Show { .. }) {
                self.studio.take(m, &mut self.pictures);
            }
            // At no moment are there more pixels than are counted for.
            let of = self.pictures.of.iter();
            let windows = of.filter(|(s, _)| self.model.windows.contains(s));
            let sum: u64 = windows.filter_map(|(_, p)| p.size.map(pixels)).sum();
            assert!(sum <= 6_291_456, "{sum} pixels");
        }
        let Model { held, docs, .. } = &mut self.model;
        docs.retain(|s, _| held.contains_key(s));
        for (s, h) in held {
            let doc = docs.entry(*s).or_insert_with(|| Doc {
                client: h.client,
                kind: h.kind,
                size: h.size,
                list: vec![],
                pending: None,
                versions: BTreeMap::from([(0, vec![])]),
            });
            doc.size = h.size;
            if let Some(p) = h.sent.take() {
                doc.pending = Some(p);
            }
        }
        let gone = self.hear();
        assert_eq!(gone, self.model.ending.len());
        self.model.ending.clear();
    }

    /// All that the studio has to say goes over. Returns how many surfaces are
    /// gone.
    fn hear(&mut self) -> usize {
        let mut gone = 0;
        while let Some(m) = self.studio.next_message() {
            self.desk.take(m);
            match m {
                ToDesk::Gone { surface } => {
                    assert!(self.model.ending.contains(&surface));
                    assert!(!self.pictures.of.contains_key(&surface));
                    gone += 1;
                }
                ToDesk::Changed {
                    surface,
                    number,
                    answer,
                } => {
                    let doc = self.model.docs.get_mut(&surface).unwrap();
                    let p = doc.pending.take().expect("it was asked");
                    assert_eq!(p.number, number);
                    let judged = self.model.judge(surface, &p);
                    let want = judged.as_ref().map(|_| ()).map_err(|u| *u);
                    assert_eq!(answer, want, "surface {surface}: {:?}", p.ops);
                    let doc = self.model.docs.get_mut(&surface).unwrap();
                    if let Ok(list) = judged {
                        doc.list = list.clone();
                        doc.versions.insert(number, list);
                    }
                    if let Some(h) = self.model.held.get_mut(&surface) {
                        h.changed = Some(want);
                    }
                    match want {
                        Ok(()) => self.saw("Done"),
                        Err(Unchanged::Over { limit, .. }) => self.saw(limit),
                        Err(Unchanged::Bad { problem, .. }) => self.saw(problem),
                    }
                }
                ToDesk::Measured { surface, width, .. } => {
                    if let Some(h) = self.model.held.get_mut(&surface) {
                        assert_eq!(Some(width), h.asked.take());
                        h.measured = Some(width);
                    }
                }
                ToDesk::Shown { surface, change } => {
                    let doc = &self.model.docs[&surface];
                    let drawn = self.glass[&surface].as_ref().unwrap();
                    assert_eq!(drawn.elements, doc.versions[&change]);
                    if let Some(h) = self.model.held.get_mut(&surface) {
                        assert!(change > h.shown);
                        h.shown = change;
                    }
                }
                ToDesk::Overrun { .. } => self.saw("Overrun"),
                ToDesk::Hit { .. } | ToDesk::Placed { .. } | ToDesk::PadShown { .. } => {}
                ToDesk::Fonts { .. } => unreachable!("the document has no fonts"),
            }
        }
        gone
    }

    fn turn(&mut self) -> Turn {
        if self.rng.one_in(3) {
            self.present();
        }
        let turn = self.studio.turn(&mut self.pictures);
        if matches!(turn, Turn::Frame { .. }) {
            assert!(self.whole.is_none(), "the one before isn't on the screen");
            self.whole = Some(self.pictures.at_front.clone());
        }
        self.hear();
        turn
    }

    /// The program puts the frame that it has on the screen.
    fn present(&mut self) -> bool {
        let Some(whole) = self.whole.take() else {
            return false;
        };
        self.glass = whole;
        self.studio.presented();
        self.hear();
        true
    }

    fn some_surface(&mut self) -> u64 {
        if self.rng.one_in(30) {
            return self.rng.below(self.model.last + 1);
        }
        let all: Vec<_> = self.model.held.keys().copied().collect();
        self.rng.of(&all).unwrap_or(0)
    }

    fn side(&mut self) -> u32 {
        let odd = [0, 4096, 4097, u32::MAX];
        if self.rng.one_in(40) {
            self.rng.of(&odd).unwrap()
        } else if self.mood == Mood::Crowd {
            1 + self.rng.below(400) as u32
        } else {
            1 + self.rng.below(800) as u32
        }
    }

    /// The window manager's badge, or now and then another.
    fn badge(&mut self) -> u64 {
        match self.model.manager {
            Some((badge, ..)) if !self.rng.one_in(20) => badge,
            _ => self.rng.below(4),
        }
    }

    fn manages(&self, badge: u64) -> Result<(), NotDone> {
        match self.model.manager {
            Some((b, ..)) if b == badge => Ok(()),
            _ => Err(NotDone::NotTheWindowManager),
        }
    }

    fn open(&mut self) {
        let badge = self.rng.below(4);
        let newest = &mut self.newest;
        let (session, grant) = *self.sessions.entry(badge).or_insert_with(|| {
            *newest += 1;
            (*newest, (badge % 2) as u8)
        });
        let got = self.desk.open(Owner {
            badge,
            session,
            grant,
        });
        let m = &mut self.model;
        let want = match m.manager {
            Some((b, ..)) if b == badge => Ok(()),
            _ if session < m.newest => Err(NotDone::NotTheWindowManager),
            Some((_, s, g)) if g == grant && session > s => {
                m.end_all();
                Ok(())
            }
            Some(_) => Err(NotDone::NotTheWindowManager),
            None => Ok(()),
        };
        if want.is_ok() {
            m.manager = Some((badge, session, grant));
            m.newest = session;
        }
        assert_eq!(got, want);
        if want.is_ok() {
            self.reader = Reader::open(&mut self.desk, Whose::Manager(badge), None);
        }
    }

    /// One session ends, or somebody gives a surface up.
    fn settle(&mut self) {
        let dead = self.rng.one_in(6).then(|| self.rng.below(4));
        let dropped = self.some_surface();
        if let Some(badge) = dead {
            self.sessions.remove(&badge);
        }
        self.desk.settle(|b| Some(b) != dead, |s| s != dropped);
        if self.model.manager.is_some_and(|(b, ..)| Some(b) == dead) {
            self.model.end_all();
        }
        if self.model.held.contains_key(&dropped) && self.model.manager.is_some() {
            self.model.unread.insert(dropped);
        }
        self.model.end(dropped);
    }

    fn create(&mut self) {
        let badge = self.badge();
        let kinds = [Kind::Root, Kind::Pad, Kind::Window, Kind::Window];
        let kind = match self.rng.below(50) {
            0 => None,
            1 => Some(Kind::Console),
            n => Some(kinds[n as usize % 4]),
        };
        let rare = matches!(kind, Some(Kind::Root | Kind::Pad));
        let client = if rare && !self.rng.one_in(20) {
            0
        } else {
            self.rng.below(5) as u32
        };
        let size = Size {
            width: self.side(),
            height: self.side(),
        };
        let m = &self.model;
        let same = m.held.values().any(|h| Some(h.kind) == kind);
        let want = self.manages(badge).and_then(|()| {
            let known = matches!(kind, Some(Kind::Window)) || (rare && client == 0);
            if !known {
                Err(NotDone::NoSuchKindHere)
            } else if ![size.width, size.height]
                .iter()
                .all(|s| (1..=4096).contains(s))
            {
                Err(NotDone::OverLimit(TooMany::Side))
            } else if rare && same {
                Err(NotDone::OverLimit(TooMany::OfThisKind))
            } else if let Err(e) = m.fits(kind.unwrap(), size, None) {
                Err(e)
            } else if m.held.len() >= 31 {
                Err(NotDone::OverLimit(TooMany::Surfaces))
            } else if m.held.len() + m.ending.len() >= 31 {
                Err(NotDone::Later)
            } else {
                Ok(m.last + 1)
            }
        });
        assert_eq!(self.desk.create(badge, client, kind, size), want);
        match want {
            Ok(surface) => {
                self.saw("Made");
                self.model.last = surface;
                if kind == Some(Kind::Window) {
                    self.model.windows.insert(surface);
                }
                let held = Held {
                    client,
                    kind: kind.unwrap(),
                    size,
                    change: 0,
                    changed: None,
                    sent: None,
                    measure: 0,
                    measured: None,
                    asked: None,
                    shown: 0,
                    changes: Bucket::new(125, 32),
                    octets: Bucket::new(1_000_000, 131_072),
                    measures: Bucket::new(250, 64),
                };
                self.model.held.insert(surface, held);
                if self.rng.one_in(50) {
                    self.desk.unmade(surface);
                    self.model.end(surface);
                }
            }
            Err(e) => self.saw(e),
        }
    }

    fn close(&mut self) {
        let (badge, surface) = (self.badge(), self.some_surface());
        let want = self.manages(badge).and_then(|()| {
            let read = !self.model.unread.contains(&surface);
            let there = self.model.held.contains_key(&surface) || !read;
            there.then_some(()).ok_or(NotDone::NoSuchSurface)
        });
        assert_eq!(self.desk.close(badge, surface), want);
        if want.is_ok() {
            self.model.unread.remove(&surface);
            self.model.end(surface);
        }
    }

    fn resize(&mut self) {
        let (badge, surface) = (self.badge(), self.some_surface());
        let size = Size {
            width: self.side(),
            height: self.side(),
        };
        let manages = self.manages(badge);
        let held = self.model.held.get(&surface);
        let want = manages.and_then(|()| {
            let held = held.ok_or(NotDone::NoSuchSurface)?;
            if ![size.width, size.height]
                .iter()
                .all(|s| (1..=4096).contains(s))
            {
                return Err(NotDone::OverLimit(TooMany::Side));
            }
            if held.size == size {
                return Ok(());
            }
            self.model.fits(held.kind, size, Some(surface))
        });
        assert_eq!(self.desk.resize(badge, surface, size), want);
        match want {
            Ok(()) => self.model.held.get_mut(&surface).unwrap().size = size,
            Err(e) => self.saw(e),
        }
    }

    fn some_op(&mut self) -> Op {
        let handle = self.rng.below(10) as u32;
        if self.mood == Mood::Greed && !self.rng.one_in(4) {
            let letters = [31_000, 60_000, 300_000, 700_000];
            return Op::Create(handle, text(self.rng.of(&letters).unwrap()));
        }
        match self.rng.below(10) {
            0..=2 => Op::Remove(handle),
            3 => Op::Move(handle, self.rng.next() as i32, self.rng.next() as i32),
            4 | 5 => {
                let n = self.some_surface();
                Op::Create(handle, shows(n, 0, 0))
            }
            6 | 7 => {
                let letters = [0, 100, 31_000, 200_000, 700_000, 1 << 20, (1 << 20) + 1];
                Op::Create(handle, text(self.rng.of(&letters).unwrap()))
            }
            _ => {
                let costs = [0, 1, 700, 7_999, 20_000, 400_000, 999_999];
                Op::Create(handle, rect(5, self.rng.of(&costs).unwrap()))
            }
        }
    }

    /// The number that is right, or now and then the last or any other.
    fn number(&mut self, last: u64) -> u64 {
        match self.rng.below(12) {
            0..=2 => last,
            3 => self.rng.below(last + 4),
            _ => last + 1,
        }
    }

    fn change(&mut self) {
        let surface = self.some_surface();
        let last = self.model.held.get(&surface).map_or(0, |h| h.change);
        let number = self.number(last);
        let count = [0, 1, 1, 1, 2, 3][self.rng.below(6) as usize];
        let ops: Vec<_> = (0..count).map(|_| self.some_op()).collect();
        let mut octets = batch(&ops);
        let mut junk = self.rng.one_in(12);
        if junk {
            // As long as a batch may be at most, or one more.
            let long = [octets.len() + 1, 65_536, 65_537];
            octets.resize(self.rng.of(&long).unwrap(), 0xff);
        }
        junk &= octets.len() <= 65_536;
        let got = self.desk.change(self.now, surface, number, &octets);
        let want = (|| {
            let h = self.model.held.get_mut(&surface);
            let h = h.ok_or(Refusal::NoSuchSurface)?;
            if number != 0 && number == h.change {
                let answer = h.changed.ok_or(Refusal::Checking)?;
                return answer.map_err(Refusal::Unchanged);
            }
            if number != h.change + 1 {
                return Err(Refusal::WrongNumber { next: h.change + 1 });
            }
            if h.change > 0 && h.changed.is_none() {
                return Err(Refusal::Later { after: 0 });
            }
            if octets.len() > 65_536 {
                let no = Unchanged::Over {
                    limit: Limit::Batch,
                    maximum: 65_536,
                };
                (h.change, h.changed) = (number, Some(Err(no)));
                return Err(Refusal::Unchanged(no));
            }
            let long = octets.len() as u128;
            let after = h
                .changes
                .wait(self.now, 1)
                .max(h.octets.wait(self.now, long));
            if after > 0 {
                return Err(Refusal::Later { after });
            }
            h.changes.take(1);
            h.octets.take(long);
            (h.change, h.changed) = (number, None);
            h.sent = Some(Pending { number, ops, junk });
            Err(Refusal::Checking)
        })();
        assert_eq!(got, want, "surface {surface}, number {number}");
        self.saw(got);
    }

    fn measure(&mut self) {
        let surface = self.some_surface();
        let last = self.model.held.get(&surface).map_or(0, |h| h.measure);
        let number = self.number(last);
        let letters = self.rng.below(1024) as usize;
        // Each letter is 8 pixels wide.
        let at = self.rng.one_in(2).then(|| {
            let letter = self.rng.below(1200) as i32;
            (letter, 8 * PIXEL * letter + self.rng.below(100) as i32)
        });
        let asked = Width {
            width: 8 * PIXEL * letters as i32,
            letter: at.map(|(n, _)| (n as u32).min(letters as u32)),
            monospaced: true,
            ascent: 8 * PIXEL,
            descent: 0,
        };
        let words = "x".repeat(letters);
        let place = at.map(|(_, place)| place);
        let got = self
            .desk
            .measure(self.now, surface, number, Font::INITIAL, &words, place);
        let want = (|| {
            let h = self.model.held.get_mut(&surface);
            let h = h.ok_or(Refusal::NoSuchSurface)?;
            if number != 0 && number == h.measure {
                return h.measured.ok_or(Refusal::Checking);
            }
            if number != h.measure + 1 {
                return Err(Refusal::WrongNumber {
                    next: h.measure + 1,
                });
            }
            if h.measure > 0 && h.measured.is_none() {
                return Err(Refusal::Later { after: 0 });
            }
            let after = h.measures.wait(self.now, 1);
            if after > 0 {
                return Err(Refusal::Later { after });
            }
            h.measures.take(1);
            (h.measure, h.measured, h.asked) = (number, None, Some(asked));
            Err(Refusal::Checking)
        })();
        assert_eq!(got, want, "surface {surface}, number {number}");
    }

    fn check(&self) {
        let model = &self.model;
        let manager = self.desk.manager().map(|o| (o.badge, o.session, o.grant));
        assert_eq!(manager, model.manager);
        let there: BTreeSet<_> = self.desk.surfaces().collect();
        assert_eq!(there, model.held.keys().copied().collect());
        for (s, h) in &model.held {
            let d = self.desk.describe(*s).unwrap();
            assert_eq!((d.client, d.kind, d.size), (h.client, h.kind, h.size));
            assert_eq!((d.last_change, d.last_measure), (h.change, h.measure));
            assert_eq!(d.shown, h.shown);
        }
        let mut sum = 0;
        for (s, doc) in &model.docs {
            if doc.kind != Kind::Root {
                assert_eq!(self.pictures.of[s].size, Some(doc.size));
            }
            let real = self.studio.document(*s).unwrap();
            assert_eq!(real.elements(), doc.list);
            assert_eq!(
                (real.size(), real.octets() as u64),
                (doc.size, price(&doc.list))
            );
            sum += price(&doc.list);
        }
        assert_eq!(self.studio.octets() as u64, sum);
        assert!(sum <= 8 << 20);
    }

    fn step(&mut self) {
        let waits = [0, 0, 1, 999, 8_000_000, 50_000_000, 2_000_000_000];
        self.now += self.rng.of(&waits).unwrap();
        let mut what = self.rng.below(100);
        if self.mood != Mood::Mixed && !self.rng.one_in(20) {
            what = match what {
                // No ends.
                0..=2 | 15..=16 => 3,
                21..=50 if self.mood == Mood::Crowd => 3,
                other => other,
            }
        }
        match what {
            0..=1 => self.open(),
            2 => self.settle(),
            3..=14 => self.create(),
            15..=16 => self.close(),
            17..=20 => self.resize(),
            21..=70 => self.change(),
            71..=80 => self.measure(),
            _ => {
                for _ in 0..self.rng.below(60) {
                    self.turn();
                }
            }
        }
        if self.model.manager.is_none() && self.rng.one_in(3) {
            self.open();
        }
        if !self.rng.one_in(3) {
            self.send();
        }
        if !self.rng.one_in(3) {
            self.turn();
        }
        self.check();
    }

    fn rest(&mut self) {
        self.send();
        let mut patience = 0;
        while self.turn() != Turn::Idle || self.present() {
            patience += 1;
            assert!(patience < PATIENCE, "it never comes to rest");
        }
        self.check();
        assert_eq!(self.model.docs.len(), self.model.held.len());
        let root = self.model.docs.values().find(|d| d.kind == Kind::Root);
        let shown: BTreeSet<_> = root
            .iter()
            .flat_map(|d| &d.list)
            .filter_map(|(_, e)| match e.what {
                What::Surface(n) => Some(n),
                _ => None,
            })
            .collect();
        for (s, h) in &self.model.held {
            assert!(h.change == 0 || h.changed.is_some());
            assert!(h.measure == 0 || h.measured.is_some());
            let doc = &self.model.docs[s];
            if doc.kind == Kind::Root || shown.contains(s) {
                let last = *doc.versions.keys().next_back().unwrap();
                assert_eq!(h.shown, last);
                let drawn = self.pictures.of[s].shown.as_ref();
                let want = Drawn {
                    size: doc.size,
                    elements: doc.list.clone(),
                };
                assert_eq!(drawn, Some(&want));
                assert_eq!(self.glass[s].as_ref(), Some(&want));
            }
        }
    }
}

#[test]
fn both_halves_do_as_a_plain_model_says() {
    let mut seen: BTreeMap<String, u64> = BTreeMap::new();
    for seed in 0..runs() {
        // It says which seed failed.
        let told = std::panic::catch_unwind(|| {
            let mut run = Run::new(seed);
            for step in 0..STEPS {
                run.step();
                if step % 100 == 99 {
                    run.rest();
                }
            }
            run.seen
        });
        let Ok(of_run) = told else {
            panic!("seed {seed}")
        };
        for (what, n) in of_run {
            *seen.entry(what).or_default() += n;
        }
    }
    println!("{seen:#?}");
    // The runs reach every rule.
    for what in [
        "Done",
        "Made",
        "ClientMemory",
        "SharedMemory",
        "Document(Text)",
        "Document(Work)",
        "Malformed",
        "NoSuchElement",
        "ElementExists",
        "NotAllowed",
        "Overrun",
        "Later",
        "NoSuchKindHere",
        "NotTheWindowManager",
        "OverLimit(Side)",
        "OverLimit(OfThisKind)",
        "OverLimit(Surfaces)",
        "OverLimit(Pixels",
        "Err(Later",
        "Err(WrongNumber",
        "Err(Unchanged(Over",
        "Err(Checking)",
        "Err(NoSuchSurface)",
        "Ok(())",
    ] {
        assert!(seen.contains_key(what), "no run has {what}");
    }
}
