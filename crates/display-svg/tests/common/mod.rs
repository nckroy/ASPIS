// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Both halves with the messages between them, for the tests.

#![allow(dead_code, reason = "each test file uses some of it")]

use std::collections::VecDeque;

use aspis_call::{
    stream::{BatchWriter, EndReason, StreamBatch, StreamEntry},
    streams::Pulled,
};
use aspis_display_svg::{
    Action, Desk, Document, Font, Key, Kind, MANAGER, Mode, NotDone, Owner, Refusal, Size, Studio,
    Turn, Whose, Width,
    limits::SECOND,
    testing::{Drawn, Element, Flat, What},
};
pub use aspis_display_svg::{
    PIXEL,
    testing::{Op, Pictures, batch},
};
use aspis_interfaces::aspis::{
    screen::v1::types as screens,
    surface::v1::types::{self as surfaces, KeyAction, Modifiers},
};
use idl_rt::wire::{DecodeCx, Mode as Reading, decode_all};

/// The window manager's session in most tests.
pub const DM: Owner<u8> = Owner {
    badge: 100,
    session: 1,
    grant: 1,
};

/// No test waits for more turns than this, so that broken code fails.
pub const PATIENCE: u32 = 200_000;

pub const SMALL: Size = Size {
    width: 100,
    height: 50,
};

/// What somebody read, as the interfaces have it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Told {
    Down(u32, u8, String),
    Repeat(u32, u8, String),
    Up(u32, u8),
    /// What it did, the place, the button, the wheel, the modifiers and the
    /// element.
    Pointer(u8, [i32; 2], u16, i32, u8, Option<u32>),
    Focus(bool),
    Resized(u32, u32),
    Shown(u64),
    Visible(bool),
    Answered(u64, u64),
    Closed(u8),
    Fonts(u32),
    // The window manager's.
    Attention(u64),
    /// The key, what is held beside it, and whether it is down.
    Reserved(u32, u8, bool),
    Ended(u64),
    Screen(u32, u32),
    Overrun(u64, u64),
    Clicked(u64),
    // The stream's own.
    Lost(u64),
    End(u8),
}

pub fn on_surface(octets: &[u8]) -> Told {
    use surfaces::Happening as H;
    let mut cx = DecodeCx::new(0, Reading::Strict, 0);
    let e = decode_all(octets, &mut cx, surfaces::Event::decode).unwrap();
    match e.what {
        H::Key(k) => {
            let (usage, held, text) = (k.usage, k.modifiers.0, k.text.to_string());
            match k.action {
                KeyAction::DOWN => Told::Down(usage, held, text),
                KeyAction::REPEAT => Told::Repeat(usage, held, text),
                _ => {
                    assert_eq!(text, "");
                    Told::Up(usage, held)
                }
            }
        }
        H::Pointer(p) => Told::Pointer(
            p.action.0,
            [p.x, p.y],
            p.button,
            p.wheel,
            p.modifiers.0,
            p.element,
        ),
        H::Focus(f) => Told::Focus(f.held),
        H::Resized(s) => Told::Resized(s.width, s.height),
        H::Shown(s) => Told::Shown(s.change),
        H::Visible(v) => Told::Visible(v.visible),
        H::Answered(a) => Told::Answered(a.change, a.measure),
        H::Closed(c) => Told::Closed(c.reason.0),
        H::FontsChanged(f) => Told::Fonts(f.generation),
        H::Unknown_ { tag, .. } => panic!("{tag}"),
    }
}

pub fn on_screen(octets: &[u8]) -> Told {
    use screens::Happening as H;
    let mut cx = DecodeCx::new(0, Reading::Strict, 0);
    let e = decode_all(octets, &mut cx, screens::Event::decode).unwrap();
    match e.what {
        H::Attention(a) => Told::Attention(a.press),
        H::ReservedKey(r) => Told::Reserved(r.key.usage, r.key.modifiers.0, r.down),
        H::Ended(e) => Told::Ended(e.surface),
        H::Screen(s) => Told::Screen(s.width, s.height),
        H::Overrun(o) => Told::Overrun(o.surface, o.frames),
        H::Clicked(c) => Told::Clicked(c.surface),
        H::Unknown_ { tag, .. } => panic!("{tag}"),
    }
}

/// Somebody who reads events, with the position up to which it has them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reader {
    pub whose: Whose,
    pub cookie: u64,
    pub after: u64,
}

impl Reader {
    /// Opens a stream, as the program does.
    pub fn open(desk: &mut Desk<u8>, whose: Whose, after: Option<u64>) -> Option<Reader> {
        let l = match whose {
            Whose::Manager(badge) => desk.listen_screen(badge).ok()?,
            Whose::Surface(s) => desk.listen(s).ok()?,
        };
        let after = desk.listening(whose, l, l.cookie as u32, after);
        let cookie = l.cookie;
        Some(Reader {
            whose,
            cookie,
            after,
        })
    }

    /// One pull, whose answer may be lost: what it says, by position.
    pub fn peek(&self, desk: &mut Desk<u8>, credit: u32) -> Vec<(u64, Told)> {
        // As much as a message has room for.
        let mut buf = [0; 700];
        let mut out = BatchWriter::with_credit(&mut buf, credit).unwrap();
        let end = |r: EndReason| vec![(u64::MAX, Told::End(r.0))];
        match desk.pull(self.cookie, self.after, &mut out) {
            Pulled::Batch => {}
            Pulled::End(r) => return end(r),
            Pulled::Error(e) => panic!("{e:?}"),
        }
        assert!(!(out.is_empty() && out.is_cramped()), "an entry fits");
        let long = out.finish().unwrap();
        let batch = StreamBatch::decode(&buf[..long]).unwrap();
        let read = |e: StreamEntry<'_>| match (e, self.whose) {
            (StreamEntry::Item { item, .. }, Whose::Surface(_)) => on_surface(item),
            (StreamEntry::Item { item, .. }, Whose::Manager(_)) => on_screen(item),
            (StreamEntry::Lost { count, .. }, _) => Told::Lost(count),
            (e, _) => panic!("{e:?}"),
        };
        batch.iter().map(|e| (e.position(), read(e))).collect()
    }

    /// One pull, whose answer comes.
    pub fn pull(&mut self, desk: &mut Desk<u8>, credit: u32) -> Vec<(u64, Told)> {
        let all = self.peek(desk, credit);
        if let Some((last, _)) = all.last()
            && *last != u64::MAX
        {
            self.after = *last;
        }
        all
    }

    /// All there is, without the positions. What was read is wiped then.
    pub fn read(&mut self, desk: &mut Desk<u8>) -> Vec<Told> {
        let mut out = vec![];
        for _ in 0..PATIENCE {
            let more = self.pull(desk, u32::MAX);
            if more.is_empty() {
                return out;
            }
            out.extend(more.into_iter().map(|(_, t)| t));
            if matches!(out.last(), Some(Told::End(_) | Told::Closed(_))) {
                return out;
            }
        }
        panic!("it never ends");
    }
}

pub const NONE: Modifiers = Modifiers(0);
/// F12.
pub const F12: u32 = 0x7_0045;
pub const F1: u32 = 0x7_003a;

pub fn key(usage: u32, action: Action, text: &str) -> Key {
    Key::new(usage, action, NONE, text).unwrap()
}

pub struct World {
    pub desk: Desk<u8>,
    /// The window manager reads it whenever the halves talk.
    screen: Reader,
    /// What it was told, until a test takes it.
    pub heard: Vec<Told>,
    pub studio: Studio<Flat>,
    pub pictures: Pictures,
    pub now: u64,
    pub frames: u64,
    pub turns: u64,
    /// Each frame is on the screen as soon as it is whole. Otherwise the test
    /// says when.
    pub presents: bool,
}

pub fn rect(width: i32, cost: u32) -> Element {
    Element {
        what: What::Rect,
        x: 0,
        y: 0,
        width: width * PIXEL,
        height: 10 * PIXEL,
        cost,
    }
}

pub fn text(letters: u32) -> Element {
    Element {
        what: What::Text(letters),
        ..rect(1, 0)
    }
}

pub fn shows(surface: u64, x: i32, y: i32) -> Element {
    Element {
        what: What::Surface(surface),
        x: x * PIXEL,
        y: y * PIXEL,
        width: 100 * PIXEL,
        height: 50 * PIXEL,
        cost: 0,
    }
}

impl World {
    /// With a window manager, and a screen that was opened: clients are shown.
    pub fn new() -> World {
        let mut w = World::locked();
        let (root, pad) = w.with_pad(&[]);
        w.enter(pad, root);
        for s in [root, pad] {
            w.desk.close(DM.badge, s).unwrap();
        }
        w.rest();
        assert_eq!(w.desk.mode(), Mode::Open);
        w.heard.clear();
        (w.now, w.frames, w.turns) = (0, 0, 0);
        w
    }

    /// With a window manager alone, as it starts.
    pub fn locked() -> World {
        let mut desk = Desk::new();
        desk.open(DM).unwrap();
        let screen = Reader::open(&mut desk, Whose::Manager(DM.badge), None).unwrap();
        World {
            desk,
            screen,
            heard: vec![],
            studio: Studio::new(),
            pictures: Pictures::default(),
            now: 0,
            frames: 0,
            turns: 0,
            presents: true,
        }
    }

    /// What the window manager was told since it was asked last.
    pub fn heard(&mut self) -> Vec<Told> {
        self.heard.extend(self.screen.read(&mut self.desk));
        std::mem::take(&mut self.heard)
    }

    /// Which surface had the keys at each reserved key that waits, and the last
    /// position in its stream by then.
    pub fn before(&mut self) -> Vec<(Option<u64>, u64)> {
        let mut buf = [0; 2_000];
        let mut out = BatchWriter::with_credit(&mut buf, u32::MAX).unwrap();
        let (cookie, after) = (self.screen.cookie, self.screen.after);
        assert_eq!(self.desk.pull(cookie, after, &mut out), Pulled::Batch);
        let long = out.finish().unwrap();
        let mut all = vec![];
        for entry in StreamBatch::decode(&buf[..long]).unwrap().iter() {
            let StreamEntry::Item { item, .. } = entry else {
                continue;
            };
            let mut cx = DecodeCx::new(0, Reading::Strict, 0);
            let e = decode_all(item, &mut cx, screens::Event::decode).unwrap();
            if let screens::Happening::ReservedKey(r) = e.what {
                all.push((r.surface, r.after));
            }
        }
        all
    }

    pub fn reads(&mut self, surface: u64) -> Reader {
        Reader::open(&mut self.desk, Whose::Surface(surface), None).unwrap()
    }

    pub fn down(&mut self, usage: u32, text: &str) {
        self.desk.key(&key(usage, Action::Down, text));
    }

    pub fn up(&mut self, usage: u32) {
        self.desk.key(&key(usage, Action::Up, ""));
    }

    pub fn repeat(&mut self, usage: u32, text: &str) {
        self.desk.key(&key(usage, Action::Repeat, text));
    }

    /// Types it, each letter down and up. Its usage is its code.
    pub fn types(&mut self, text: &str) {
        for c in text.chars() {
            self.down(c.into(), &c.to_string());
            self.up(c.into());
        }
    }

    /// Makes a pad, and shows it and these windows. Returns the root and it.
    pub fn with_pad(&mut self, windows: &[u64]) -> (u64, u64) {
        let pad = self.make(MANAGER, Kind::Pad).unwrap();
        let all: Vec<_> = windows.iter().copied().chain([pad]).collect();
        (self.root(&all), pad)
    }

    /// The whole way to a window that gets the keys.
    pub fn enter(&mut self, pad: u64, to: u64) {
        self.down(F12, "");
        self.up(F12);
        self.desk.focus(DM.badge, Some(pad)).unwrap();
        self.rest();
        self.desk.focus(DM.badge, Some(to)).unwrap();
        self.rest();
    }

    pub fn make(&mut self, client: u32, kind: Kind) -> Result<u64, NotDone> {
        self.desk.create(DM.badge, client, Some(kind), SMALL)
    }

    pub fn window(&mut self, client: u32) -> u64 {
        self.make(client, Kind::Window).unwrap()
    }

    /// Hands every message over, both ways, and tells of the surfaces that
    /// ended.
    pub fn talk(&mut self) {
        if self.desk.manager() == Some(DM) {
            self.heard.extend(self.screen.read(&mut self.desk));
        }
        while self.desk.next_ended().is_some() {}
        while let Some(m) = self.desk.next_message() {
            self.studio.take(m, &mut self.pictures);
        }
        while let Some(m) = self.studio.next_message() {
            self.desk.take(m);
        }
    }

    pub fn turn(&mut self) -> Turn {
        self.talk();
        let turn = self.studio.turn(&mut self.pictures);
        self.turns += 1;
        if matches!(turn, Turn::Frame { .. }) {
            self.frames += 1;
            if self.presents {
                self.studio.presented();
            }
        }
        self.talk();
        turn
    }

    /// Turns until nothing is left to do.
    pub fn rest(&mut self) {
        for _ in 0..PATIENCE {
            if self.turn() == Turn::Idle {
                return;
            }
        }
        panic!("it never comes to rest");
    }

    /// The next number for a change of this surface.
    pub fn next(&self, surface: u64) -> u64 {
        self.desk.describe(surface).unwrap().last_change + 1
    }

    /// Changes a surface, and waits for the answer. A second goes by before.
    pub fn change(&mut self, surface: u64, ops: &[Op]) -> Result<(), Refusal> {
        self.now += SECOND;
        let number = self.next(surface);
        let octets = batch(ops);
        for _ in 0..PATIENCE {
            match self.desk.change(self.now, surface, number, &octets) {
                Err(Refusal::Checking) => self.turn(),
                answer => return answer,
            };
        }
        panic!("no answer came");
    }

    pub fn measure(&mut self, surface: u64, text: &str, at: Option<i32>) -> Result<Width, Refusal> {
        self.now += SECOND;
        let number = self.desk.describe(surface).unwrap().last_measure + 1;
        for _ in 0..PATIENCE {
            match self
                .desk
                .measure(self.now, surface, number, Font::INITIAL, text, at)
            {
                Err(Refusal::Checking) => self.turn(),
                answer => return answer,
            };
        }
        panic!("no answer came");
    }

    /// A root document that shows these surfaces beside each other.
    pub fn root(&mut self, shown: &[u64]) -> u64 {
        let root = self.make(MANAGER, Kind::Root).unwrap();
        let places = shown.iter().enumerate();
        let ops: Vec<_> = places
            .map(|(i, s)| Op::Create(i as u32, shows(*s, 100 * i as i32, 0)))
            .collect();
        self.change(root, &ops).unwrap();
        root
    }

    pub fn elements(&self, surface: u64) -> Vec<(u32, Element)> {
        self.studio.document(surface).unwrap().elements()
    }

    pub fn octets(&self, surface: u64) -> usize {
        self.studio.document(surface).unwrap().octets()
    }

    /// What the surface's picture shows.
    pub fn drawn(&self, surface: u64) -> Option<&Drawn> {
        self.pictures.of.get(&surface)?.shown.as_ref()
    }

    pub fn work(&self, surface: u64) -> u64 {
        self.pictures.of.get(&surface).map_or(0, |p| p.work)
    }
}

/// What chooses.
pub enum Rng {
    /// SplitMix64.
    Seed(u64),
    /// A script's octets, one after the other, and 0 once it is over.
    Script(VecDeque<u8>),
    /// As a seed does, but each step is one of these. It writes the script that
    /// chooses the same.
    Record {
        seed: u64,
        steps: &'static [u8],
        script: Vec<u8>,
    },
}

fn split_mix(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *seed;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng::Seed(seed)
    }

    pub fn script(octets: &[u8]) -> Rng {
        Rng::Script(octets.iter().copied().collect())
    }

    pub fn is_over(&self) -> bool {
        matches!(self, Rng::Script(left) if left.is_empty())
    }

    pub fn next(&mut self) -> u64 {
        self.below(u64::MAX)
    }

    /// Below `n`. A script gives one octet for up to 256, and else four.
    pub fn below(&mut self, n: u64) -> u64 {
        let any = match self {
            Rng::Seed(seed) => split_mix(seed),
            Rng::Record { seed, script, .. } => {
                let any = split_mix(seed) % n;
                let octets = (any as u32).to_be_bytes();
                script.extend(if n <= 256 { &octets[3..] } else { &octets });
                any
            }
            Rng::Script(left) => {
                let long = if n <= 256 { 1 } else { 4 };
                let octets = left.drain(..left.len().min(long));
                octets.fold(0, |all, o| all << 8 | u64::from(o))
            }
        };
        any % n
    }

    /// What a step does, below 100.
    pub fn step(&mut self) -> u64 {
        match self {
            Rng::Record {
                seed,
                steps,
                script,
            } => {
                let step = steps[(split_mix(seed) % steps.len() as u64) as usize];
                script.push(step);
                step.into()
            }
            _ => self.below(100),
        }
    }

    pub fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    pub fn of<T: Copy>(&mut self, all: &[T]) -> Option<T> {
        if all.is_empty() {
            return None;
        }
        Some(all[self.below(all.len() as u64) as usize])
    }
}
