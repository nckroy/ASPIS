// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Both halves with real documents, their messages and the screen between them.

#![allow(dead_code, reason = "each test file uses some of it")]

use std::collections::VecDeque;

use aspis_display_svg::{
    Action, Desk, Document, Key, Kind, MANAGER, Mode, NotDone, Owner, PIXEL, Point as Pointed,
    Refusal, Size, Studio, ToDesk, ToStudio, Turn, Whose, batch, limits::SECOND,
};
use aspis_interfaces::aspis::surface::v1::types::{Modifiers, PointerAction};
use aspis_raster::{Color, Num, PixelRect, Point};
use aspis_svg::{Attribute, Console, Handle, Ink, Kind as Shape, List, Op, ROOT, Step};

#[path = "../../../svg/tests/common/letters.rs"]
pub mod letters;
#[allow(unused_imports, reason = "each test file uses some of it")]
pub use letters::real;

/// The console's real letters.
pub type Letters = Console<'static>;

pub const DM: u64 = 100;
pub const F12: u32 = 0x7_0045;
/// No test waits for more turns than this.
pub const PATIENCE: u32 = 20_000;

pub fn n(v: i32) -> Num {
    Num::from_raw(v * 4096)
}

pub fn set(element: Handle, value: Attribute<'_>) -> Op<'_> {
    Op::Set { element, value }
}

pub fn insert(element: Handle) -> Op<'static> {
    Op::Insert {
        element,
        into: ROOT,
        before: None,
    }
}

pub fn create(element: Handle, kind: Shape) -> Op<'static> {
    Op::Create { element, kind }
}

/// An element with a box, in whole pixels.
pub fn boxed(element: Handle, kind: Shape, at: PixelRect) -> Vec<Op<'static>> {
    vec![
        create(element, kind),
        set(element, Attribute::X(n(at.x0))),
        set(element, Attribute::Y(n(at.y0))),
        set(element, Attribute::Width(n(at.x1 - at.x0))),
        set(element, Attribute::Height(n(at.y1 - at.y0))),
        insert(element),
    ]
}

pub fn rect(element: Handle, at: PixelRect, color: Color) -> Vec<Op<'static>> {
    let mut ops = boxed(element, Shape::Rect, at);
    ops.push(set(element, Attribute::Fill(Ink::Color(color))));
    ops
}

pub fn shows(element: Handle, surface: u64, at: PixelRect) -> Vec<Op<'static>> {
    let mut ops = boxed(element, Shape::Surface, at);
    ops.push(set(element, Attribute::Surface(surface)));
    ops
}

pub fn line(element: Handle, x: i32, y: i32, text: &str, color: Color) -> Vec<Op<'_>> {
    vec![
        create(element, Shape::Text),
        set(element, Attribute::X(n(x))),
        set(element, Attribute::Y(n(y))),
        set(element, Attribute::Fill(Ink::Color(color))),
        Op::Text { element, text },
        insert(element),
    ]
}

/// A path of so many lines to and fro, each from one side to the other.
pub fn zigzag(lines: i32, width: i32, height: i32) -> Vec<Point> {
    let at = |i: i32| Point::new(n(i % 2 * width), n(i % height));
    (0..lines).map(at).collect()
}

pub fn lines<'a>(element: Handle, points: &'a [Point], color: Color) -> Vec<Op<'a>> {
    vec![
        create(element, Shape::Polyline),
        set(element, Attribute::Points(List::new(points))),
        set(element, Attribute::Fill(Ink::Color(color))),
        insert(element),
    ]
}

pub fn moves(element: Handle, by: &[Step]) -> Op<'_> {
    set(element, Attribute::Transform(List::new(by)))
}

/// The pointer is moved to the middle of this pixel.
pub fn moved(x: i32, y: i32) -> Pointed {
    Pointed {
        action: PointerAction::MOVED,
        x: x * PIXEL + PIXEL / 2,
        y: y * PIXEL + PIXEL / 2,
        button: 0,
        wheel: 0,
        modifiers: Modifiers(0),
    }
}

pub fn octets(ops: &[Op<'_>]) -> Vec<u8> {
    batch::write(ops).expect("the interface has a form for it")
}

pub struct Stage<D: Document> {
    pub desk: Desk<u8>,
    pub studio: Studio<D>,
    pub easel: D::Easel,
    pub now: u64,
    /// A frame that the program hasn't put on the screen yet.
    pub whole: bool,
    pub frames: u64,
    /// What each half said since the test looked last, if it `listens`.
    pub listens: bool,
    pub told: VecDeque<ToStudio>,
    pub said: VecDeque<ToDesk>,
}

impl<D: Document> Stage<D> {
    /// With a window manager, and locked.
    pub fn new(easel: D::Easel, screen: Size) -> Self {
        let mut desk = Desk::new();
        let by = Owner {
            badge: DM,
            session: 1,
            grant: 1,
        };
        desk.set_screen(screen);
        desk.open(by).unwrap();
        Self {
            desk,
            studio: Studio::new(),
            easel,
            now: 0,
            whole: false,
            frames: 0,
            listens: false,
            told: VecDeque::new(),
            said: VecDeque::new(),
        }
    }

    pub fn make(&mut self, client: u32, kind: Kind, size: Size) -> Result<u64, NotDone> {
        self.desk.create(DM, client, Some(kind), size)
    }

    /// Sends a batch, whose answer comes later.
    pub fn send(&mut self, surface: u64, batch: &[u8]) -> Result<(), Refusal> {
        self.now += SECOND;
        let number = self.desk.describe(surface).unwrap().last_change + 1;
        self.desk.change(self.now, surface, number, batch)
    }

    /// The answer to the last batch.
    pub fn answer(&mut self, surface: u64) -> Result<(), Refusal> {
        let number = self.desk.describe(surface).unwrap().last_change;
        self.desk.change(self.now, surface, number, &[])
    }

    /// Changes a surface and waits for the answer.
    pub fn change(&mut self, surface: u64, ops: &[Op<'_>]) -> Result<(), Refusal> {
        let sent = self.send(surface, &octets(ops));
        assert_eq!(sent, Err(Refusal::Checking));
        for _ in 0..PATIENCE {
            match self.answer(surface) {
                Err(Refusal::Checking) => self.turn(),
                answer => return answer,
            };
        }
        panic!("no answer came");
    }

    /// Everything that waits goes over, both ways.
    pub fn talk(&mut self) {
        while self.desk.next_ended().is_some() {}
        while let Some(m) = self.desk.next_message() {
            if self.listens {
                self.told.push_back(m.clone());
            }
            self.studio.take(m, &mut self.easel);
        }
        self.hear();
    }

    pub fn hear(&mut self) {
        while let Some(m) = self.studio.next_message() {
            if self.listens {
                self.said.push_back(m);
            }
            self.desk.take(m);
        }
    }

    /// One turn of the studio alone.
    pub fn step(&mut self) -> Turn {
        let turn = self.studio.turn(&mut self.easel);
        if matches!(turn, Turn::Frame { .. }) {
            assert!(!self.whole, "the one before isn't on the screen");
            self.whole = true;
            self.frames += 1;
        }
        turn
    }

    /// The program has put the frame on the screen.
    pub fn present(&mut self) -> bool {
        let whole = std::mem::take(&mut self.whole);
        if whole {
            self.studio.presented();
        }
        whole
    }

    /// One turn, with all that is said, and the screen at once.
    pub fn turn(&mut self) -> Turn {
        self.talk();
        let turn = self.step();
        self.present();
        self.talk();
        turn
    }

    pub fn rest(&mut self) {
        self.present();
        for _ in 0..PATIENCE {
            if self.turn() == Turn::Idle {
                return;
            }
        }
        panic!("it never comes to rest");
    }

    pub fn press(&mut self) {
        for action in [Action::Down, Action::Up] {
            let key = Key::new(F12, action, Modifiers(0), "").unwrap();
            self.desk.key(&key);
        }
    }

    /// The whole way to an open screen: with a pad, which ends again.
    pub fn open(&mut self) {
        let size = Size {
            width: 8,
            height: 8,
        };
        let root = self.make(MANAGER, Kind::Root, size).unwrap();
        let pad = self.make(MANAGER, Kind::Pad, size).unwrap();
        let place = shows(1, pad, PixelRect::new(0, 0, 8, 8));
        self.change(root, &place).unwrap();
        self.press();
        self.desk.focus(DM, Some(pad)).unwrap();
        self.rest();
        self.desk.focus(DM, Some(root)).unwrap();
        self.desk.close(DM, pad).unwrap();
        self.desk.close(DM, root).unwrap();
        self.rest();
        assert_eq!(self.desk.mode(), Mode::Open);
        self.frames = 0;
    }

    /// Whoever has the window manager's events reads them all.
    pub fn read(&mut self) {
        let l = self.desk.listen_screen(DM).unwrap();
        let _ = self
            .desk
            .listening(Whose::Manager(DM), l, l.cookie as u32, None);
    }
}

/// SplitMix64.
pub struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, most: u64) -> u64 {
        self.next() % most
    }

    /// From `least` to `most`, with both.
    pub fn within(&mut self, least: i32, most: i32) -> i32 {
        least + self.below((most - least + 1) as u64) as i32
    }

    pub fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    pub fn of<T: Copy>(&mut self, all: &[T]) -> Option<T> {
        (!all.is_empty()).then(|| all[self.below(all.len() as u64) as usize])
    }
}
