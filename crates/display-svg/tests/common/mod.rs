// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Both halves with the messages between them, for the tests.

#![allow(dead_code, reason = "each test file uses some of it")]

use std::collections::BTreeMap;

use aspis_display_svg::{
    Desk, Document, Kind, Layers, MANAGER, NotDone, Owner, PIXEL, Refusal, Size, Studio, ToDesk,
    Turn, Width,
    limits::SECOND,
    testing::{Drawn, Element, Flat, Op, Picture, What, batch},
};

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

/// Every surface's picture.
#[derive(Default)]
pub struct Pictures(pub BTreeMap<u64, Picture>);

impl Layers<Picture> for Pictures {
    fn layer(&mut self, surface: u64) -> &mut Picture {
        self.0.entry(surface).or_default()
    }
}

pub struct World {
    pub desk: Desk<u8>,
    pub studio: Studio<Flat>,
    pub pictures: Pictures,
    pub now: u64,
    pub frames: u64,
    pub turns: u64,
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
    /// With a window manager.
    pub fn new() -> World {
        let mut w = World {
            desk: Desk::new(),
            studio: Studio::new(),
            pictures: Pictures::default(),
            now: 0,
            frames: 0,
            turns: 0,
        };
        w.desk.open(DM).unwrap();
        w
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
        while self.desk.next_ended().is_some() {}
        while let Some(m) = self.desk.next_message() {
            self.studio.take(m);
        }
        while let Some(m) = self.studio.next_message() {
            if let ToDesk::Gone { surface } = m {
                self.pictures.0.remove(&surface);
            }
            self.desk.take(m);
        }
    }

    pub fn turn(&mut self) -> Turn {
        self.talk();
        let turn = self.studio.turn(&mut self.pictures);
        self.turns += 1;
        self.frames += u64::from(matches!(turn, Turn::Frame { .. }));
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
            match self.desk.measure(self.now, surface, number, 0, text, at) {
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
        self.pictures.0.get(&surface)?.shown.as_ref()
    }

    pub fn work(&self, surface: u64) -> u64 {
        self.pictures.0.get(&surface).map_or(0, |p| p.work)
    }
}

/// SplitMix64.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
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
