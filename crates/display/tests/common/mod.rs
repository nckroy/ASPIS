// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A framebuffer, clients' memory and the kernel's calls, faked. Each may
//! fail when a test says so, and the fake refuses what the driver must never
//! do: map over a mapping, read past one, or write outside the screen.

#![allow(dead_code)]

use std::collections::BTreeSet;

use aspis_display::{
    BAND, BUFFERS, Band, NotMapped, PAGE, PIXEL, PixelFormat, Port, Rect, Retired, Shape,
    StillMapped, Unreadable,
};

/// A client's memory object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Memory {
    pub data: Vec<u8>,
    /// Anonymous, as a buffer's must be.
    pub anonymous: bool,
    /// Revoked, or destroyed.
    pub gone: bool,
    /// The pages that were never written.
    pub missing: BTreeSet<u64>,
}

impl Memory {
    pub fn pages(&self) -> u64 {
        self.data.len() as u64 / PAGE
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Kernel,
    Claimed,
    Retired,
}

/// What fails next.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Faults {
    /// The buffer goes away in the middle of the row that is copied after
    /// this many more.
    pub lose: Option<u32>,
    pub map: Option<NotMapped2>,
    pub unmap: bool,
    /// Another driver retires the framebuffer before the row that is copied
    /// after this many more.
    pub retire: Option<u32>,
}

/// Whether a count of `Faults` has run out: then it is over.
fn due(left: &mut Option<u32>) -> bool {
    match left {
        Some(0) => {
            *left = None;
            true
        }
        Some(n) => {
            *n -= 1;
            false
        }
        None => false,
    }
}

/// `NotMapped`, for a test to compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotMapped2 {
    NoMemory,
    Memory,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fake {
    pub memories: Vec<Memory>,
    /// The memory at each place, and how many of its pages are mapped.
    pub mapped: [Option<(usize, u64)>; BUFFERS],
    /// The places whose mapping couldn't be taken away.
    pub stuck: [bool; BUFFERS],
    pub screen: Vec<u8>,
    pub state: State,
    /// The count of both eventcounts.
    pub count: u64,
    pub faults: Faults,
    /// The copies since the last look, and the octets that they wrote.
    pub copies: u64,
    pub copied: u64,
    /// The pages that the driver has asked for since the last look.
    pub asked: BTreeSet<u64>,
    /// Whether a copy has failed since the last look.
    pub unreadable: bool,
    /// The octets written after the framebuffer was retired.
    pub late: usize,
}

impl Fake {
    pub fn new(screen: usize) -> Self {
        Fake {
            memories: Vec::new(),
            mapped: [None; BUFFERS],
            stuck: [false; BUFFERS],
            screen: vec![0xee; screen],
            state: State::Kernel,
            count: 0,
            faults: Faults::default(),
            copies: 0,
            copied: 0,
            asked: BTreeSet::new(),
            unreadable: false,
            late: 0,
        }
    }

    /// A new anonymous object of this many pages, full of `fill`.
    pub fn memory(&mut self, pages: usize, fill: u8) -> usize {
        self.memories.push(Memory {
            data: vec![fill; pages * PAGE as usize],
            anonymous: true,
            gone: false,
            missing: BTreeSet::new(),
        });
        self.memories.len() - 1
    }
}

impl Port for Fake {
    /// An index of `memories`.
    type Memory = usize;
    /// What the kernel's claim said of its console.
    type Console = &'static str;

    fn claim(&mut self) -> Result<Option<&'static str>, Retired> {
        match self.state {
            State::Kernel => {
                self.state = State::Claimed;
                Ok(Some("console"))
            }
            State::Claimed => Ok(None),
            State::Retired => Err(Retired),
        }
    }

    fn is_retired(&mut self) -> bool {
        self.state == State::Retired
    }

    fn pages(&mut self, memory: &usize) -> Option<u64> {
        let m = &self.memories[*memory];
        (m.anonymous && !m.gone).then(|| m.pages())
    }

    fn map(&mut self, place: usize, memory: usize, pages: u64) -> Result<(), NotMapped> {
        assert_eq!(self.mapped[place], None, "a mapping over a mapping");
        let m = &self.memories[memory];
        assert!(m.anonymous && pages > 0 && pages <= m.pages());
        match self.faults.map.take() {
            Some(NotMapped2::NoMemory) => return Err(NotMapped::NoMemory),
            Some(NotMapped2::Memory) => return Err(NotMapped::Memory),
            None => {}
        }
        self.mapped[place] = Some((memory, pages));
        Ok(())
    }

    fn unmap(&mut self, place: usize) -> Result<(), StillMapped> {
        assert!(self.mapped[place].is_some(), "no mapping to take away");
        assert!(!self.stuck[place], "an unmap tried again");
        if std::mem::take(&mut self.faults.unmap) {
            self.stuck[place] = true;
            return Err(StillMapped);
        }
        self.mapped[place] = None;
        Ok(())
    }

    fn all_there(&mut self, place: usize) -> bool {
        let (memory, _) = self.mapped[place].expect("a mapping to ask for");
        let m = &self.memories[memory];
        !m.gone && m.missing.is_empty()
    }

    fn is_there(&mut self, place: usize, page: u64) -> bool {
        let (memory, pages) = self.mapped[place].expect("a mapping to ask for");
        assert!(page < pages, "a question past the mapping");
        assert!(self.asked.insert(page), "page {page} asked for twice");
        let m = &self.memories[memory];
        !m.gone && !m.missing.contains(&page)
    }

    fn copy(&mut self, place: usize, band: &Band) -> Result<(), Unreadable> {
        self.copies += 1;
        // Nothing here retires it between two copies, so the driver has just
        // asked in vain, or not at all.
        assert_ne!(self.state, State::Retired, "a copy after a retire");
        assert!((1..=u64::from(BAND)).contains(&band.rows) && band.octets > 0);
        assert!(band.octets.is_multiple_of(PIXEL.into()));
        let (memory, pages) = self.mapped[place].expect("a mapping to copy from");
        assert!(!self.stuck[place]);
        for row in 0..band.rows {
            let (from, to) = (
                (band.from + row * band.from_stride) as usize,
                (band.to + row * band.to_stride) as usize,
            );
            let mut octets = band.octets as usize;
            assert!(
                from + octets <= (pages * PAGE) as usize,
                "a read past the mapping"
            );
            assert!(to + octets <= self.screen.len(), "a write past the screen");
            if due(&mut self.faults.retire) {
                self.state = State::Retired;
            }
            let m = &self.memories[memory];
            let mut read = from as u64 / PAGE..=(from + octets - 1) as u64 / PAGE;
            assert!(!read.any(|p| m.missing.contains(&p)), "a load makes a page");
            let lost = match due(&mut self.faults.lose) {
                _ if m.gone => Some(0),
                true => Some(octets / 2 / PIXEL as usize * PIXEL as usize),
                false => None,
            };
            octets = lost.unwrap_or(octets);
            self.screen[to..to + octets].copy_from_slice(&m.data[from..from + octets]);
            self.copied += octets as u64;
            if self.state == State::Retired {
                self.late += octets;
            }
            if lost.is_some() {
                self.unreadable = true;
                return Err(Unreadable);
            }
        }
        Ok(())
    }

    fn presented(&mut self, frame: u64) {
        assert_eq!(frame, self.count + 1, "a frame out of turn");
        assert_ne!(self.state, State::Retired, "a frame nobody sees");
        self.count = frame;
    }
}

/// A framebuffer's numbers, for the shape and the model.
#[derive(Clone, Copy, Debug)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    /// In pixels.
    pub stride: u32,
    /// In octets.
    pub offset: u32,
}

impl Frame {
    pub fn octets(&self) -> usize {
        self.offset as usize + (self.stride * self.height * PIXEL) as usize
    }

    pub fn shape(&self) -> Shape {
        let size = (self.width, self.height, self.stride);
        let octets = self.octets() as u64;
        Shape::new(size, PixelFormat::BGRX8888, self.offset.into(), octets).unwrap()
    }

    /// The octets of a pixel in the framebuffer's memory.
    pub fn at(&self, x: u32, y: u32) -> std::ops::Range<usize> {
        let at = (self.offset + (y * self.stride + x) * PIXEL) as usize;
        at..at + PIXEL as usize
    }
}

pub fn rect(x: u32, y: u32, width: u32, height: u32) -> Rect {
    Rect {
        x,
        y,
        width,
        height,
    }
}
