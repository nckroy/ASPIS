// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's memory objects that the storage server backs, as `kvm` has
//! them (`crates/kvm/src/pager.rs`), with the frames of the cache job.
//! `tests/kernel.rs` runs the two side by side.
//!
//! - A fault on an absent page makes that one page pending, and sends one
//!   request. A second fault on it waits for the same.
//! - Supply fills pending pages and no others. The page is clean then, and
//!   not accessed. Fail makes them absent again.
//! - A write makes a page dirty. Clean ends that, and a write after it
//!   makes the page dirty again.
//! - Evict takes resident pages that are clean and not pinned, and drops
//!   what is pending: whoever waits faults again. The kernel takes a
//!   dropped page's request back, and here the server still gets it. So it
//!   is asked for more than in a real node, and never for less.
//!
//! **Clients run beside the server.** A [`Point`] is where one can come in
//! between two of the server's calls ([`Cache::race`]).
//!
//! It panics where the kernel would refuse what the server asks, and after
//! [`MOST`] calls in one turn, which would be a loop.

use std::{
    boxed::Box,
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    ops::Range,
    rc::Rc,
    vec::Vec,
};

use aspis_pager::clock::Pages;
use aspis_rt::slots::CSlot;
use aspis_store::{BLOCK_SIZE, Block};

use crate::{
    open::{ROWS, Slots},
    pager::{GROUP, Pager, Window},
};

/// A page's octets.
pub type Octets = Box<[u8; BLOCK_SIZE]>;

/// The most calls of one turn, the disk's included.
pub const MOST: u64 = 100_000;

/// The slots that the tests give the table: four for each row, from this
/// index on.
pub fn slots_from(first: u64) -> [Slots; ROWS] {
    core::array::from_fn(|row| {
        let slot = |i: u64| {
            let index = first + 4 * row as u64 + i;
            CSlot {
                root: 0,
                address: index,
                index,
                depth: 64,
                node_index: 0,
                node_depth: 0,
                offset: index,
            }
        };
        Slots {
            untyped: slot(0),
            pager: slot(1),
            memory: slot(2),
            read_only: slot(3),
        }
    })
}

/// A memory object, by a number that no other ever has. It stands for a
/// client's capability: once the object is gone, it leads nowhere.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Memory(u64);

/// Why a client's access didn't end at once.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Not {
    /// It waits for the page.
    Waits,
    /// The memory object is gone.
    Gone,
    /// The cache job has no frame left. The kernel would ask the memory
    /// server for some.
    Full,
}

/// A page request as the kernel sends it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Asks {
    /// The badge's value.
    pub badge: u64,
    /// The page's place in octets.
    pub offset: u64,
}

/// Where a client can come in between two calls of the server's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Point {
    /// After a Clean.
    Cleaned,
    /// In the middle of a page's copy.
    Copying,
    /// Before an Evict.
    Evicting,
    /// After a page was made zero.
    Zeroed,
}

/// What the server did in a turn.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Turn {
    /// Its calls.
    pub calls: u64,
    /// The pages that it copied to write them back.
    pub copied: u64,
    /// The pages that it evicted.
    pub evicted: u64,
    /// The pages that it supplied.
    pub supplied: u64,
    /// The pages that it said there won't be.
    pub failed: u64,
}

/// A page that left the memory, with what it held.
pub struct Left {
    /// The memory object.
    pub memory: Memory,
    /// The page.
    pub page: u64,
    /// Its octets.
    pub octets: Octets,
}

struct Here {
    octets: Octets,
    dirty: bool,
    accessed: bool,
    pins: u32,
}

enum Page {
    Pending,
    Here(Here),
}

struct Object {
    badge: u64,
    pages: u64,
    read_only: bool,
    index: BTreeMap<u64, Page>,
    /// The key that the last wait for a page ended with.
    failed: BTreeMap<u64, [u8; 36]>,
}

type Race = Box<dyn FnOnce(&Cache)>;

struct Inner {
    objects: BTreeMap<Memory, Object>,
    /// Which object the pager capability in a slot is of.
    slots: BTreeMap<u64, Memory>,
    made: u64,
    /// The frames of the cache job.
    frames: usize,
    requests: VecDeque<Asks>,
    window: Option<(Memory, u64, u32)>,
    races: Vec<(Point, Race)>,
    turn: Turn,
    left: Vec<Left>,
    /// How many more objects can be made.
    room: u64,
    /// Which call of the server's fails, and after how many that go well.
    fault: Option<(Call, u64)>,
}

/// A call that can fail ([`Cache::refuse`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Call {
    /// `Pager::clean`, with nothing cleaned.
    Clean,
    /// `Window::look`.
    Look,
    /// `Window::copy`.
    Copy,
    /// `Window::zero`.
    Zero,
}

/// The kernel (module docs). Clones are the same.
#[derive(Clone)]
pub struct Cache(Rc<RefCell<Inner>>);

impl Cache {
    /// One whose cache job has this many frames.
    pub fn new(frames: usize) -> Self {
        Self(Rc::new(RefCell::new(Inner {
            objects: BTreeMap::new(),
            slots: BTreeMap::new(),
            made: 0,
            frames,
            requests: VecDeque::new(),
            window: None,
            races: Vec::new(),
            turn: Turn::default(),
            left: Vec::new(),
            room: u64::MAX,
            fault: None,
        })))
    }

    /// The cache job ends, and every object with it.
    pub fn end(&self) {
        let mut i = self.0.borrow_mut();
        i.objects.clear();
        i.slots.clear();
        i.requests.clear();
        i.races.clear();
        i.left.clear();
        i.window = None;
        i.fault = None;
        i.room = u64::MAX;
    }

    /// Only this many more objects can be made.
    pub fn makes_only(&self, room: u64) {
        self.0.borrow_mut().room = room;
    }

    /// After `good` more calls of this kind, one fails.
    pub fn refuse(&self, call: Call, good: u64) {
        self.0.borrow_mut().fault = Some((call, good));
    }

    /// A turn of the server's begins. Gives what the last one did.
    pub fn turn(&self) -> Turn {
        core::mem::take(&mut self.0.borrow_mut().turn)
    }

    /// Counts a call.
    pub fn count(&self) {
        let calls = &mut self.0.borrow_mut().turn.calls;
        *calls += 1;
        assert!(*calls <= MOST, "{MOST} calls in one turn: a loop");
    }

    /// The memory object whose pager capability is in this row's slot.
    pub fn of(&self, slots: &Slots) -> Option<Memory> {
        self.0.borrow().slots.get(&slots.pager.address).copied()
    }

    /// Whether the memory object is there.
    pub fn is_there(&self, memory: Memory) -> bool {
        self.0.borrow().objects.contains_key(&memory)
    }

    /// Whether there is a capability to it that only reads.
    pub fn has_read_only(&self, memory: Memory) -> bool {
        self.0.borrow().objects[&memory].read_only
    }

    /// How many pages an object has.
    pub fn pages(&self, memory: Memory) -> u64 {
        self.0.borrow().objects[&memory].pages
    }

    /// How many frames are in use: resident pages, and pending ones.
    pub fn used(&self) -> usize {
        self.0.borrow().used()
    }

    /// Whether the page is resident, and then whether it is dirty.
    pub fn state(&self, memory: Memory, page: u64) -> Option<bool> {
        match self.0.borrow().objects.get(&memory)?.index.get(&page)? {
            Page::Pending => None,
            Page::Here(h) => Some(h.dirty),
        }
    }

    /// The pages of an object that are resident.
    pub fn resident_pages(&self, memory: Memory) -> Vec<u64> {
        let i = self.0.borrow();
        let index = &i.objects[&memory].index;
        let here = index.iter().filter(|(_, p)| matches!(p, Page::Here(_)));
        here.map(|(page, _)| *page).collect()
    }

    /// The highest page of an object that is resident.
    pub fn last_resident(&self, memory: Memory) -> Option<u64> {
        let i = self.0.borrow();
        let mut index = i.objects[&memory].index.iter().rev();
        index
            .find(|(_, p)| matches!(p, Page::Here(_)))
            .map(|p| *p.0)
    }

    /// The oldest page request that waits.
    pub fn request(&self) -> Option<Asks> {
        self.0.borrow_mut().requests.pop_front()
    }

    /// The key that the last wait for this page ended with, once.
    pub fn failed(&self, memory: Memory, page: u64) -> Option<[u8; 36]> {
        let mut i = self.0.borrow_mut();
        i.objects.get_mut(&memory)?.failed.remove(&page)
    }

    /// The pages that left the memory since the last time.
    pub fn left(&self) -> Vec<Left> {
        core::mem::take(&mut self.0.borrow_mut().left)
    }

    /// The next time that the server is at this point, this happens.
    pub fn race(&self, at: Point, what: impl FnOnce(&Cache) + 'static) {
        self.0.borrow_mut().races.push((at, Box::new(what)));
    }

    /// Whether everything that was to happen has.
    pub fn races_left(&self) -> usize {
        self.0.borrow().races.len()
    }

    /// Forgets what hasn't happened.
    pub fn no_races(&self) {
        self.0.borrow_mut().races.clear();
    }

    fn at(&self, point: Point) {
        loop {
            let mut i = self.0.borrow_mut();
            let Some(which) = i.races.iter().position(|(at, _)| *at == point) else {
                return;
            };
            let (_, race) = i.races.remove(which);
            drop(i);
            race(self);
        }
    }

    /// Whether this call is the one to fail.
    fn fails(&self, call: Call) -> bool {
        let mut i = self.0.borrow_mut();
        match &mut i.fault {
            Some((which, good)) if *which == call => match good.checked_sub(1) {
                Some(left) => {
                    *good = left;
                    false
                }
                None => {
                    i.fault = None;
                    true
                }
            },
            _ => false,
        }
    }

    /// A client's access to a page of an object that it has mapped.
    fn access<R>(
        &self,
        memory: Memory,
        page: u64,
        does: impl FnOnce(&mut Here) -> R,
    ) -> Result<R, Not> {
        let mut i = self.0.borrow_mut();
        let full = i.used() >= i.frames;
        let object = i.objects.get_mut(&memory).ok_or(Not::Gone)?;
        assert!(page < object.pages, "an access past the memory object");
        match object.index.get_mut(&page) {
            Some(Page::Here(h)) => {
                h.accessed = true;
                return Ok(does(h));
            }
            Some(Page::Pending) => return Err(Not::Waits),
            None if full => return Err(Not::Full),
            None => {}
        }
        object.index.insert(page, Page::Pending);
        object.failed.remove(&page);
        let asks = Asks {
            badge: object.badge,
            offset: page * BLOCK_SIZE as u64,
        };
        i.requests.push_back(asks);
        Err(Not::Waits)
    }

    /// A client reads a page.
    pub fn read(&self, memory: Memory, page: u64) -> Result<Octets, Not> {
        self.access(memory, page, |h| h.octets.clone())
    }

    /// A client writes octets within a page.
    pub fn write(&self, memory: Memory, page: u64, at: usize, octets: &[u8]) -> Result<(), Not> {
        self.access(memory, page, |h| {
            h.octets[at..at + octets.len()].copy_from_slice(octets);
            h.dirty = true;
        })
    }

    /// A client pins a resident page as an IPC buffer, or lets it go.
    /// Returns whether it could.
    pub fn pin(&self, memory: Memory, page: u64, pinned: bool) -> bool {
        let mut i = self.0.borrow_mut();
        let object = i.objects.get_mut(&memory);
        match object.and_then(|o| o.index.get_mut(&page)) {
            Some(Page::Here(h)) if pinned || h.pins > 0 => {
                h.pins = if pinned { h.pins + 1 } else { h.pins - 1 };
                true
            }
            _ => false,
        }
    }

    /// The object of a row, for a call of the server's on these pages.
    fn with<R>(
        &self,
        slots: &Slots,
        pages: Range<u64>,
        f: impl FnOnce(&mut Object, &mut Turn, Memory) -> R,
    ) -> R {
        self.count();
        let i = &mut *self.0.borrow_mut();
        let memory = i.slots.get(&slots.pager.address);
        let memory = *memory.expect("a pager capability in the row's slot");
        let object = i.objects.get_mut(&memory).expect("it is live");
        assert!(!pages.is_empty(), "no pages");
        assert!(pages.end <= object.pages, "{pages:?} of {}", object.pages);
        f(object, &mut i.turn, memory)
    }
}

impl Inner {
    fn used(&self) -> usize {
        self.objects.values().map(|o| o.index.len()).sum()
    }
}

fn group(first: u64, count: u32) -> Range<u64> {
    assert!(count <= GROUP, "{count} pages at once");
    first..first + u64::from(count)
}

impl Pager for Cache {
    fn make(&mut self, slots: &Slots, pages: u64, badge: u64) -> bool {
        self.count();
        let mut i = self.0.borrow_mut();
        assert!(pages > 0, "an empty memory object");
        assert!(
            !i.slots.contains_key(&slots.pager.address),
            "the row's slots aren't empty"
        );
        let Some(room) = i.room.checked_sub(1) else {
            return false;
        };
        i.room = room;
        i.made += 1;
        let memory = Memory(i.made);
        i.slots.insert(slots.pager.address, memory);
        let object = Object {
            badge,
            pages,
            read_only: false,
            index: BTreeMap::new(),
            failed: BTreeMap::new(),
        };
        i.objects.insert(memory, object);
        true
    }

    fn make_read_only(&mut self, slots: &Slots) -> bool {
        self.with(slots, 0..1, |o, _, _| {
            assert!(!o.read_only, "the slot has a capability already");
            o.read_only = true;
        });
        true
    }

    fn supply(&mut self, slots: &Slots, page: u64, from: &Block) {
        self.with(slots, page..page + 1, |o, turn, _| {
            if let Some(p @ Page::Pending) = o.index.get_mut(&page) {
                turn.supplied += 1;
                *p = Page::Here(Here {
                    octets: Box::new(from.0),
                    dirty: false,
                    accessed: false,
                    pins: 0,
                });
            }
        });
    }

    fn fail(&mut self, slots: &Slots, page: u64, key: &[u8; 36]) {
        self.with(slots, page..page + 1, |o, turn, _| {
            if matches!(o.index.get(&page), Some(Page::Pending)) {
                turn.failed += 1;
                o.index.remove(&page);
                o.failed.insert(page, *key);
            }
        });
    }

    fn query(&mut self, slots: &Slots, first: u64, count: u32, clear: bool) -> Option<Pages> {
        self.with(slots, group(first, count), |o, _, _| {
            let mut is = Pages::default();
            for (page, p) in o.index.range_mut(group(first, count)) {
                if let Page::Here(h) = p {
                    let bit = 1 << (page - first);
                    is.resident |= bit;
                    is.dirty |= if h.dirty { bit } else { 0 };
                    is.accessed |= if h.accessed { bit } else { 0 };
                    h.accessed &= !clear;
                }
            }
            Some(is)
        })
    }

    fn clean(&mut self, slots: &Slots, first: u64, count: u64) -> bool {
        if self.fails(Call::Clean) {
            return false;
        }
        self.with(slots, first..first + count, |o, _, _| {
            for (_, p) in o.index.range_mut(first..first + count) {
                if let Page::Here(h) = p {
                    h.dirty = false;
                }
            }
        });
        self.at(Point::Cleaned);
        true
    }

    fn evict(&mut self, slots: &Slots, first: u64, count: u64) -> bool {
        self.at(Point::Evicting);
        let left = self.with(slots, first..first + count, |o, turn, memory| {
            let mut left = Vec::new();
            let all: Vec<u64> = o.index.range(first..first + count).map(|p| *p.0).collect();
            for page in all {
                match o.index.remove(&page) {
                    Some(Page::Here(h)) if h.dirty || h.pins > 0 => {
                        o.index.insert(page, Page::Here(h));
                    }
                    Some(Page::Here(h)) => {
                        turn.evicted += 1;
                        left.push(Left {
                            memory,
                            page,
                            octets: h.octets,
                        });
                    }
                    // Whoever waits for it faults again.
                    _ => {}
                }
            }
            left
        });
        self.0.borrow_mut().left.extend(left);
        true
    }

    fn resident(&mut self, slots: &Slots) -> Option<u64> {
        self.with(slots, 0..1, |o, _, _| {
            let here = o.index.values().filter(|p| matches!(p, Page::Here(_)));
            Some(here.count() as u64)
        })
    }

    fn destroy(&mut self, slots: &Slots) {
        self.count();
        let mut i = self.0.borrow_mut();
        let memory = i.slots.remove(&slots.pager.address);
        let gone = memory.and_then(|m| i.objects.remove(&m));
        assert!(gone.is_some(), "the row has no memory object");
        assert!(i.window.is_none(), "the window is on an object that ends");
    }
}

impl Window for Cache {
    fn look(&mut self, slots: &Slots, first: u64, count: u32) -> bool {
        if self.fails(Call::Look) {
            return false;
        }
        let memory = self.with(slots, group(first, count), |_, _, memory| memory);
        let before = self.0.borrow_mut().window.replace((memory, first, count));
        assert!(before.is_none(), "the window is open already");
        true
    }

    fn copy(&mut self, at: u32, into: &mut Block) -> bool {
        self.count();
        let window = self.0.borrow().window;
        let (memory, first, count) = window.expect("a window");
        assert!(at < count, "page {at} of {count}");
        if self.fails(Call::Copy) {
            return false;
        }
        let page = first + u64::from(at);
        let mut half = |half: Range<usize>| {
            let i = self.0.borrow();
            match i.objects[&memory].index.get(&page) {
                Some(Page::Here(h)) => {
                    into.0[half.clone()].copy_from_slice(&h.octets[half]);
                }
                _ => panic!("page {page} isn't resident: the server would wait for itself"),
            }
        };
        half(0..BLOCK_SIZE / 2);
        self.at(Point::Copying);
        half(BLOCK_SIZE / 2..BLOCK_SIZE);
        self.0.borrow_mut().turn.copied += 1;
        true
    }

    fn end(&mut self) {
        let window = self.0.borrow_mut().window.take();
        assert!(window.is_some(), "no window");
    }

    fn zero(&mut self, slots: &Slots, page: u64, from: usize) -> bool {
        if self.fails(Call::Zero) {
            return false;
        }
        self.with(slots, page..page + 1, |o, _, _| {
            match o.index.get_mut(&page) {
                Some(Page::Here(h)) => {
                    h.octets[from..].fill(0);
                    h.dirty = true;
                    h.accessed = true;
                }
                _ => panic!("page {page} isn't resident: the server would wait for itself"),
            }
        });
        self.at(Point::Zeroed);
        true
    }
}
