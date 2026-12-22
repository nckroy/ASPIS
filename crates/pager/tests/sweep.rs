// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The sweep over simulated objects, whose pages the kernel would keep, and
//! the registrations.

use aspis_pager::clock::{CHUNK, Clock, Object, Pages, Phase, Wanted};
use aspis_pager::registry::{Done, Registry};
use std::cell::Cell;
use std::rc::Rc;

/// A sweep that does more than this in one go never ends.
const OPERATIONS: u64 = 10_000;

#[derive(Clone, Copy, Debug, Default)]
struct Page {
    resident: bool,
    dirty: bool,
    accessed: bool,
    pinned: bool,
    /// The store has all that was written.
    saved: bool,
}

/// Pages, and a clock that each call moves on.
struct Fake {
    pages: Vec<Page>,
    now: Rc<Cell<u64>>,
    /// What a page takes to write, and a look.
    write_ms: u64,
    look_ms: u64,
    broken: bool,
    gone: bool,
    /// How many pages were looked at, and when each was last.
    looked: u64,
    calls: u64,
    evicted: Vec<u64>,
    written: Vec<u64>,
}

impl Fake {
    fn new(count: usize, page: Page, now: &Rc<Cell<u64>>) -> Fake {
        Fake {
            pages: vec![page; count],
            now: now.clone(),
            write_ms: 1,
            look_ms: 0,
            broken: false,
            gone: false,
            looked: 0,
            calls: 0,
            evicted: Vec::new(),
            written: Vec::new(),
        }
    }

    fn range(&mut self, first: u64, count: u32) -> std::ops::Range<usize> {
        self.calls += 1;
        assert!(self.calls < OPERATIONS, "the sweep never ends");
        assert!(count > 0 && first + u64::from(count) <= self.pages.len() as u64);
        first as usize..first as usize + count as usize
    }

    fn resident(&self) -> usize {
        self.pages.iter().filter(|p| p.resident).count()
    }
}

impl Object for Fake {
    fn pages(&self) -> u64 {
        self.pages.len() as u64
    }

    fn query(&mut self, first: u64, count: u32, clear: bool) -> Option<Pages> {
        assert!(count <= CHUNK);
        if self.gone {
            return None;
        }
        self.now.set(self.now.get() + self.look_ms);
        let range = self.range(first, count);
        self.looked += u64::from(count) * u64::from(clear);
        let mut is = Pages::default();
        for (bit, p) in self.pages[range].iter_mut().enumerate() {
            is.resident |= u64::from(p.resident) << bit;
            is.dirty |= u64::from(p.resident && (p.dirty || !p.saved)) << bit;
            is.accessed |= u64::from(p.accessed) << bit;
            p.accessed &= !clear;
        }
        Some(is)
    }

    fn write_back(&mut self, first: u64, count: u32) -> bool {
        self.now
            .set(self.now.get() + self.write_ms * u64::from(count));
        for at in self.range(first, count) {
            let p = &mut self.pages[at];
            assert!(p.resident && (p.dirty || !p.saved), "nothing to write");
            p.dirty = false;
            if !self.broken {
                p.saved = true;
                self.written.push(at as u64);
            }
        }
        !self.broken
    }

    fn evict(&mut self, first: u64, count: u32) {
        for at in self.range(first, count) {
            let p = &mut self.pages[at];
            if p.resident && !p.dirty && !p.pinned {
                assert!(p.saved, "page {at} is lost");
                assert!(!p.accessed, "page {at} was in use");
                *p = Page::default();
                self.evicted.push(at as u64);
            }
        }
    }
}

const CLEAN: Page = Page {
    resident: true,
    dirty: false,
    accessed: false,
    pinned: false,
    saved: true,
};
const DIRTY: Page = Page {
    dirty: true,
    saved: false,
    ..CLEAN
};
const USED: Page = Page {
    accessed: true,
    ..CLEAN
};

type One = Clock<Fake, 1>;

fn one(count: usize, page: Page) -> (One, Rc<Cell<u64>>) {
    let now = Rc::new(Cell::new(0));
    let mut clock = One::new();
    assert!(clock.add(Fake::new(count, page, &now)).is_ok());
    (clock, now)
}

fn sweep<const N: usize>(c: &mut Clock<Fake, N>, now: &Rc<Cell<u64>>, n: u32, phase: Phase) -> u32 {
    let wanted = Wanted {
        pages: n,
        phase,
        until: now.get() + 1_000_000,
    };
    c.sweep(&wanted, || now.get())
}

#[test]
fn it_stops_at_the_count() {
    let (mut c, now) = one(1_000, CLEAN);
    assert_eq!(sweep(&mut c, &now, 10, Phase::Clean), 10);
    let o = c.get(0).unwrap();
    assert_eq!((o.evicted.len(), o.looked), (10, 64));
    // The hand stands past what it looked at, and moves only when asked.
    assert_eq!(sweep(&mut c, &now, 100, Phase::Clean), 100);
    let o = c.get(0).unwrap();
    assert_eq!((o.evicted[10], o.looked), (64, 64 * 3));
    assert_eq!(sweep(&mut c, &now, 0, Phase::Clean), 0);
    assert_eq!(c.get(0).unwrap().looked, 64 * 3);
}

#[test]
fn pages_used_since_the_last_pass_survive_one() {
    let (mut c, now) = one(256, CLEAN);
    for at in (0..256).step_by(2) {
        c.get(0).unwrap().pages[at].accessed = true;
    }
    // Those that weren't used go, and the used ones stay.
    assert_eq!(sweep(&mut c, &now, 128, Phase::Clean), 128);
    let o = c.get(0).unwrap();
    assert!(o.evicted.iter().all(|at| at % 2 == 1));
    // Of these, half are used again before the hand comes back.
    for at in (0..256).step_by(4) {
        assert!(o.pages[at].resident && !o.pages[at].accessed);
        o.pages[at].accessed = true;
    }
    o.evicted.clear();
    assert_eq!(sweep(&mut c, &now, 64, Phase::Clean), 64);
    let o = c.get(0).unwrap();
    assert!(o.evicted.iter().all(|at| at % 4 == 2));
}

/// A page that the hand spared has a whole turn, even if the hand stopped
/// just after it.
#[test]
fn a_spared_page_isnt_the_next_to_go() {
    let (mut c, now) = one(640, CLEAN);
    c.get(0).unwrap().pages[63].accessed = true;
    assert_eq!(sweep(&mut c, &now, 1, Phase::Clean), 1);
    for turn in 1..10 {
        assert_eq!(sweep(&mut c, &now, 1, Phase::Clean), 1);
        assert_eq!(c.get(0).unwrap().evicted[turn], 64 * turn as u64);
    }
    assert!(c.get(0).unwrap().pages[63].resident);
}

#[test]
fn two_turns_at_most() {
    // Every page was used: the first turn clears that, and the second
    // evicts.
    let (mut c, now) = one(300, USED);
    assert_eq!(sweep(&mut c, &now, 1_000, Phase::Clean), 300);
    assert_eq!(c.get(0).unwrap().looked, 600);
    // Nothing can go, so two turns are all.
    let pinned = Page {
        pinned: true,
        ..CLEAN
    };
    let (mut c, now) = one(300, pinned);
    assert_eq!(sweep(&mut c, &now, 1_000, Phase::Clean), 0);
    assert_eq!(c.get(0).unwrap().looked, 600);
    // From the middle too.
    let (mut c, now) = one(300, CLEAN);
    sweep(&mut c, &now, 1, Phase::Clean);
    c.get(0).unwrap().pages.fill(pinned);
    assert_eq!(sweep(&mut c, &now, 1, Phase::Clean), 0);
    assert_eq!(c.get(0).unwrap().looked, 64 + 600);
}

#[test]
fn nothing_dirty_goes_in_the_clean_phase() {
    let (mut c, now) = one(200, DIRTY);
    c.get(0).unwrap().pages[150] = CLEAN;
    assert_eq!(sweep(&mut c, &now, 200, Phase::Clean), 1);
    let o = c.get(0).unwrap();
    assert_eq!((o.evicted.as_slice(), o.written.len()), (&[150][..], 0));
    // In the dirty one, each is written first, which `Fake` checks.
    assert_eq!(sweep(&mut c, &now, 120, Phase::Dirty), 120);
    let o = c.get(0).unwrap();
    assert_eq!((o.written.len(), o.resident()), (120, 79));
}

#[test]
fn a_page_that_wasnt_written_stays() {
    let (mut c, now) = one(100, DIRTY);
    c.get(0).unwrap().broken = true;
    assert_eq!(sweep(&mut c, &now, 100, Phase::Dirty), 0);
    // The kernel has them for clean now, but the object knows better.
    assert_eq!(sweep(&mut c, &now, 100, Phase::Clean), 0);
    let o = c.get(0).unwrap();
    assert_eq!(o.resident(), 100);
    o.broken = false;
    assert_eq!(sweep(&mut c, &now, 100, Phase::Dirty), 100);
}

#[test]
fn the_deadline_stops_it() {
    let (mut c, now) = one(64 * 40, DIRTY);
    let wanted = Wanted {
        pages: 1_000,
        phase: Phase::Dirty,
        until: 200,
    };
    let n = c.sweep(&wanted, || now.get());
    // A page takes 1 ms. What it had begun it ends.
    assert!((200..200 + CHUNK).contains(&n), "{n}");
    assert_eq!(c.sweep(&wanted, || now.get()), 0);
    // With nothing to write too.
    let (mut c, now) = one(6_400, USED);
    c.get(0).unwrap().look_ms = 50;
    assert_eq!(c.sweep(&wanted, || now.get()), 0);
    assert_eq!(c.get(0).unwrap().looked, 64 * 4);
    // Within a chunk too: single pages, each slow to write.
    let (mut c, now) = one(64, DIRTY);
    let o = c.get(0).unwrap();
    o.write_ms = 100;
    (0..64).step_by(2).for_each(|at| o.pages[at] = CLEAN);
    let n = c.sweep(&wanted, || now.get());
    let o = c.get(0).unwrap();
    // Two were written, and what was clean goes all the same.
    assert_eq!((n, o.written.len()), (34, 2));
}

#[test]
fn every_object_has_its_turn() {
    let now = Rc::new(Cell::new(0));
    let mut c = Clock::<Fake, 4>::new();
    let add = |c: &mut Clock<Fake, 4>, n| c.add(Fake::new(n, CLEAN, &now)).ok().unwrap();
    let (a, b, empty) = (add(&mut c, 100), add(&mut c, 200), add(&mut c, 0));
    for _ in 0..10 {
        assert_eq!(sweep(&mut c, &now, 10, Phase::Clean), 10);
    }
    let mut lost = |at| c.get(at).unwrap().evicted.len();
    // A turn is 2 looks at the first and 4 at the second, whose last has
    // only 8 pages: the sixth request took 2 more of the first.
    assert_eq!((lost(a), lost(b), lost(empty)), (32, 68, 0));
    // One that is gone stops nothing, nor does a place that is empty.
    c.get(b).unwrap().gone = true;
    c.remove(empty).unwrap();
    assert!(c.remove(empty).is_none());
    assert_eq!(sweep(&mut c, &now, 500, Phase::Clean), 68);
    c.get(a).unwrap().gone = true;
    assert_eq!(sweep(&mut c, &now, 500, Phase::Clean), 0);
    // No object at all, and no room for any.
    assert_eq!(sweep(&mut One::new(), &now, 5, Phase::Clean), 0);
    let mut none = Clock::<Fake, 0>::new();
    assert_eq!(sweep(&mut none, &now, 5, Phase::Clean), 0);
    assert!(none.add(Fake::new(1, CLEAN, &now)).is_err());
}

/// Random touches, writes, pins and requests. `Fake` checks that nothing is
/// lost and nothing in use goes, and this the rest.
#[test]
fn random_sweeps() {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    let scale = scale.and_then(|v| v.parse::<u64>().ok()).unwrap_or(1);
    let (mut all, mut short) = (0u64, 0u64);
    for seed in 1..=500 * scale.max(1) {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut below = |n: u64| {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16) % n
        };
        let now = Rc::new(Cell::new(0));
        let mut c = Clock::<Fake, 3>::new();
        for _ in 0..1 + below(3) {
            let count = below(400) as usize;
            assert!(c.add(Fake::new(count, CLEAN, &now)).is_ok());
        }
        for _ in 0..100 {
            for at in 0..3 {
                let Some(o) = c.get(at) else { continue };
                o.broken = below(20) == 0;
                (o.looked, o.calls) = (0, 0);
                for _ in 0..below(100) {
                    if o.pages.is_empty() {
                        break;
                    }
                    let page = below(o.pages.len() as u64) as usize;
                    let p = &mut o.pages[page];
                    if !p.resident {
                        *p = CLEAN;
                    }
                    p.accessed = true;
                    p.pinned = below(30) == 0;
                    if below(3) == 0 {
                        (p.dirty, p.saved) = (true, false);
                    }
                }
            }
            let wanted = Wanted {
                pages: below(200) as u32,
                phase: [Phase::Clean, Phase::Dirty][below(2) as usize],
                until: now.get() + below(300),
            };
            let before: usize = (0..3).filter_map(|o| Some(c.get(o)?.resident())).sum();
            let n = c.sweep(&wanted, || now.get());
            let left: usize = (0..3).filter_map(|o| Some(c.get(o)?.resident())).sum();
            assert_eq!(before - left, n as usize, "seed {seed}");
            assert!(n <= wanted.pages, "seed {seed}");
            let mut looked = 0;
            let mut pages = 0;
            for o in (0..3).filter_map(|o| c.get(o).map(|o| (o.looked, o.pages.len()))) {
                looked += o.0;
                pages += o.1 as u64;
            }
            assert!(looked <= 2 * pages, "seed {seed}: {looked} of {pages}");
            all += u64::from(n);
            short += u64::from(n < wanted.pages);
        }
    }
    assert!(all > 100_000 && short > 1_000, "{all}, {short}");
}

#[test]
fn registrations() {
    let now = Rc::new(Cell::new(0));
    let mut r = Registry::<Fake, 2, 1>::new();
    let (a, b) = (r.reserve().unwrap(), r.reserve().unwrap());
    assert!(a != b && a.0 != 0 && r.reserve().is_none());
    assert!(r.registered(a, 7));
    let objects = r.objects(a).unwrap();
    assert!(objects.add(Fake::new(10, CLEAN, &now)).is_ok());
    let wanted = Wanted {
        pages: 4,
        phase: Phase::Clean,
        until: 100,
    };
    let done = r.evict(a, 55, &wanted, || now.get());
    let expected = Done {
        ask: 55,
        evicted: 4,
    };
    assert_eq!(done, Some(expected));
    // It answers with nothing to evict too.
    let none = Done {
        ask: 56,
        evicted: 0,
    };
    assert_eq!(r.evict(b, 56, &wanted, || now.get()), Some(none));
    // The memory server refused the second, so there is nothing to
    // unregister.
    assert_eq!((r.end(b), r.end(a), r.end(a)), (None, Some(7), None));
    // The place's next registration isn't the old one's.
    let next = r.reserve().unwrap();
    assert!(next != a && next.0 & 0xff == a.0 & 0xff);
    assert!(r.evict(a, 57, &wanted, || now.get()).is_none());
    assert!(!r.registered(a, 8) && r.objects(a).is_none());
    assert!(r.objects(next).unwrap().get(0).is_none());
    assert!(
        r.evict(aspis_pager::registry::Key(1 << 40 | 200), 1, &wanted, || 0)
            .is_none()
    );
}
