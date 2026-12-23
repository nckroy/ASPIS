// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The sweep over simulated objects, whose pages the kernel would keep, and
//! the registrations.

use aspis_pager::clock::{CHUNK, Clock, Object, Pages, Phase, RUN, Wanted};
use aspis_pager::registry::{Done, Key, Registry};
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
    /// When each of those went.
    went: Vec<u64>,
    written: Vec<u64>,
    /// The write-back of this page fails, once.
    fails_at: Option<u64>,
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
            went: Vec::new(),
            written: Vec::new(),
            fails_at: None,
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
        let range = self.range(first, count);
        let fails = self
            .fails_at
            .is_some_and(|at| range.contains(&(at as usize)));
        let broken = self.broken || fails;
        self.fails_at = self.fails_at.filter(|_| !fails);
        for at in range {
            let p = &mut self.pages[at];
            assert!(p.resident && (p.dirty || !p.saved), "nothing to write");
            p.dirty = false;
            if !broken {
                p.saved = true;
                self.written.push(at as u64);
            }
        }
        !broken
    }

    fn evict(&mut self, first: u64, count: u32) {
        for at in self.range(first, count) {
            let p = &mut self.pages[at];
            if p.resident && !p.dirty && !p.pinned {
                assert!(p.saved, "page {at} is lost");
                assert!(!p.accessed, "page {at} was in use");
                *p = Page::default();
                self.evicted.push(at as u64);
                self.went.push(self.now.get());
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

/// On a disk where a page takes 40 ms, a step of 64 pages takes 2.6 s. Those
/// that needn't be written are free at once, and the others after each run.
/// The pages of a run that failed stay, and no others.
#[test]
fn what_is_safe_goes_at_once() {
    let wanted = Wanted {
        pages: CHUNK,
        phase: Phase::Dirty,
        until: 1_000_000,
    };
    let (mut c, now) = one(64, DIRTY);
    let o = c.get(0).unwrap();
    o.write_ms = 40;
    // The clean ones are the last in the chunk.
    o.pages[56..].fill(CLEAN);
    o.fails_at = Some(20);
    let mut sweep = c.begin(wanted);
    c.step(&mut sweep, || now.get());
    assert_eq!(sweep.evicted(), 48);
    let o = c.get(0).unwrap();
    let run = u64::from(RUN);
    for (page, went) in o.evicted.iter().zip(&o.went) {
        let after = match page {
            56.. => 0,
            page => (page / run + 1) * run * 40,
        };
        // The last run is a short one.
        assert_eq!(*went, after.min(56 * 40), "page {page}");
    }
    assert_eq!(o.evicted.len(), 48);
    let stay = (run..2 * run).all(|page| o.pages[page as usize].resident);
    assert!(stay, "a page that isn't safe went");
    // They are still the only copies, and go once they are written.
    assert_eq!(c.sweep(&wanted, || now.get()), RUN);
    assert_eq!(c.get(0).unwrap().resident(), 0);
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
    assert!(a != b && r.reserve().is_none());
    assert_eq!(r.number(a), None);
    assert!(r.registered(a, 7));
    assert_eq!((r.number(a), r.number(b)), (Some(7), None));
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
    assert!(next != a && next.value() & 0xff == a.value() & 0xff);
    assert!(r.evict(a, 57, &wanted, || now.get()).is_none());
    assert!(!r.registered(a, 8) && r.objects(a).is_none());
    assert!(r.objects(next).unwrap().get(0).is_none());
    let none = Key::from_value(Key::MARK | 1 << 40 | 200).unwrap();
    assert!(r.evict(none, 1, &wanted, || 0).is_none());
}

/// The memory server's request comes on a badge that the call runtime takes
/// for the kernel's kind. The bare value would be no badge at all, and the
/// request would be dropped.
#[test]
fn a_key_travels_in_a_kernel_badge() {
    use aspis_call::badge::{Badge, BadgeKind};
    let mut r = Registry::<Fake, 3, 1>::new();
    for _ in 0..5 {
        let keys = [(); 3].map(|()| r.reserve().unwrap());
        for key in keys {
            let badge = Badge::kernel(key.value()).expect("a value that fits");
            let Some(BadgeKind::Kernel(value)) = badge.kind() else {
                panic!("{badge:?}");
            };
            assert_eq!(Key::from_value(value), Some(key));
            assert!(r.registered(key, 1));
            assert_eq!(Badge(key.value()).kind(), None);
            r.end(key);
        }
    }
    // The values of a server's other kernel badges, with the bit clear.
    for other in [0, 5, 0xffff, Key::MARK - 1] {
        assert_eq!(Key::from_value(other), None);
    }
    assert_eq!(Key::from_value(u64::MAX), None);
}

// A step at a time.

/// Each step looks at one chunk at most, and all of them do what one sweep
/// does.
#[test]
fn steps_do_what_a_sweep_does() {
    for (page, phase) in [
        (CLEAN, Phase::Clean),
        (USED, Phase::Clean),
        (DIRTY, Phase::Dirty),
        (DIRTY, Phase::Clean),
    ] {
        let (mut whole, now) = one(1_000, page);
        let wanted = Wanted {
            pages: 700,
            phase,
            until: 1_000_000,
        };
        let evicted = whole.sweep(&wanted, || now.get());
        let (mut c, now) = one(1_000, page);
        let mut sweep = c.begin(wanted);
        let mut looked = 0;
        for steps in 1.. {
            assert!(steps <= 2 * 1_000 / 64 + 3, "too many steps");
            let over = c.step(&mut sweep, || now.get());
            let now_looked = c.get(0).unwrap().looked;
            assert!(now_looked - looked <= CHUNK.into());
            looked = now_looked;
            if let Some(n) = over {
                assert_eq!(n, evicted);
                break;
            }
        }
        let (a, b) = (whole.get(0).unwrap(), c.get(0).unwrap());
        assert_eq!((&a.evicted, &a.written), (&b.evicted, &b.written));
        assert_eq!(a.looked, b.looked);
        // One that is over stays so.
        assert_eq!(c.step(&mut sweep, || 2_000_000), Some(evicted));
    }
}

/// Between two steps the objects may change, and the time may run out.
#[test]
fn a_sweep_outlives_its_objects() {
    let now = Rc::new(Cell::new(0));
    let mut c = Clock::<Fake, 2>::new();
    let a = c.add(Fake::new(200, CLEAN, &now)).ok().unwrap();
    c.add(Fake::new(200, CLEAN, &now)).ok().unwrap();
    let wanted = Wanted {
        pages: 400,
        phase: Phase::Clean,
        until: 100,
    };
    let mut sweep = c.begin(wanted);
    assert_eq!(c.step(&mut sweep, || 0), None);
    c.remove(a).unwrap();
    assert_eq!(c.step(&mut sweep, || 0), None);
    assert_eq!(c.step(&mut sweep, || 100), Some(128));
    let mut sweep = c.begin(wanted);
    c.remove(1).unwrap();
    assert_eq!(c.step(&mut sweep, || 0), Some(0));
}

#[test]
fn open_requests_take_turns() {
    let now = Rc::new(Cell::new(0));
    let mut r = Registry::<Fake, 3, 1>::new();
    let keys = [(); 3].map(|()| r.reserve().unwrap());
    for key in keys {
        let objects = r.objects(key).unwrap();
        assert!(objects.add(Fake::new(640, CLEAN, &now)).is_ok());
    }
    let wanted = |pages| Wanted {
        pages,
        phase: Phase::Clean,
        until: 1_000,
    };
    assert!(!r.has_work() && r.step(|| 0).is_none());
    assert!(r.begin(keys[0], 1, wanted(128)));
    assert!(r.begin(keys[2], 2, wanted(64)));
    assert!(r.has_work());
    let done = |ask, evicted| Done { ask, evicted };
    assert_eq!(r.step(|| 0), None);
    let so_far = [0, 1, 2].map(|at| r.evicted(keys[at]));
    assert_eq!(so_far, [Some(64), None, Some(0)]);
    assert_eq!(r.step(|| 0), Some((keys[2], done(2, 64))));
    // A second request means that the memory server gave up the first.
    assert!(r.begin(keys[0], 3, wanted(64)));
    assert_eq!(r.step(|| 0), Some((keys[0], done(3, 64))));
    assert!(!r.has_work());
    // So does one that is served at once.
    assert!(r.begin(keys[0], 7, wanted(64)));
    assert_eq!(r.evict(keys[0], 8, &wanted(64), || 0), Some(done(8, 64)));
    assert!(!r.has_work());
    // One whose time is over is answered, and one of a registration that
    // has ended isn't.
    assert!(r.begin(keys[0], 4, wanted(64)));
    assert_eq!(r.step(|| 1_000), Some((keys[0], done(4, 0))));
    assert!(r.begin(keys[1], 5, wanted(64)));
    r.end(keys[1]);
    assert!(!r.has_work() && !r.begin(keys[1], 6, wanted(1)));
    let mut none = Registry::<Fake, 0, 1>::new();
    assert!(none.reserve().is_none() && none.step(|| 0).is_none());
}
