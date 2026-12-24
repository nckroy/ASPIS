// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The storage server's client of the entropy service, over the call runtime
//! on the fake kernel, with the false service of `aspis-random`'s tests: whole
//! starts, one after the other; a session that is lost, which is no restore,
//! and a restore, which is one; and how long a start takes when the service
//! is silent, late, or dies in the middle.

// The service, as a client's tests have it.
#[path = "../../random/tests/common/mod.rs"]
mod common;

use std::{
    cell::{Cell, RefCell},
    fmt,
    rc::Rc,
};

use aspis_random::{Heard, SEED_LEN};
use aspis_session::{Kernel, testing::Thread};
use aspis_storage::{
    calls::{
        CLOSES_MS, ENTROPY_MS, HOLD_MS, OPERATION_MS, READY_WITHIN_MS, SEED_MS, START_ENTROPY_MS,
    },
    disk::Line,
    entropy::Entropy,
    prefixes::{Prefixes, RENEW_MS, Watch},
    start::{
        End, PATIENCE_MS, Process, Random, Seed, SeedSink, Unanswered, Waits, begin, exchange_seed,
    },
    testing::{Page, Rooms},
};
use aspis_store::{Answer, Error, Source, format::MIN_BLOCKS, testing::SimDisk};
use common::{Asked, Drawn, T, View, World};

/// What a start may take over its limits: the ends of sessions, and a look at
/// the signs.
const OVER_MS: u64 = CLOSES_MS + ENTROPY_MS;

type Client<'l> = Entropy<'static, 'l, Thread, View>;

fn client<'l>(w: &World, line: &'l Line) -> Client<'l> {
    Entropy::new(&w.client.caller(), w.grant, "storage", w.view(), line)
}

/// The process: the node's clock, whose count is a millisecond, and a log.
#[derive(Clone)]
struct Host {
    k: Thread,
    lines: Rc<RefCell<Vec<String>>>,
}

impl Host {
    fn new(w: &World) -> Host {
        assert_eq!(T.hz, 1_000);
        Host {
            k: w.client.k.clone(),
            lines: Rc::default(),
        }
    }
}

impl Process for Host {
    fn now_ms(&mut self) -> u64 {
        self.k.now()
    }

    fn sleep_ms(&mut self, ms: u64) {
        self.k.sleep_until(self.k.now() + ms);
    }

    fn log(&mut self, line: fmt::Arguments<'_>) {
        self.lines.borrow_mut().push(line.to_string());
    }
}

/// A service whose gate is open, and that draws what no other boot's does.
/// The first octets of a draw, which are a prefix, are the generation and the
/// count of restores.
fn world(boot: u64) -> World {
    let w = World::new();
    w.c.open();
    w.c.generation.set(1_000 * boot);
    w.c.reseed();
    w.c.drawn.set(1_000 * boot);
    w
}

/// What a start came to, and how long it took.
struct Up {
    formatted: bool,
    seed: Result<Seed, Error>,
    kept: Option<[u8; SEED_LEN]>,
}

/// One start of the server, with the seed's exchange, in which `sink` hands
/// the seed in.
fn start_with<S: SeedSink>(
    w: &World,
    disk: &mut SimDisk,
    page: &mut Page,
    sink: impl FnOnce(&Client<'_>) -> S,
) -> Result<Up, End> {
    let mut rooms = Rooms::new(MIN_BLOCKS);
    let line = Line::new();
    let entropy = client(w, &line);
    let mut host = Host::new(w);
    let begun = begin(
        disk,
        rooms.room(),
        page.handed(),
        &entropy,
        &line,
        &mut host,
    )?;
    let mut store = begun.store;
    line.turn();
    let mut sink = sink(&entropy);
    let seed = exchange_seed(&mut store, &mut sink, &mut &entropy, &mut host);
    Ok(Up {
        formatted: begun.formatted,
        seed,
        kept: store.seed().copied(),
    })
}

/// The service itself, for as long as the test runs.
struct Itself<'w>(&'w World, Line);

impl SeedSink for Itself<'_> {
    fn submit(&mut self, seed: &[u8; SEED_LEN], within_ms: u64) -> Result<Heard, Unanswered> {
        (&client(self.0, &self.1)).submit(seed, within_ms)
    }
}

fn start(w: &World, disk: &mut SimDisk, page: &mut Page) -> Result<Up, End> {
    start_with(w, disk, page, |_| Itself(w, Line::new()))
}

/// Each boot hands in the seed that the last one kept, before it draws the
/// next, and gives back all that it got.
#[test]
fn one_boot_after_the_other() {
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut page = Page::new(None, true);
    let mut last = None;
    for boot in 1..5 {
        let w = world(boot);
        w.c.bits();
        let up = start(&w, &mut disk, &mut page).unwrap();
        assert_eq!((up.formatted, up.seed), (boot == 1, Ok(Seed::New)));
        let handed: Vec<Vec<u8>> = last.iter().map(|s: &[u8; SEED_LEN]| s.to_vec()).collect();
        assert_eq!(*w.c.seeds.borrow(), handed, "boot {boot}");
        let kept = up.kept.unwrap();
        let drawn = Drawn::of(&kept);
        assert_eq!(
            (drawn.number / 1_000, drawn.seeds),
            (boot, u64::from(boot > 1))
        );
        last = Some(kept);
        // The key is from physical noise, and nothing else is.
        assert_eq!(w.c.count(Asked::GeneratePr), usize::from(boot == 1));
        // The signs were fetched once, on the one session.
        let fetched = [Asked::WaitPoints, Asked::WatchPoints].map(|a| w.c.count(a));
        assert_eq!(fetched, [1, 1]);
        w.check();
        page.reboot(&mut disk);
    }
}

/// A copy of the computer has the same answer. So a key whose answer was on
/// its way when the computer was restored is drawn again.
#[test]
fn a_key_from_before_a_restore_is_drawn_again() {
    let w = world(1);
    w.c.bits();
    w.c.late.set(200);
    let c = w.c.clone();
    let from = w.node.now();
    w.node.at(from + 100, move || c.restore());
    let c = w.c.clone();
    w.node.at(from + 1_500, move || {
        c.reseed();
        c.bits();
    });
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut page = Page::new(None, true);
    let up = start(&w, &mut disk, &mut page).unwrap();
    assert_eq!((up.formatted, up.seed), (true, Ok(Seed::New)));
    let key = Drawn::of(&page.key().unwrap());
    assert_eq!(key.restores, 1, "a key that a copy has too");
    assert!(w.c.count(Asked::GeneratePr) > 1);
    w.check();
}

/// Asks in a turn of its own.
fn ask(source: &mut impl Source, line: &Line) -> Answer {
    line.turn();
    source.ask(Some(5))
}

/// A session that is over takes the signs with it. The next look has them
/// again, on a new one, and nothing was restored: the volume goes on.
#[test]
fn a_lost_session_is_no_restore() {
    let w = world(1);
    let line = Line::new();
    let entropy = client(&w, &line);
    let host = Host::new(&w);
    let mut source = Prefixes::begun(&entropy, host.clone(), &line).unwrap();
    assert!(matches!(source.ask(None), Answer::New(_)));
    for _ in 0..5 {
        w.ends_sessions();
        // Nobody has noticed, and the old signs still hold.
        assert_eq!(ask(&mut source, &line), Answer::Keep);
        w.node.pass(RENEW_MS);
        w.c.reseed();
        let answer = ask(&mut source, &line);
        assert!(matches!(answer, Answer::New(_)), "{answer:?}");
        assert_eq!(ask(&mut source, &line), Answer::Keep);
    }
    assert!(host.lines.borrow().is_empty(), "{:?}", host.lines);
    // Once for the first, and once for each that was lost.
    assert_eq!(w.c.count(Asked::WatchPoints), 6);
    drop(source);
    drop(entropy);
    w.check();
}

/// The look has a second in each turn, and one try. Then there is no answer,
/// and that is what stops a volume.
#[test]
fn the_signs_are_fetched_once_in_a_turn() {
    let w = world(1);
    let line = Line::new();
    let entropy = client(&w, &line);
    let mut e = &entropy;
    assert_eq!(e.restores(), Some(0));
    w.ends_sessions();
    line.turn();
    e.generate(&mut [0; 32], 1_000).unwrap();
    // The old session's signs are gone, and nobody gives new ones.
    w.stops();
    for _ in 0..3 {
        line.turn();
        let from = w.node.now();
        for _ in 0..50 {
            assert_eq!(e.restores(), None);
            assert_eq!((e.generation(), e.reseeds()), (0, u64::MAX));
        }
        let took = w.node.now() - from;
        assert!((ENTROPY_MS..=OVER_MS).contains(&took), "{took} ms");
    }
    // Without a count the wait takes a second, and not all that it may.
    let from = w.node.now();
    w.answers();
    e.await_reseed(u64::MAX, HOLD_MS);
    assert_eq!(w.node.now() - from, 1_000);
    line.turn();
    assert_eq!(e.restores(), Some(0));
    drop(entropy);
    w.check();
}

/// After a restore the volume waits for the reseed, and goes on with a prefix
/// from after it. If none comes, it stops, within the time that a turn has.
#[test]
fn a_restore_holds_the_volume() {
    for reseeds in [true, false] {
        let w = world(1);
        let line = Line::new();
        let entropy = client(&w, &line);
        let host = Host::new(&w);
        let mut source = Prefixes::begun(&entropy, host.clone(), &line).unwrap();
        assert!(matches!(source.ask(None), Answer::New(_)));
        w.c.restore();
        // The session goes at the same time.
        w.ends_sessions();
        let from = w.node.now();
        if reseeds {
            let c = w.c.clone();
            w.node.at(from + 4_000, move || c.reseed());
        }
        let answer = ask(&mut source, &line);
        let took = w.node.now() - from;
        if reseeds {
            let Answer::New(prefix) = answer else {
                panic!("{answer:?}");
            };
            assert_eq!(prefix[8], 1, "a prefix from before the restore");
            assert_eq!(took, 4_000);
        } else {
            assert_eq!(answer, Answer::Stop);
            assert!((HOLD_MS..=HOLD_MS + OVER_MS).contains(&took), "{took} ms");
        }
    }
}

/// The client that the server serves may be in a hurry. The server's own calls
/// aren't.
#[test]
fn no_clients_deadline_cuts_a_call_short() {
    let w = world(1);
    w.c.bits();
    let line = Line::new();
    let entropy = client(&w, &line);
    let mut e = &entropy;
    let now = w.node.now();
    let _serving = w.client.k.serve(Some(now + 1));
    w.c.takes.set(700);
    assert_eq!(e.generate(&mut [0; 32], 1_000), Ok(()));
    w.c.takes.set(700);
    assert_eq!(e.generate_pr(&mut [0; 32], 1_000), Ok(()));
    assert_eq!(e.restores(), Some(0));
    assert_eq!(e.submit(&[7; SEED_LEN], 1_000), Ok(Heard::Mixed));
    // It has one already, and says so. That is an answer.
    assert_eq!(e.submit(&[8; SEED_LEN], 1_000), Ok(Heard::Dropped));
    assert_eq!(w.c.seeds.borrow().len(), 2);
}

/// A refusal says what the service waits for. All else is no answer.
#[test]
fn what_each_refusal_means() {
    let w = World::new();
    let line = Line::new();
    let entropy = client(&w, &line);
    let mut e = &entropy;
    let mut out = [9; 32];
    let not = |waits| Err(Unanswered::NotYet(waits));
    assert_eq!(e.generate(&mut out, 1_000), not(Waits::Gate));
    assert_eq!(out, [0; 32]);
    w.c.open();
    assert_eq!(e.generate_pr(&mut out, 1_000), not(Waits::Physical));
    w.c.restore();
    assert_eq!(e.generate(&mut out, 1_000), not(Waits::Reseed));
    w.c.reseed();
    assert_eq!(e.generate(&mut [0; 513], 1_000), Err(Unanswered::Gone));
    w.c.short.set(1);
    assert_eq!(e.generate(&mut out, 1_000), Err(Unanswered::Gone));
    w.stops();
    let from = w.node.now();
    assert_eq!(e.generate(&mut out, 1_000), Err(Unanswered::Gone));
    assert_eq!((w.node.now() - from, out), (1_000, [0; 32]));
}

/// How long a start took that did all of what it does with the service.
fn time(w: &World, disk: &mut SimDisk, page: &mut Page) -> (Result<Up, End>, u64) {
    let from = w.node.now();
    let up = start(w, disk, page);
    (up, w.node.now() - from)
}

/// The start of a volume, and of one that is there.
fn both(mut each: impl FnMut(SimDisk, Page, bool)) {
    each(SimDisk::new(MIN_BLOCKS), Page::new(None, true), true);
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut page = Page::new(None, true);
    let w = world(90);
    w.c.bits();
    start(&w, &mut disk, &mut page).unwrap();
    page.reboot(&mut disk);
    each(disk, page, false);
}

/// A silent service ends a start in time, and nothing was written.
#[test]
fn a_silent_service_ends_a_start() {
    both(|mut disk, mut page, _| {
        let w = world(1);
        w.stops();
        let events = disk.events();
        let (up, took) = time(&w, &mut disk, &mut page);
        assert!(matches!(up.map(drop), Err(End::NoEntropy(_))));
        assert_eq!(disk.events(), events);
        assert!(took <= PATIENCE_MS + OVER_MS, "{took} ms");
        assert!(took + OPERATION_MS + SEED_MS < READY_WITHIN_MS);
    });
}

/// A service that refuses for 29 s still lets a start come through, in time.
#[test]
fn a_late_service_is_waited_for() {
    both(|mut disk, mut page, new| {
        let w = World::new();
        let c = w.c.clone();
        w.node.at(w.node.now() + 29_000, move || {
            c.open();
            c.generation.set(2_000);
            c.reseed();
            c.bits();
        });
        let (up, took) = time(&w, &mut disk, &mut page);
        let up = up.unwrap();
        assert_eq!((up.formatted, up.seed), (new, Ok(Seed::New)));
        assert!((29_000..=PATIENCE_MS + OVER_MS).contains(&took), "{took}");
    });
}

/// The signs are fetched again at each try of a start, not only at the first
/// one. Here the first one gets no answer, or finds that the session has ended
/// between two draws, and the service is back a moment later. A start that
/// kept to its first answer would try in vain until its patience was over.
#[test]
fn a_start_fetches_the_signs_again() {
    /// The service, whose sessions end once, right after the first draw that
    /// isn't the volume's key.
    struct Ends<'e, 'l>(&'e Client<'l>, &'e World, &'e Cell<bool>);
    impl Random for Ends<'_, '_> {
        fn generate_pr(&mut self, out: &mut [u8], within_ms: u64) -> Result<(), Unanswered> {
            { self.0 }.generate_pr(out, within_ms)
        }
        fn generate(&mut self, out: &mut [u8], within_ms: u64) -> Result<(), Unanswered> {
            let answer = { self.0 }.generate(out, within_ms);
            if !self.2.replace(true) {
                self.1.ends_sessions();
                // The client learns of it from its next call.
                let _ = { self.0 }.generate(&mut [0; 32], 1_000);
            }
            answer
        }
    }
    impl Watch for Ends<'_, '_> {
        fn generation(&mut self) -> u64 {
            { self.0 }.generation()
        }
        fn restores(&mut self) -> Option<u64> {
            { self.0 }.restores()
        }
        fn reseeds(&mut self) -> u64 {
            { self.0 }.reseeds()
        }
        fn await_reseed(&mut self, past: u64, within_ms: u64) {
            { self.0 }.await_reseed(past, within_ms);
        }
    }
    const SOON_MS: u64 = 6_000;
    const { assert!(SOON_MS < PATIENCE_MS / 4) };
    both(|disk, page, new| {
        // No answer to the first fetch, and then the service is there.
        let mut disk_1 = SimDisk::from_image(disk.image().clone());
        let mut page_1 = page.clone();
        let w = Rc::new(world(1 + u64::from(new)));
        w.c.bits();
        w.stops();
        let again = w.clone();
        let when = w.node.now() + ENTROPY_MS + 500;
        w.node.at(when, move || again.answers());
        let (up, took) = time(&w, &mut disk_1, &mut page_1);
        assert_eq!(up.unwrap().formatted, new);
        assert!(took <= SOON_MS, "{took} ms");

        // The session ends between two draws.
        let (mut disk, mut page) = (disk, page);
        let w = world(3 + u64::from(new));
        w.c.bits();
        let line = Line::new();
        let entropy = client(&w, &line);
        let ended = Cell::new(false);
        let mut rooms = Rooms::new(MIN_BLOCKS);
        let mut host = Host::new(&w);
        let from = w.node.now();
        let begun = begin(
            &mut disk,
            rooms.room(),
            page.handed(),
            Ends(&entropy, &w, &ended),
            &line,
            &mut host,
        );
        assert_eq!(begun.unwrap().formatted, new);
        assert!(ended.get());
        let took = w.node.now() - from;
        assert!(took <= SOON_MS, "{took} ms");
    });
}

/// The two halves of the seed's exchange share their time, whichever of them
/// is slow, and also if the service dies between them. The volume keeps its
/// seed then, and the start goes on.
#[test]
fn the_exchange_has_one_limit() {
    /// A service that takes so long over the seed, and then maybe is gone.
    struct Slow<'w, 'l>(Itself<'w>, u64, bool, &'l RefCell<u64>);
    impl SeedSink for Slow<'_, '_> {
        fn submit(&mut self, seed: &[u8; SEED_LEN], within_ms: u64) -> Result<Heard, Unanswered> {
            let Slow(Itself(w, line), takes, dies, from) = self;
            *from.borrow_mut() = w.node.now();
            let r = (&client(w, line)).submit(seed, within_ms);
            // The answer was that long on its way.
            w.node.pass(*takes);
            if *dies {
                w.stops();
            }
            r
        }
    }
    const { assert!(SEED_MS < START_ENTROPY_MS, "or a call alone is in time") };
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut page = Page::new(None, true);
    let w = world(1);
    w.c.bits();
    let mut last = start(&w, &mut disk, &mut page).unwrap().kept;
    for (boot, takes, dies, new) in [
        (2, 0, true, false),
        (3, SEED_MS - 100, true, false),
        (4, SEED_MS, false, false),
        (5, 2 * SEED_MS, false, false),
        (6, SEED_MS - 100, false, true),
        (7, 0, false, true),
    ] {
        page.reboot(&mut disk);
        let w = world(boot);
        let from = RefCell::new(0);
        let up = start_with(&w, &mut disk, &mut page, |_| {
            Slow(Itself(&w, Line::new()), takes, dies, &from)
        });
        let up = up.unwrap();
        let took = w.node.now() - from.take();
        assert_eq!(up.seed == Ok(Seed::New), new, "boot {boot}: {:?}", up.seed);
        assert_eq!(up.kept != last, new, "boot {boot}");
        assert!(
            took <= SEED_MS.max(takes) + CLOSES_MS,
            "boot {boot}: {took} ms"
        );
        last = up.kept;
    }
    // A service that is silent from the first half on takes no longer.
    page.reboot(&mut disk);
    let w = world(8);
    let from = RefCell::new(0);
    let up = start_with(&w, &mut disk, &mut page, |_| {
        w.stops();
        from.replace(w.node.now());
        Itself(&w, Line::new())
    });
    assert_eq!(up.unwrap().seed, Ok(Seed::Kept(Unanswered::Gone)));
    let took = w.node.now() - from.take();
    assert!(took <= SEED_MS + CLOSES_MS, "{took} ms");
}
