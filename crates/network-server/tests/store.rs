// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Random octets that are drawn ahead, across restores of the node, and the
//! reach that sends nothing which was made with old ones.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::net::SocketAddr;

use aspis_network_server::reach::Reach;
use aspis_network_server::rings::Ring;
use aspis_network_server::store::{BEGIN, BLOCK, BLOCKS, Filler, Source, Store};

/// A service whose octets are numbers of 8 octets that count up, so that
/// each comes once in all. A copy of the machine would count on from the same
/// number.
#[derive(Default)]
struct Entropy {
    restores: Cell<u64>,
    next: u64,
    /// It has nothing until its reseed.
    quiet: bool,
    /// It can't say how often the node was restored.
    blind: bool,
    /// So many restores come while it answers.
    meanwhile: u32,
    draws: u32,
}

impl Source for Entropy {
    fn restores(&mut self) -> Option<u64> {
        (!self.blind).then_some(self.restores.get())
    }
    fn draw(&mut self, out: &mut [u8; BLOCK]) -> bool {
        self.draws += 1;
        for word in out.chunks_mut(8) {
            self.next += 1;
            // The upper half says at which count it was drawn.
            let word_ = self.restores.get() << 32 | self.next;
            word.copy_from_slice(&word_.to_be_bytes());
        }
        if self.meanwhile > 0 {
            self.meanwhile -= 1;
            self.restores.set(self.restores.get() + 1);
        }
        !self.quiet
    }
}

fn words(octets: &[u8]) -> Vec<u64> {
    let all = octets.chunks(8);
    all.map(|w| u64::from_be_bytes(w.try_into().unwrap()))
        .collect()
}

fn fill(filler: &mut Filler<'_>, from: &mut Entropy) -> usize {
    filler.fill(from).0
}

#[test]
fn no_octet_comes_twice() {
    let store = Store::new();
    let (mut purse, mut filler) = (store.purse(), store.filler());
    let mut from = Entropy::default();
    let now = Some(0);
    let mut out = [1; 32];
    assert!(!purse.take(&mut out, now), "none was drawn yet");
    assert_eq!(out, [0; 32]);
    assert!(!purse.renew(now));
    assert_eq!(filler.fill(&mut from), (BLOCKS, true));
    assert!(
        !purse.take(&mut out, now),
        "it stays broken until it is renewed"
    );
    assert!(purse.renew(now) && purse.is_good(now));
    assert!(purse.has_emptied() && !purse.has_emptied());
    let mut seen = BTreeSet::new();
    for i in 0..1_000 {
        let mut out = vec![0; 8 * (i % 9)];
        assert!(purse.take(&mut out, now));
        for w in words(&out) {
            assert!(w != 0 && seen.insert(w), "twice, or none: {w}");
        }
        if purse.has_emptied() {
            assert!(fill(&mut filler, &mut from) > 0);
        }
    }
    // A request over the end of a block.
    let mut long = [0; 3 * BLOCK];
    assert!(purse.take(&mut long, now));
    assert!(words(&long).into_iter().all(|w| w != 0 && seen.insert(w)));
    // One draw ahead at most, whose octets wait for the next place.
    let draws = from.draws;
    assert_eq!(filler.fill(&mut from), (3, true));
    assert_eq!(filler.fill(&mut from), (0, true));
    assert_eq!(filler.fill(&mut from), (0, true));
    assert!(from.draws - draws <= 4);
}

#[test]
fn a_store_that_runs_out() {
    let store = Store::new();
    let (mut purse, mut filler) = (store.purse(), store.filler());
    let mut from = Entropy::default();
    fill(&mut filler, &mut from);
    assert!(purse.renew(Some(0)));
    let mut out = [0; BLOCK];
    for _ in 0..BLOCKS {
        assert!(purse.take(&mut out, Some(0)));
    }
    let mut last = [9; 16];
    assert!(!purse.take(&mut last, Some(0)));
    assert_eq!((last, purse.is_good(Some(0))), ([0; 16], false));
    // More of them doesn't mend what was made meanwhile.
    fill(&mut filler, &mut from);
    assert!(!purse.is_good(Some(0)) && !purse.take(&mut last, Some(0)));
    assert!(purse.renew(Some(0)) && purse.take(&mut last, Some(0)));
    // Part of a request is as good as none.
    let mut long = [9; BLOCKS * BLOCK];
    assert!(!purse.take(&mut long, Some(0)));
    assert!(long.iter().all(|o| *o == 0));
}

#[test]
fn a_restore_makes_everything_old() {
    let store = Store::new();
    let (mut purse, mut filler) = (store.purse(), store.filler());
    let mut from = Entropy::default();
    fill(&mut filler, &mut from);
    assert!(purse.renew(Some(0)));
    let mut out = [0; 32];
    assert!(purse.take(&mut out, Some(0)));
    from.restores.set(1);
    // Whoever asks first finds out: the one who sends, or the one who draws.
    assert!(!purse.is_good(Some(1)));
    assert!(!purse.take(&mut out, Some(1)));
    assert_eq!(out, [0; 32]);
    // What was drawn before it is thrown away, and makes room.
    assert!(!purse.renew(Some(1)));
    assert!(purse.has_emptied());
    from.quiet = true;
    assert_eq!(
        filler.fill(&mut from),
        (0, false),
        "it waits for the reseed"
    );
    assert!(!purse.renew(Some(1)));
    from.quiet = false;
    // One that comes while it is drawn: those octets go nowhere.
    from.meanwhile = 1;
    assert_eq!(filler.fill(&mut from), (0, false));
    assert_eq!(filler.fill(&mut from), (BLOCKS, true));
    assert!(!purse.renew(Some(1)), "it is the second by now");
    assert_eq!(fill(&mut filler, &mut from), BLOCKS);
    assert!(purse.renew(Some(2)));
    let mut all = [0; BLOCKS * BLOCK];
    assert!(purse.take(&mut all, Some(2)));
    assert!(words(&all).iter().all(|w| w >> 32 == 2), "all are new");
    // Nobody can say how often it was restored: it might have been.
    from.blind = true;
    assert_eq!(filler.fill(&mut from), (0, false));
    from.blind = false;
    fill(&mut filler, &mut from);
    assert!(purse.renew(Some(2)) && !purse.is_good(None));
    assert!(!purse.is_good(Some(2)) && !purse.renew(None));
}

/// One that waited for a place isn't put there after a restore.
#[test]
fn a_block_that_waited_is_looked_at_again() {
    let store = Store::new();
    let (mut purse, mut filler) = (store.purse(), store.filler());
    let mut from = Entropy::default();
    fill(&mut filler, &mut from);
    // It holds one more.
    assert_eq!(filler.fill(&mut from), (0, true));
    from.restores.set(1);
    assert!(!purse.renew(Some(1)));
    assert_eq!(fill(&mut filler, &mut from), BLOCKS);
    assert!(purse.renew(Some(1)));
    let mut all = [0; BLOCKS * BLOCK];
    assert!(purse.take(&mut all, Some(1)));
    assert!(words(&all).iter().all(|w| w >> 32 == 1));
}

/// Two threads, with restores in between: whatever the one gets at a count
/// was drawn at that count, and nothing comes twice.
#[test]
fn two_threads() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    static STORE: Store = Store::new();
    static RESTORES: AtomicU64 = AtomicU64::new(0);
    static ENDS: AtomicBool = AtomicBool::new(false);
    struct Shared(u64);
    impl Source for Shared {
        fn restores(&mut self) -> Option<u64> {
            Some(RESTORES.load(Ordering::SeqCst))
        }
        fn draw(&mut self, out: &mut [u8; BLOCK]) -> bool {
            for word in out.chunks_mut(8) {
                self.0 += 1;
                let w = RESTORES.load(Ordering::SeqCst) << 32 | self.0;
                word.copy_from_slice(&w.to_be_bytes());
            }
            true
        }
    }
    let other = std::thread::spawn(|| {
        let (mut filler, mut source) = (STORE.filler(), Shared(0));
        while !ENDS.load(Ordering::Relaxed) {
            filler.fill(&mut source);
            std::thread::yield_now();
        }
    });
    let mut purse = STORE.purse();
    let mut seen = BTreeSet::new();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut good = 0;
    while good < 20_000 {
        assert!(std::time::Instant::now() < end, "{good} so far");
        let now = RESTORES.load(Ordering::SeqCst);
        let mut out = [0; 32];
        if !purse.take(&mut out, Some(now)) {
            purse.renew(Some(now));
            std::thread::yield_now();
            continue;
        }
        good += 1;
        for w in words(&out) {
            assert!(w >> 32 == now && seen.insert(w), "{w:#x} at {now}");
        }
        if good % 97 == 0 {
            RESTORES.fetch_add(1, Ordering::SeqCst);
        }
    }
    ENDS.store(true, Ordering::Relaxed);
    other.join().unwrap();
}

/// What the engine has: once the node was restored, or the octets ran out,
/// nothing leaves until it has begun again.
#[test]
fn nothing_leaves_that_was_made_with_old_octets() {
    let (out, back, store) = (Ring::new(), Ring::new(), Store::new());
    let (to_net, mut from_engine) = out.split().unwrap();
    let (mut to_engine, from_net) = back.split().unwrap();
    let mut filler = store.filler();
    let mut from = Entropy::default();
    let mut reach = Reach::new(to_net, from_net, store.purse());
    let far: SocketAddr = "[2001:db8::9]:51515".parse().unwrap();
    let old: SocketAddr = "192.0.2.9:51515".parse().unwrap();
    let mut left = |n: usize| {
        let mut octets = [0; 2_048];
        for i in 0..n {
            let (to, len) = from_engine.take(&mut octets).unwrap();
            assert_eq!(
                (SocketAddr::from((to.address, to.port)), len),
                (far, 5),
                "{i}"
            );
        }
        assert!(from_engine.is_empty());
    };

    reach.transmit(far, false, b"early", Some(0));
    left(0);
    assert!(!reach.is_good(Some(0)) && !reach.wakes_net());
    fill(&mut filler, &mut from);
    assert!(reach.renew(Some(0)) && reach.wakes_filler());
    reach.transmit(far, true, b"first", Some(0));
    reach.transmit(old, true, b"an address of another kind", Some(0));
    left(1);
    assert!(reach.wakes_net() && !reach.wakes_net());

    // A restore between two datagrams of a turn.
    reach.transmit(far, false, b"known", Some(0));
    reach.transmit(far, false, b"older", Some(1));
    reach.transmit(far, false, b"older", Some(1));
    left(1);
    let mut seed = [1; 32];
    reach.random(&mut seed, Some(1));
    assert_eq!(seed, [0; 32]);
    assert!(!reach.renew(Some(1)));
    from.restores.set(1);
    fill(&mut filler, &mut from);
    reach.transmit(far, false, b"older", Some(1));
    left(0);
    assert!(reach.renew(Some(1)));
    reach.transmit(far, false, b"newer", Some(1));
    left(1);

    // Too few octets.
    let mut much = [0; BLOCKS * BLOCK - BEGIN + BLOCK];
    reach.random(&mut much, Some(1));
    reach.transmit(far, false, b"empty", Some(1));
    left(0);

    // What comes, comes whatever the octets are.
    let from = aspis_network_server::rings::Remote {
        address: "2001:db8::9".parse().unwrap(),
        port: 51_515,
        unproved: false,
    };
    to_engine.put(&from, b"hello").unwrap();
    reach.wakes_net();
    let mut buffer = vec![3; 9];
    assert_eq!(reach.receive(&mut buffer), Some(far));
    assert_eq!(buffer, b"hello");
    assert!(reach.wakes_net());
    assert_eq!(reach.receive(&mut buffer), None);
}
