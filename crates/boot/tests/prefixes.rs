// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The stock of request-ID prefixes, over a service that is paused, that
//! fails and that comes back.

use std::collections::BTreeSet;

use aspis_boot::ENTRIES;
use aspis_boot::badge::{grant_number, own_grant_numbers, place_grant_numbers};
use aspis_boot::manifest::consts::MAX_GRANTS;
use aspis_boot::prefixes::{Draw, Gate, LOW, OCTETS, Prefix, Prefixes, RETRY_MS, STOCK};
use aspis_startup_block::{SPAWN_TAG, spawn_prefix};

/// How the service answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Is {
    Well,
    /// It refuses, as in the pause after a restore.
    Paused,
    /// Some octets came, and then it failed.
    Broken,
}

/// Draws octets that never repeat, until it is told to.
struct Service {
    is: Is,
    n: u64,
    /// The lengths that it was asked for.
    asked: Vec<usize>,
    now: u64,
    /// How long a request takes that brings nothing.
    takes: u64,
}

impl Service {
    fn new() -> Service {
        Service {
            is: Is::Well,
            n: 0,
            asked: Vec::new(),
            now: 1_000,
            takes: 0,
        }
    }
}

impl Draw for Service {
    fn draw(&mut self, out: &mut [u8]) -> bool {
        self.asked.push(out.len());
        let all = out.len() / 8;
        let good = match self.is {
            Is::Well => all,
            Is::Paused => {
                self.now += self.takes;
                return false;
            }
            Is::Broken => all / 2,
        };
        for p in out.as_chunks_mut::<8>().0.iter_mut().take(good) {
            self.n += 1;
            *p = (self.n.wrapping_mul(0x9e37_79b9_7f4a_7c15)).to_be_bytes();
        }
        self.is == Is::Well
    }

    fn now_ms(&self) -> u64 {
        self.now
    }
}

fn is_tagged(p: &Prefix) -> bool {
    p.starts_with(&SPAWN_TAG)
}

/// Before the gate, and without one, a prefix is the spawn's number, and
/// nobody asks the service.
#[test]
fn tagged_until_the_gate() {
    for gate in [Gate::None, Gate::Closed] {
        let (mut p, mut s) = (Prefixes::NEW, Service::new());
        for n in 1..100u32 {
            p.look(gate, &mut s);
            let got = p.next(n.into(), gate, &mut s);
            assert_eq!(got, Some(spawn_prefix(n)));
        }
        assert_eq!(p.next(0, gate, &mut s), None, "the root server's own");
        assert_eq!(p.next(1 << 32, gate, &mut s), None);
        assert!(s.asked.is_empty());
    }
}

/// The stock is filled as the gate opens, before anything starts, and again
/// when a start finds half of it gone.
#[test]
fn the_stock_is_filled_in_time() {
    let (mut p, mut s) = (Prefixes::NEW, Service::new());
    p.look(Gate::Open, &mut s);
    assert_eq!((p.left(), &s.asked[..]), (STOCK, &[OCTETS][..]));
    p.look(Gate::Open, &mut s);
    for left in (LOW..STOCK).rev() {
        assert!(p.next(1, Gate::Open, &mut s).is_some());
        assert_eq!(p.left(), left);
    }
    assert_eq!(s.asked.len(), 1);
    assert!(p.next(1, Gate::Open, &mut s).is_some());
    assert_eq!(s.asked, [OCTETS, OCTETS / 2]);
    assert_eq!(p.left(), STOCK - 1);
}

/// 100 starts for each way that the service can change: a pause at each
/// start, for each length, with a service that fails or refuses, and with
/// starts that come at once or with time between. Every start that the stock
/// can serve goes on. No prefix comes twice, and none after the gate is a
/// number.
#[test]
fn a_hundred_starts() {
    const STARTS: usize = 100;
    let bad = [Is::Paused, Is::Broken].into_iter();
    for (bad, apart) in bad.flat_map(|b| [(b, 0), (b, RETRY_MS)]) {
        for from in 0..STARTS {
            for length in [1, LOW, LOW + 1, STOCK, STARTS] {
                let (mut p, mut s) = (Prefixes::NEW, Service::new());
                let mut given = BTreeSet::new();
                let mut failed = 0;
                for n in 0..STARTS {
                    let is_bad = (from..from + length).contains(&n);
                    s.is = if is_bad { bad } else { Is::Well };
                    s.now += apart;
                    let before = p.left();
                    let asked = s.asked.len();
                    let got = p.next(n as u64 + 1, Gate::Open, &mut s);
                    // Twice only when the first brought nothing, and the
                    // start has none.
                    let twice = is_bad && before == 0;
                    assert!(s.asked.len() - asked <= 1 + usize::from(twice));
                    let Some(got) = got else {
                        assert!(is_bad && before == 0, "start {n} failed");
                        failed += 1;
                        continue;
                    };
                    assert!(!is_tagged(&got), "a number after the gate");
                    assert_ne!(got, [0; 8]);
                    assert!(given.insert(got), "start {n} has another's prefix");
                }
                // A stock that is there lasts for more than half of itself,
                // whenever the pause begins.
                if from > 0 && length <= LOW {
                    assert_eq!(failed, 0, "{bad:?} from {from} for {length}");
                }
            }
        }
    }
}

/// A gate that closes again, since the service's run has ended, leaves the
/// stock. The service isn't asked meanwhile, and no number comes back.
#[test]
fn no_number_after_the_gate() {
    let (mut p, mut s) = (Prefixes::NEW, Service::new());
    s.is = Is::Paused;
    p.look(Gate::Open, &mut s);
    assert_eq!(p.next(1, Gate::Open, &mut s), None, "the stock is empty");
    assert_eq!(p.next(2, Gate::Closed, &mut s), None);
    assert_eq!(p.next(3, Gate::None, &mut s), None);
    s.is = Is::Well;
    assert!(p.next(4, Gate::Open, &mut s).is_some());
    let asked = s.asked.len();
    for left in (0..STOCK - 1).rev() {
        let got = p.next(5, Gate::Closed, &mut s).unwrap();
        assert!(!is_tagged(&got));
        assert_eq!(p.left(), left);
    }
    assert_eq!(p.next(6, Gate::Closed, &mut s), None);
    assert_eq!(s.asked.len(), asked);
}

/// The first request fails, since the service is slow or has stopped for a
/// moment, and nothing starts for a while. The stock is filled all the same,
/// before a restore stops the service. So the starts after that go on.
#[test]
fn a_first_request_in_vain_is_made_again() {
    let (mut p, mut s) = (Prefixes::NEW, Service::new());
    s.is = Is::Paused;
    s.takes = 2_000;
    assert_eq!(p.due(Gate::Closed), None);
    assert_eq!(p.due(Gate::Open), Some(0));
    p.look(Gate::Open, &mut s);
    assert_eq!((p.left(), s.asked.len(), s.now), (0, 1, 3_000));
    // The root server looks at every step. It rests in between.
    let next = s.now + RETRY_MS;
    for _ in 0..1_000 {
        assert_eq!(p.due(Gate::Open), Some(next));
        p.look(Gate::Open, &mut s);
    }
    assert_eq!(s.asked.len(), 1);
    s.now = next - 1;
    p.look(Gate::Open, &mut s);
    assert_eq!(s.asked.len(), 1);
    // In vain once more, and then the service is well.
    s.now = next;
    p.look(Gate::Open, &mut s);
    assert_eq!((p.left(), s.asked.len()), (0, 2));
    s.is = Is::Well;
    s.now = p.due(Gate::Open).unwrap();
    p.look(Gate::Open, &mut s);
    assert_eq!((p.left(), s.asked.len()), (STOCK, 3));
    assert_eq!(p.due(Gate::Open), None);
    s.is = Is::Paused;
    for _ in 0..STOCK {
        assert!(p.next(1, Gate::Open, &mut s).is_some());
    }
}

/// A stock that is low is filled without a start, and a start that finds
/// some there doesn't wait for a service that just failed.
#[test]
fn a_low_stock_is_filled_without_a_start() {
    let (mut p, mut s) = (Prefixes::NEW, Service::new());
    p.look(Gate::Open, &mut s);
    s.is = Is::Paused;
    for _ in 0..STOCK - LOW + 5 {
        assert!(p.next(1, Gate::Open, &mut s).is_some());
    }
    assert_eq!((p.left(), s.asked.len()), (LOW - 5, 2));
    s.is = Is::Well;
    s.now = p.due(Gate::Open).unwrap();
    p.look(Gate::Open, &mut s);
    assert_eq!((p.left(), s.asked.len()), (STOCK - 5, 3));
}

/// What looks like no prefix, like a number, or like one that is there
/// doesn't go into the stock.
#[test]
fn odd_octets_are_left_out() {
    struct Odd(u32);
    impl Draw for Odd {
        fn draw(&mut self, out: &mut [u8]) -> bool {
            self.0 += 1;
            out.fill(0);
            out[8..16].copy_from_slice(&spawn_prefix(7));
            for at in [16, 24, 40] {
                out[at..at + 8].copy_from_slice(b"the same");
            }
            true
        }

        fn now_ms(&self) -> u64 {
            0
        }
    }
    let (mut p, mut s) = (Prefixes::NEW, Odd(0));
    p.look(Gate::Open, &mut s);
    assert_eq!((p.left(), s.0), (1, 1));
}

/// A prefix that was given is in the stock no more.
#[test]
fn what_is_given_is_gone() {
    let (mut p, mut s) = (Prefixes::NEW, Service::new());
    let got = p.next(1, Gate::Open, &mut s).unwrap();
    let shown = |p: &Prefixes, of: &Prefix| format!("{p:?}").contains(&format!("{of:?}"));
    assert!(!shown(&p, &got));
    let next = p.next(2, Gate::Open, &mut s).unwrap();
    assert!(!shown(&p, &next));
}

/// The root server's own grant has a number that no entry's has, and so have those
/// that dm mints.
#[test]
fn the_root_servers_grant_is_its_own() {
    let entries = (0..ENTRIES).flat_map(|c| (0..MAX_GRANTS as usize).map(move |g| (c, g)));
    let all: BTreeSet<_> = entries.map(|(c, g)| grant_number(c, g).unwrap()).collect();
    assert!(own_grant_numbers().all(|n| n > 0 && !all.contains(&n)));
    assert_eq!(own_grant_numbers().count(), 3);
    let places: BTreeSet<_> = place_grant_numbers().collect();
    assert_eq!(places.len(), 4);
    assert!(all.is_disjoint(&places));
    assert!(own_grant_numbers().all(|n| !places.contains(&n)));
    // One more than the last entry's, so that no later entry's is one of these.
    assert!(places.first() > all.last());
}
