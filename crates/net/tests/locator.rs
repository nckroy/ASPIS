// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The locator: the order of its answers, its bounds, and seeded runs
//! against a model that keeps everything it was told.

use std::{collections::BTreeMap, net::Ipv6Addr};

use aspis_net::locator::{FAILED_FOR, Full, LOCATIONS, Location, Locator, NODES};
use aspis_object_id::Uuid;

/// The clock's counts in a second.
const HZ: u64 = 1000;

fn authority(n: u8) -> Uuid {
    Uuid::v8_from_hash(&[n; 16])
}

fn at(host: u16) -> Location {
    let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host);
    Location::new(ip, 51515).expect("a node's address")
}

fn order(l: &Locator, node: Uuid, now: u64) -> Vec<Location> {
    let found = l.candidates(node, now);
    let all: Vec<_> = found.iter().flat_map(|c| c.iter()).collect();
    assert_eq!(found.map(|c| c.first()), all.first().copied());
    all
}

#[test]
fn a_location_is_somewhere_a_node_can_be() {
    for ip in ["::", "::1", "ff02::1", "ff0e::1", "::ffff:192.0.2.1"] {
        assert_eq!(Location::new(ip.parse().unwrap(), 1), None, "{ip}");
    }
    let ip = "fe80::1".parse().unwrap();
    assert_eq!(Location::new(ip, 0), None);
    let l = Location::new(ip, 7).unwrap();
    assert_eq!((*l.ip(), l.port()), (ip, 7));
}

#[test]
fn an_unknown_node_has_no_candidates() {
    let mut l = Locator::new(HZ);
    assert_eq!(l.candidates(authority(1), 0), None);
    // A failure at an address that nobody named makes none.
    l.failed(authority(1), at(1), 5);
    assert_eq!(l.candidates(authority(1), 5), None);
    l.configure(authority(1), at(1)).unwrap();
    assert_eq!(l.candidates(authority(2), 5), None);
}

#[test]
fn the_last_proof_comes_first_then_what_was_configured() {
    let (mut l, n) = (Locator::new(HZ), authority(1));
    l.configure(n, at(1)).unwrap();
    l.configure(n, at(2)).unwrap();
    assert_eq!(order(&l, n, 0), [at(1), at(2)]);
    l.proved(n, at(3), 10).unwrap();
    assert_eq!(order(&l, n, 10), [at(3), at(1), at(2)]);
    l.proved(n, at(2), 20).unwrap();
    assert_eq!(order(&l, n, 20), [at(2), at(3), at(1)]);
    // The same address with another port is another place.
    let port = Location::new(*at(2).ip(), 9).unwrap();
    l.proved(n, port, 30).unwrap();
    assert_eq!(order(&l, n, 30), [port, at(2), at(3), at(1)]);
}

#[test]
fn a_failure_goes_last_and_is_forgotten() {
    let (mut l, n) = (Locator::new(HZ), authority(1));
    for host in 1..=4 {
        l.configure(n, at(host)).unwrap();
    }
    l.proved(n, at(1), 5).unwrap();
    l.failed(n, at(1), 10);
    l.failed(n, at(3), 11);
    assert_eq!(order(&l, n, 11), [at(2), at(4), at(1), at(3)]);
    // It failed again, so it goes behind the other.
    l.failed(n, at(1), 12);
    assert_eq!(order(&l, n, 12), [at(2), at(4), at(3), at(1)]);
    // Every address failed: they are still worth a try.
    l.failed(n, at(2), 13);
    l.failed(n, at(4), 14);
    assert_eq!(order(&l, n, 14), [at(3), at(1), at(2), at(4)]);
    // A proof ends a failure at once.
    l.proved(n, at(4), 15).unwrap();
    assert_eq!(order(&l, n, 15), [at(4), at(3), at(1), at(2)]);
    // Time does too, to the count.
    let end = 12 + FAILED_FOR * HZ;
    assert_eq!(order(&l, n, end - 1), [at(4), at(3), at(1), at(2)][..]);
    assert_eq!(order(&l, n, end), [at(4), at(1), at(3), at(2)][..]);
    assert_eq!(order(&l, n, u64::MAX), [at(4), at(1), at(2), at(3)]);
}

#[test]
fn a_fifth_address_replaces_the_oldest_proof() {
    let (mut l, n) = (Locator::new(HZ), authority(1));
    l.configure(n, at(1)).unwrap();
    for (host, now) in [(2, 30), (3, 20), (4, 40)] {
        l.proved(n, at(host), now).unwrap();
    }
    l.proved(n, at(5), 50).unwrap();
    assert_eq!(order(&l, n, 50), [at(5), at(4), at(2), at(1)]);
    // A configured one does as well.
    l.configure(n, at(6)).unwrap();
    assert_eq!(order(&l, n, 50), [at(5), at(4), at(1), at(6)][..]);
    l.configure(n, at(7)).unwrap();
    l.configure(n, at(8)).unwrap();
    // Four configured ones leave no room.
    assert_eq!(l.configure(n, at(9)), Err(Full));
    assert_eq!(l.proved(n, at(9), 60), Err(Full));
    assert_eq!(order(&l, n, 60).len(), LOCATIONS);
    assert!(!order(&l, n, 60).contains(&at(9)));
    // One that is there can be configured and proved again.
    l.configure(n, at(8)).unwrap();
    l.proved(n, at(8), 60).unwrap();
    assert_eq!(order(&l, n, 60)[0], at(8));
}

#[test]
fn a_65th_node_replaces_the_oldest_proof() {
    let mut l = Locator::new(HZ);
    l.configure(authority(0), at(1)).unwrap();
    for n in 1..NODES as u8 {
        l.proved(authority(n), at(n.into()), 100 + u64::from(n))
            .unwrap();
    }
    // The first proved node proves itself again, so the second is oldest.
    l.proved(authority(1), at(99), 900).unwrap();
    l.proved(authority(200), at(200), 901).unwrap();
    assert_eq!(l.candidates(authority(2), 901), None);
    for n in [0, 1, 3, 63, 200] {
        assert!(l.candidates(authority(n), 901).is_some(), "{n}");
    }
}

#[test]
fn configured_nodes_are_never_replaced() {
    let mut l = Locator::new(HZ);
    for n in 0..NODES as u8 {
        l.configure(authority(n), at(n.into())).unwrap();
    }
    assert_eq!(l.configure(authority(200), at(1)), Err(Full));
    assert_eq!(l.proved(authority(200), at(1), 1), Err(Full));
    for n in 0..NODES as u8 {
        assert_eq!(order(&l, authority(n), 1), [at(n.into())]);
    }
}

#[test]
fn it_is_as_small_as_its_docs_say() {
    assert!(size_of::<Locator>() <= 20 << 10, "{}", size_of::<Locator>());
}

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % n
    }
}

/// What was said of one address, and never forgotten.
#[derive(Clone, Copy, Default, Debug)]
struct Said {
    configured: Option<u64>,
    proved: Option<u64>,
    failed: Option<u64>,
}

/// Whatever happens: a configured address is always an answer, an answer
/// was always configured or proved, the order is the one documented, and
/// what was just proved leads.
#[test]
fn seeded_runs_keep_what_was_configured() {
    for seed in 0..200 {
        let mut rng = Rng(seed);
        let mut l = Locator::new(HZ);
        let mut said: BTreeMap<(u8, u16), Said> = BTreeMap::new();
        let mut now = 0;
        for step in 0..600 {
            now += 1 + rng.below(20 * HZ);
            // More nodes and addresses than there is room for.
            let (n, host) = (rng.below(80) as u8, 1 + rng.below(6) as u16);
            let key = (n, host);
            match rng.below(8) {
                0 if step < 200 => {
                    let before = order(&l, authority(n), now);
                    if l.configure(authority(n), at(host)).is_ok() {
                        let s = said.entry(key).or_default();
                        // It is new here, whatever was said before.
                        if !before.contains(&at(host)) {
                            *s = Said::default();
                        }
                        s.configured.get_or_insert(step);
                    }
                }
                1..=4 => {
                    if l.proved(authority(n), at(host), now).is_ok() {
                        let s = said.entry(key).or_default();
                        (s.proved, s.failed) = (Some(now), None);
                        assert_eq!(order(&l, authority(n), now)[0], at(host));
                    }
                }
                _ => {
                    let here = order(&l, authority(n), now).contains(&at(host));
                    l.failed(authority(n), at(host), now);
                    if here {
                        said.get_mut(&key).expect("known").failed = Some(now);
                        let all = order(&l, authority(n), now);
                        assert_eq!(all.last(), Some(&at(host)));
                    }
                }
            }
            for n in 0..80 {
                let got = order(&l, authority(n), now);
                let of = |l: &Location| said[&(n, l.ip().segments()[7])];
                assert!(got.len() <= LOCATIONS);
                for host in 1..=6 {
                    let kept = said.get(&(n, host)).is_some_and(|s| s.configured.is_some());
                    assert!(!kept || got.contains(&at(host)), "seed {seed} step {step}");
                }
                for pair in got.windows(2) {
                    let (a, b) = (of(&pair[0]), of(&pair[1]));
                    let bad = |s: Said| s.failed.filter(|t| now - t < FAILED_FOR * HZ);
                    let fine = match (bad(a), bad(b)) {
                        (None, Some(_)) => true,
                        (Some(_), None) => false,
                        (Some(a), Some(b)) => a <= b,
                        // Two that never proved were configured.
                        (None, None) if a.proved == b.proved => a.configured < b.configured,
                        (None, None) => a.proved > b.proved,
                    };
                    assert!(fine, "seed {seed} step {step}: {got:?}");
                }
            }
        }
    }
}

#[test]
fn it_knows_an_address_with_any_port_until_it_is_given_up() {
    let mut l = Locator::new(HZ);
    assert!(!l.knows(at(1).ip()));
    l.configure(authority(1), at(1)).unwrap();
    l.proved(authority(2), at(2), 1).unwrap();
    // The port isn't part of the question, and neither is a failure.
    let other = Location::new(*at(3).ip(), 9).unwrap();
    l.proved(authority(2), other, 2).unwrap();
    l.failed(authority(2), at(2), 3);
    for host in 1..=3 {
        assert!(l.knows(at(host).ip()), "{host}");
    }
    assert!(!l.knows(at(4).ip()));
    // What isn't configured goes when there is no room.
    for host in 10..10 + LOCATIONS as u16 {
        l.proved(authority(2), at(host), host.into()).unwrap();
    }
    assert!(!l.knows(at(2).ip()) && !l.knows(at(3).ip()) && l.knows(at(1).ip()));
}

/// Who is at an address counts for a node that comes from there. One that is
/// refused after it was let in loses that, wherever it had proved itself.
#[test]
fn a_node_that_is_refused_owns_no_address() {
    let mut l = Locator::new(HZ);
    let (a, b) = (authority(1), authority(2));
    let owners = |l: &Locator, host| l.owners(at(host).ip()).collect::<Vec<_>>();
    l.configure(a, at(1)).unwrap();
    l.configure(a, at(2)).unwrap();
    l.proved(a, at(2), 1).unwrap();
    l.proved(a, at(3), 2).unwrap();
    l.proved(b, at(3), 3).unwrap();
    l.proved(b, at(4), 4).unwrap();
    assert_eq!(owners(&l, 1), [a]);
    assert_eq!(owners(&l, 3), [a, b], "two may have had one address");
    l.refused(a);
    for host in 1..=2 {
        assert!(!l.knows(at(host).ip()));
    }
    assert_eq!(owners(&l, 3), [b]);
    // What is configured is still tried, and a failure changes nothing.
    assert_eq!(order(&l, a, 5), [at(1), at(2)]);
    l.failed(a, at(1), 5);
    l.configure(a, at(1)).unwrap();
    assert!(!l.knows(at(1).ip()));
    // Where it is let in again, it is known again, and only there.
    l.proved(a, at(1), 6).unwrap();
    assert!(l.knows(at(1).ip()) && !l.knows(at(2).ip()));
    // Nothing is left of one that wasn't configured, and nothing happens
    // for one that isn't here.
    l.refused(b);
    l.refused(authority(9));
    assert_eq!(l.candidates(b, 7), None);
    assert!(!l.knows(at(3).ip()) && !l.knows(at(4).ip()));
}
