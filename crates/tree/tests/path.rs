// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Paths and prefixes (ADR 0084, rule 1), against the same operations on
//! strings of `0` and `1`.

mod common;

use aspis_tree::{Path, Prefix};
use common::{
    Rng,
    model::{bits, octets},
};

#[test]
fn a_tree_number_is_at_most_15() {
    for tree in 0..=u8::MAX {
        let path = Path::new(tree, [7; 32]);
        assert_eq!(path.is_some(), tree <= 15);
        if let Some(path) = path {
            assert_eq!(path.tree(), tree);
            assert_eq!(path.octets()[0], tree);
            assert_eq!(path.octets()[1..], [7; 32]);
            assert_eq!(Path::from_octets(path.octets()), Some(path));
        }
        let mut raw = [0; 33];
        raw[0] = tree;
        assert_eq!(Path::from_octets(raw).is_some(), tree <= 15);
        assert_eq!(Prefix::from_octets(8, raw).is_some(), tree <= 15);
    }
}

#[test]
fn bits_count_from_the_first_octets_most_significant() {
    let mut rng = Rng(0x7061_7468);
    for _ in 0..200 {
        let path = rng.path();
        let text = bits(path.as_octets());
        for (n, c) in text.chars().enumerate() {
            assert_eq!(path.bit(n as u16), c == '1');
        }
        assert!(!path.bit(264) && !path.bit(u16::MAX));
    }
}

#[test]
fn common_is_the_first_bit_that_differs() {
    let mut rng = Rng(0x636f_6d6d);
    for _ in 0..200 {
        let a = rng.path();
        assert_eq!(a.common(&a), 264);
        for n in 4..264u16 {
            // The same up to bit n, another bit n, and anything after it.
            let mut text = bits(a.as_octets()).into_bytes();
            text[usize::from(n)] ^= 1;
            for c in &mut text[usize::from(n) + 1..] {
                *c = b'0' + rng.below(2) as u8;
            }
            let b = Path::from_octets(octets(std::str::from_utf8(&text).unwrap())).unwrap();
            assert_eq!(a.common(&b), n);
            assert_eq!(b.common(&a), n);
            // The order is the tree's, from left to right.
            assert_eq!(a < b, b.bit(n));
        }
    }
}

#[test]
fn a_prefix_has_one_form() {
    let mut rng = Rng(0x7072_6566);
    for _ in 0..50 {
        let path = rng.path();
        let other = rng.path();
        let text = bits(path.as_octets());
        for n in 0..=264u16 {
            let prefix = Prefix::new(&path, n).unwrap();
            assert_eq!(prefix.bits(), n);
            assert_eq!(prefix.octets(), octets(&text[..usize::from(n)]));
            assert_eq!(prefix.first().octets(), prefix.octets());
            assert_eq!(Prefix::from_octets(n, prefix.octets()), Some(prefix));
            assert!(prefix.covers(&path) && prefix.covers(prefix.first()));
            assert_eq!(prefix.covers(&other), path.common(&other) >= n);
            // Any bit after its end is refused.
            for m in n.max(4)..264 {
                let mut raw = prefix.octets();
                raw[usize::from(m / 8)] |= 0x80 >> (m % 8);
                assert_eq!(Prefix::from_octets(n, raw), None, "{n} bits, bit {m}");
            }
        }
        assert_eq!(Prefix::whole(&path), Prefix::new(&path, 264).unwrap());
        for n in [265, 272, u16::MAX] {
            assert_eq!(Prefix::new(&path, n), None);
            assert_eq!(Prefix::from_octets(n, path.octets()), None);
        }
    }
}

#[test]
fn a_prefix_sorts_before_what_it_covers() {
    let path = Path::new(3, [0x80; 32]).unwrap();
    let prefix = |n| Prefix::new(&path, n).unwrap();
    assert!(prefix(16) < prefix(17) && prefix(17) < prefix(264));
    // By place first, then by length.
    let later = Prefix::new(&Path::new(4, [0; 32]).unwrap(), 8).unwrap();
    assert!(prefix(264) < later);
}

#[test]
fn a_prefixs_last_path_and_overlaps() {
    let mut rng = Rng(0x6c61_7374);
    let text = |p: &Prefix| bits(p.as_octets())[..usize::from(p.bits())].to_string();
    let (mut overlap, mut apart) = (0, 0);
    for _ in 0..2_000 {
        let path = rng.path();
        let a = Prefix::new(&path, rng.below(265) as u16).unwrap();
        // A path's first four bits are 0 whatever a prefix leaves open.
        let last = format!("{:0<4}", text(&a));
        let last = Path::from_octets(octets(&format!("{last:1<264}"))).unwrap();
        assert_eq!(a.last(), last);
        assert!(a.covers(&last) && *a.first() <= path && path <= last);
        // Another that shares some of the bits.
        let mut near = path.octets();
        near[1 + rng.below(32) as usize] ^= 1 << rng.below(8);
        let near = Path::from_octets(near).unwrap();
        let b = Prefix::new(&near, rng.below(265) as u16).unwrap();
        let (ta, tb) = (text(&a), text(&b));
        let want = ta.starts_with(&tb) || tb.starts_with(&ta);
        assert_eq!((a.overlaps(&b), b.overlaps(&a)), (want, want));
        *(if want { &mut overlap } else { &mut apart }) += 1;
    }
    assert!(overlap > 200 && apart > 200, "{overlap}, {apart}");
}
