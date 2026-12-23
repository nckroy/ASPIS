// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which originals become the bank, the store's and the rest.

use aspis_boot::originals::{BANK_MIN_BITS, Originals, floor, floor_of_new, pages};

fn of(pieces: &[(u8, bool)]) -> Originals<16> {
    Originals::of(pieces.iter().copied())
}

fn left(o: &Originals<16>) -> Vec<(usize, u8)> {
    o.iter().collect()
}

#[test]
fn the_bank_is_the_smallest_that_is_large_enough() {
    assert_eq!(1u64 << BANK_MIN_BITS, 32 << 20);
    let mut o = of(&[
        (26, false),
        (25, true),
        (24, false),
        (25, false),
        (25, false),
    ]);
    assert_eq!(o.take_bank(), Some((3, 25)), "RAM, and the first of two");
    assert_eq!(left(&o), [(0, 26), (2, 24), (4, 25)]);
    assert_eq!(o.take_bank(), Some((4, 25)));
    assert_eq!(o.take_bank(), Some((0, 26)));
    assert_eq!(o.take_bank(), None, "16 MiB are too few");
    assert_eq!(left(&o), [(2, 24)], "and it stays");
}

#[test]
fn the_store_gets_the_smallest_that_covers_what_it_lacks() {
    let pieces = [
        (12, false),
        (26, false),
        (20, false),
        (26, false),
        (23, true),
    ];
    let mut o = of(&pieces);
    // 256 pages are 1 MiB exactly, and one more needs a larger one.
    assert_eq!(o.clone().take_for(256), Some((2, 20)));
    assert_eq!(o.clone().take_for(257), Some((1, 26)));
    assert_eq!(o.clone().take_for(1), Some((0, 12)));
    // More than any has: the largest, and then what covers the rest.
    let mut short = 2 * pages(26) + 100;
    let mut took = Vec::new();
    while short > 0 {
        let (place, bits) = o.take_for(short).expect("enough memory");
        took.push(place);
        short = short.saturating_sub(pages(bits));
    }
    assert_eq!(took, [1, 3, 2]);
    assert_eq!(left(&o), [(0, 12)]);
    assert_eq!(o.take_for(u64::MAX), Some((0, 12)));
    assert_eq!(o.take_for(1), None);
}

#[test]
fn no_more_than_the_table_holds() {
    let o: Originals<2> = Originals::of([(12, false); 5].into_iter());
    assert_eq!(o.iter().count(), 2);
    assert_eq!((pages(12), pages(26)), (1, 16384));
}

/// Against every choice there is.
#[test]
fn what_some_originals_add_up_to() {
    let all = [
        (26, false),
        (14, false),
        (12, false),
        (14, false),
        (15, true),
        (17, false),
        (14, false),
    ];
    let o = of(&all);
    let sizes: Vec<u64> = left(&o).iter().map(|&(_, bits)| pages(bits)).collect();
    let sums: std::collections::BTreeSet<u64> = (0..1u32 << sizes.len())
        .map(|set| {
            let mine = sizes.iter().enumerate();
            mine.filter(|&(n, _)| set >> n & 1 != 0)
                .map(|(_, p)| p)
                .sum()
        })
        .collect();
    for n in (0..100).chain(pages(26) - 50..pages(26) + 100) {
        assert_eq!(o.adds_up(n), sums.contains(&n), "{n}");
    }
    assert!(!o.adds_up(u64::MAX));
    assert!(of(&[]).adds_up(0));
    assert!(!of(&[]).adds_up(1));
    assert_eq!(
        (o.at(0), o.at(4), o.at(5), o.at(99)),
        (Some(26), None, Some(17), None)
    );
}

#[test]
fn the_largest_stay() {
    let left = |n: usize| {
        let mut o = of(&[12, 26, 17, 26, 26, 14].map(|bits| (bits, false)));
        o.keep_largest(n);
        self::left(&o)
    };
    assert_eq!(left(0), []);
    // The first ones on a tie, each where it was.
    assert_eq!(left(2), [(1, 26), (3, 26)]);
    assert_eq!(left(4), [(1, 26), (2, 17), (3, 26), (4, 26)]);
    assert_eq!(left(100).len(), 6);
}

/// Without a memory server the root server keeps what its own threads need.
/// With one it also keeps 64 pages for each of 32 jobs, and a job that starts
/// may have its own 64 of those.
#[test]
fn what_the_root_servers_lending_leaves() {
    assert_eq!((floor(false), floor(true)), (1_024, 1_024 + 32 * 64));
    for asked in [0, 1, 63, 64, 65, 500, u64::MAX] {
        assert_eq!(floor_of_new(false, asked), 1_024, "{asked}");
        let of_its_own = asked.min(64);
        assert_eq!(floor_of_new(true, asked), 3_072 - of_its_own, "{asked}");
    }
}
