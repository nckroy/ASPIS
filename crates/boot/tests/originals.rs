// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which originals become the bank, the store's and the rest.

use aspis_boot::originals::{BANK_MIN_BITS, Originals, pages};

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
