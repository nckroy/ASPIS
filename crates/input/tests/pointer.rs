// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pointer stays on the screen, whatever a device says, against the same
//! sums in 128 bits.

mod common;

use aspis_input::pointer::{Moves, Pointer, Range};
use common::{Rng, seeds};

/// Numbers where sums go wrong, and any others.
fn number(rng: &mut Rng) -> i32 {
    match rng.below(4) {
        0 => rng.pick(&[i32::MIN, i32::MIN + 1, -1, 0, 1, i32::MAX - 1, i32::MAX]),
        1 => i32::try_from(rng.below(65)).unwrap() - 32,
        _ => rng.next() as i32,
    }
}

fn size(rng: &mut Rng) -> u32 {
    match rng.below(3) {
        0 => rng.pick(&[0, 1, 2, u32::MAX - 1, u32::MAX]),
        1 => rng.pick(&[800, 600, 1024, 768, 1920, 1080]),
        _ => rng.next() as u32,
    }
}

fn axis(moves: Option<(i32, i32)>, at: u32, value: i32, size: u32) -> u32 {
    let last = i128::from(size.max(1)) - 1;
    let to = match moves {
        None => i128::from(at) + i128::from(value),
        Some((min, max)) => {
            let (min, max) = (i128::from(min), i128::from(max));
            let from_min = i128::from(value).clamp(min, max) - min;
            // To the nearest pixel.
            (2 * from_min * last + (max - min)) / (2 * (max - min))
        }
    };
    u32::try_from(to.clamp(0, last)).unwrap()
}

#[test]
fn it_never_leaves_the_screen() {
    for seed in seeds(20_000) {
        let mut rng = Rng(seed.0);
        let (mut width, mut height) = (size(&mut rng), size(&mut rng));
        let mut pointer = Pointer::new(width, height);
        assert_eq!(pointer.at(), (width.max(1) / 2, height.max(1) / 2));
        for _ in 0..30 {
            let (x, y) = pointer.at();
            if rng.one_in(8) {
                (width, height) = (size(&mut rng), size(&mut rng));
                pointer.resize(width, height);
                let edge = |at: u32, size: u32| at.min(size.max(1) - 1);
                assert_eq!(pointer.at(), (edge(x, width), edge(y, height)));
                continue;
            }
            let (min, max) = (number(&mut rng), number(&mut rng));
            let (moves, range) = match Range::new(min, max) {
                Some(range) if rng.one_in(2) => {
                    let moves = Moves::Absolute { x: range, y: range };
                    (moves, Some((min, max)))
                }
                _ => (Moves::Relative, None),
            };
            let value = number(&mut rng);
            if rng.one_in(2) {
                pointer.x(moves, value);
                assert_eq!(pointer.at(), (axis(range, x, value, width), y));
            } else {
                pointer.y(moves, value);
                assert_eq!(pointer.at(), (x, axis(range, y, value, height)));
            }
        }
    }
}

/// QEMU's tablet, whose range is 0 to 0x7FFF, reaches each corner.
#[test]
fn a_tablet_reaches_each_corner() {
    let range = Range::new(0, 0x7fff).unwrap();
    let tablet = Moves::Absolute { x: range, y: range };
    let mut pointer = Pointer::new(1024, 768);
    for (x, y, at) in [
        (0, 0, (0, 0)),
        (0x7fff, 0, (1023, 0)),
        (0, 0x7fff, (0, 767)),
        (0x7fff, 0x7fff, (1023, 767)),
        (0x8000, -1, (1023, 0)),
    ] {
        pointer.x(tablet, x);
        pointer.y(tablet, y);
        assert_eq!(pointer.at(), at);
    }
}

#[test]
fn a_range_has_two_positions() {
    assert_eq!(Range::new(0, 0), None);
    assert_eq!(Range::new(1, 0), None);
    assert!(Range::new(i32::MIN, i32::MAX).is_some());
}
