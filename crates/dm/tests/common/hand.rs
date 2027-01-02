// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where a person takes hold of a window with the mouse, and where it is then:
//! the slow way, with the plan's numbers written down once more.

#![allow(dead_code, reason = "not every test uses all of it")]

use aspis_dm::{
    look::{LETTERS, MOST_HIGH, MOST_WIDE, Sizes},
    windows::Area,
};

/// Where to take hold of a window: a name, the place, and which sides move, -1
/// for the left and the upper one and 1 for the others. None for all of it.
pub type Handle = (&'static str, (i32, i32), Option<(i32, i32)>);

/// With numbers that stand here once more: 4 pixels inside and outside of each
/// side, 16 along it from a corner, and a sign of 14 inside of the frame.
pub fn handles(a: &Area) -> Vec<Handle> {
    let (x, y) = (a.x + a.wide / 2, a.y + a.high / 2);
    let (right, low) = (a.right(), a.below());
    vec![
        ("title", (x, a.y + 4), None),
        ("title's end", (a.x + 4, a.y + 25), None),
        ("a box in the title", (right - 100, a.y + 14), None),
        ("left", (a.x, y), Some((-1, 0))),
        ("left inside", (a.x + 3, a.y + 16), Some((-1, 0))),
        ("left outside", (a.x - 4, low - 17), Some((-1, 0))),
        ("right", (right - 1, y), Some((1, 0))),
        ("right inside", (right - 4, y), Some((1, 0))),
        ("right outside", (right + 3, y), Some((1, 0))),
        ("above", (x, a.y), Some((0, -1))),
        ("above inside", (a.x + 16, a.y + 3), Some((0, -1))),
        ("above outside", (x, a.y - 4), Some((0, -1))),
        ("below", (x, low - 1), Some((0, 1))),
        ("below inside", (x, low - 4), Some((0, 1))),
        ("below outside", (a.x + 16, low + 3), Some((0, 1))),
        ("upper left", (a.x + 15, a.y), Some((-1, -1))),
        ("upper left down", (a.x - 1, a.y + 15), Some((-1, -1))),
        ("upper right", (right + 2, a.y - 2), Some((1, -1))),
        ("upper right along", (right - 16, a.y + 3), Some((1, -1))),
        ("lower left", (a.x + 1, low - 16), Some((-1, 1))),
        ("lower left along", (a.x + 15, low), Some((-1, 1))),
        ("lower right", (right, low), Some((1, 1))),
        ("the sign", (right - 15, low - 15), Some((1, 1))),
        ("the sign's middle", (right - 8, low - 8), Some((1, 1))),
    ]
}

/// Where a window is after that, in plain steps of one pixel: each side goes on
/// for as long as the window may.
pub fn plain(room: &Area, was: Area, sides: Option<(i32, i32)>, by: (i32, i32)) -> Area {
    let mut now = was;
    let sizes = Sizes::of(LETTERS);
    let is_fine = |a: &Area| {
        let wide = sizes.least_wide.min(room.wide)..=MOST_WIDE.min(room.wide);
        let high = sizes.least_high.min(room.high)..=MOST_HIGH.min(room.high);
        room.holds(a) && wide.contains(&a.wide) && high.contains(&a.high)
    };
    for (is_across, by) in [(true, by.0), (false, by.1)] {
        for _ in 0..by.abs() {
            let step = by.signum();
            let mut next = now;
            let (at, long) = match is_across {
                true => (&mut next.x, &mut next.wide),
                false => (&mut next.y, &mut next.high),
            };
            match sides.map(|s| if is_across { s.0 } else { s.1 }) {
                None => *at += step,
                Some(-1) => (*at, *long) = (*at + step, *long - step),
                Some(1) => *long += step,
                Some(_) => {}
            }
            if is_fine(&next) {
                now = next;
            }
        }
    }
    now
}
