// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where windows go, one rule after another, and in seeded runs in which every
//! window's place is held against the screen after each step.

mod common;
#[path = "common/hand.rs"]
mod hand;

use aspis_dm::{
    limits::WINDOWS,
    look::{BLUE, BROWN, GREEN, LETTERS, RED, Sizes},
    windows::{Area, Change, Holds, Side, Sides, Windows},
};
use common::{Reached, Rng, runs};
use hand::{handles, plain};

/// What the arrows do.
const SIZE: Change = Change::Size(Sides::LOWER_RIGHT);

const SIZES: Sizes = Sizes::of(LETTERS);
const BAR: i32 = SIZES.bar;
const BOTTOM: i32 = SIZES.bottom;
const LARGE: i32 = SIZES.large;
const LEAST_WIDE: i32 = SIZES.least_wide;
const LEAST_HIGH: i32 = SIZES.least_high;

fn screen() -> Windows {
    Windows::new(1024, 768)
}

/// So many pads.
fn with(n: u32) -> (Windows, Vec<u32>) {
    let mut windows = screen();
    let numbers = (0..n).map(|pad| windows.open(Holds::Pad(pad)).unwrap());
    let numbers = numbers.collect();
    (windows, numbers)
}

fn focus(windows: &Windows) -> Option<u32> {
    windows.focus().map(|w| w.number)
}

fn area(windows: &Windows, number: u32) -> Area {
    windows.get(number).unwrap().area
}

fn stack(windows: &Windows) -> Vec<u32> {
    windows.iter().map(|w| w.number).collect()
}

#[test]
fn the_first_two_lie_beside_each_other() {
    let (windows, numbers) = with(2);
    let places = [(0, LARGE), (LARGE, 1024 - LARGE)];
    for (number, (x, wide)) in numbers.into_iter().zip(places) {
        assert_eq!(area(&windows, number), Area::new(x, 30, wide, 708));
        assert!(windows.is_clear(number));
    }
    // A screen that is too narrow has one column.
    let mut narrow = Windows::new(800, 600);
    let one = narrow.open(Holds::Pad(1)).unwrap();
    assert_eq!(area(&narrow, one), Area::new(0, 30, 800, 540));
}

/// Of windows that lie on each other every title can be read.
#[test]
fn many_leave_each_others_titles_free() {
    let (windows, numbers) = with(WINDOWS as u32);
    assert_eq!(numbers.len(), 16);
    for number in &numbers {
        let own = area(&windows, *number);
        for other in windows.shown().filter(|w| w.number > *number) {
            let title = Area::new(own.x, own.y, own.wide, 26);
            assert!(!title.meets(&other.area), "{number} {}", other.number);
        }
    }
    let mut windows = windows;
    assert_eq!(windows.open(Holds::Console), None);
}

#[test]
fn pairs_go_around_by_order_of_making() {
    let (mut windows, numbers) = with(5);
    let pair = |windows: &Windows, n: u32| windows.get(n).unwrap().pair;
    let pairs: Vec<_> = numbers.iter().map(|n| pair(&windows, *n)).collect();
    assert_eq!(pairs, [BROWN, GREEN, RED, BLUE, BROWN]);
    // A closed one's pair doesn't come sooner, and the console takes the next.
    windows.close(numbers[1]);
    let console = windows.open_behind(Holds::Console).unwrap();
    assert_eq!(pair(&windows, console), GREEN);
    // Another login begins anew.
    windows.close_all();
    let first = windows.open(Holds::Pad(9)).unwrap();
    assert_eq!(pair(&windows, first), BROWN);
    assert!(first > console, "no number is used again");
}

#[test]
fn what_comes_by_itself_lies_behind() {
    let mut windows = screen();
    let console = windows.open_behind(Holds::Console).unwrap();
    assert_eq!(focus(&windows), Some(console));
    let pad = windows.open(Holds::Pad(1)).unwrap();
    windows.close(console);
    let console = windows.open_behind(Holds::Console).unwrap();
    assert_eq!(stack(&windows), [console, pad]);
    assert_eq!(focus(&windows), Some(pad));
}

#[test]
fn the_focus_goes_around_and_never_to_a_hidden_one() {
    let (mut windows, n) = with(4);
    assert_eq!(focus(&windows), Some(n[3]));
    windows.go_on(false);
    assert_eq!(focus(&windows), Some(n[0]));
    windows.go_on(true);
    assert_eq!(focus(&windows), Some(n[3]));
    windows.hide(n[3]);
    assert_eq!(focus(&windows), Some(n[2]));
    windows.go_on(false);
    assert_eq!(focus(&windows), Some(n[0]));
    windows.go_to(n[3]);
    assert_eq!(focus(&windows), Some(n[0]));
    windows.hide(n[1]);
    let hidden: Vec<_> = windows.hidden().iter().map(|w| w.number).collect();
    assert_eq!(hidden, [n[1], n[3]]);
    assert_eq!(windows.last_hidden().unwrap().number, n[1]);
    windows.show(n[3]);
    assert_eq!(focus(&windows), Some(n[3]));
    assert_eq!(stack(&windows).last(), Some(&n[3]));
    for n in n {
        windows.close(n);
    }
    assert_eq!(focus(&windows), None);
    windows.go_on(false);
    assert_eq!(focus(&windows), None);
}

/// Nobody types into a window that can't be seen at all.
#[test]
fn the_focus_brings_only_what_is_wholly_covered_to_the_front() {
    let (mut windows, n) = with(3);
    windows.fill(n[1]);
    windows.pop(n[1]);
    assert!(!windows.is_seen(n[0]));
    windows.go_to(n[0]);
    assert_eq!(stack(&windows), [n[2], n[1], n[0]]);
    // Now a part of the second one is free.
    windows.go_to(n[1]);
    assert_eq!(stack(&windows), [n[2], n[1], n[0]]);
    assert!(windows.is_seen(n[1]) && !windows.is_clear(n[1]));
}

/// A window that ends up wholly under others loses the focus to the topmost
/// one, however that came about.
#[test]
fn what_is_wholly_covered_has_no_focus() {
    // The third lies in the first one's column, lower down.
    let (mut windows, n) = with(3);
    windows.push(n[2]);
    assert!(!windows.is_seen(n[2]));
    assert_eq!(focus(&windows), Some(n[1]));
    // The second one is still seen behind the others, and keeps it.
    windows.push(n[1]);
    assert_eq!(focus(&windows), Some(n[1]));
    // Made small, and moved under another one.
    let (mut windows, n) = with(2);
    windows.go_to(n[0]);
    windows.begin(n[0], SIZE);
    windows.go(-10_000, -10_000);
    windows.end(true);
    assert_eq!(focus(&windows), Some(n[0]));
    windows.begin(n[0], Change::Move);
    windows.go(LARGE + 10, 50);
    windows.end(true);
    assert!(!windows.is_seen(n[0]));
    assert_eq!(focus(&windows), Some(n[1]));
    // It comes back with the focus.
    windows.go_on(false);
    assert_eq!(focus(&windows), Some(n[0]));
    assert!(windows.is_seen(n[0]));
}

#[test]
fn one_window_fills_the_room_and_goes_back() {
    let (mut windows, n) = with(2);
    let before = area(&windows, n[1]);
    windows.fill(n[1]);
    assert_eq!(area(&windows, n[1]), windows.room());
    windows.resize(1280, 800);
    assert_eq!(area(&windows, n[1]), Area::new(0, 30, 1280, 740));
    windows.resize(1024, 768);
    windows.fill(n[1]);
    assert_eq!(area(&windows, n[1]), before);
    // Whatever is moved no longer fills the room.
    windows.fill(n[1]);
    windows.begin(n[1], SIZE);
    windows.go(-100, 0);
    windows.end(true);
    assert!(!windows.get(n[1]).unwrap().is_full());
}

#[test]
fn a_window_stays_until_its_new_place_is_kept() {
    let (mut windows, n) = with(1);
    let before = area(&windows, n[0]);
    windows.begin(n[0], Change::Move);
    windows.go(50, 10);
    let hollow = windows.hollow().unwrap();
    assert_eq!(area(&windows, n[0]), before);
    // It is as high as the room, so it can't go down.
    assert_eq!(hollow.area, Area { x: 50, ..before });
    windows.end(false);
    assert_eq!((area(&windows, n[0]), windows.hollow()), (before, None));

    windows.begin(n[0], SIZE);
    windows.go(-10_000, -10_000);
    let least = Area::new(before.x, before.y, LEAST_WIDE, LEAST_HIGH);
    assert_eq!(windows.hollow().unwrap().area, least);
    windows.end(true);
    windows.begin(n[0], Change::Move);
    windows.go(10_000, 10_000);
    windows.end(true);
    let last = Area::new(1024 - LEAST_WIDE, 738 - LEAST_HIGH, LEAST_WIDE, LEAST_HIGH);
    assert_eq!(area(&windows, n[0]), last);
    // At the edge it grows no further, and its corner stays.
    windows.begin(n[0], SIZE);
    windows.go(10, 10);
    assert_eq!(windows.hollow().unwrap().area, last);
}

/// Whether anything of a window is seen, found pixel by pixel.
fn seen(windows: &Windows, number: u32, step: usize) -> bool {
    let own = area(windows, number);
    (own.y..own.below()).step_by(step).any(|y| {
        (own.x..own.right())
            .step_by(step)
            .any(|x| windows.at(x, y).is_some_and(|w| w.number == number))
    })
}

fn check(windows: &Windows, (wide, high): (i32, i32), what: &str) {
    let Sizes { bar, bottom, .. } = *windows.sizes();
    let room = Area::new(0, bar, wide, (high - bar - bottom).max(1));
    for w in windows.iter() {
        assert!(room.holds(&w.area) && !w.area.is_empty(), "{what}: {w:?}");
    }
    if let Some(hollow) = windows.hollow() {
        assert!(room.holds(&hollow.area), "{what}: {hollow:?}");
    }
    let any = windows.shown().next().is_some();
    assert_eq!(windows.focus().is_some(), any, "{what}");
    if let Some(w) = windows.focus() {
        // Or somebody would type into the dark.
        assert!(windows.is_seen(w.number), "{what}: {w:?} is covered");
    }
    assert!(windows.iter().count() <= WINDOWS);
}

#[test]
fn no_run_brings_a_window_outside() {
    let mut reached = Reached::default();
    for seed in 0..runs(200) {
        let mut r = Rng(seed);
        let screens = [
            (1024, 768),
            (1280, 800),
            (640, 480),
            (3840, 2160),
            (300, 200),
        ];
        let mut size = *r.pick(&screens);
        let mut windows = Windows::new(size.0, size.1);
        for step in 0..200 {
            let all: Vec<u32> = windows.iter().map(|w| w.number).collect();
            let one = if all.is_empty() { 7 } else { *r.pick(&all) };
            let by = |r: &mut Rng| r.below(4001) as i32 - 2000;
            let had = focus(&windows);
            let what = match r.below(16) {
                0..=2 => match windows.open(Holds::Pad(step)) {
                    Some(_) => "open",
                    None => "too many",
                },
                3 if r.one_in(4) => {
                    windows.open_behind(Holds::Console);
                    "behind"
                }
                3 => {
                    windows.close(one);
                    "close"
                }
                4 => {
                    windows.hide(one);
                    "hide"
                }
                5 => {
                    windows.show(one);
                    "show"
                }
                6 => {
                    windows.pop(one);
                    "pop"
                }
                7 => {
                    windows.push(one);
                    "push"
                }
                8 => {
                    windows.fill(one);
                    "fill"
                }
                9 => {
                    let change = *r.pick(&[Change::Move, SIZE]);
                    windows.begin(one, change);
                    "begin"
                }
                10 | 11 => {
                    let (right, down) = (by(&mut r), by(&mut r));
                    windows.go(right, down);
                    "go"
                }
                12 => {
                    windows.end(r.one_in(2));
                    "end"
                }
                13 if r.one_in(4) => {
                    size = *r.pick(&screens);
                    windows.resize(size.0, size.1);
                    "resize"
                }
                13 if r.one_in(4) => {
                    windows.set_sizes(Sizes::on(size, r.below(50) as i32));
                    "letters"
                }
                13 => {
                    windows.go_to(one);
                    "go to"
                }
                14 if r.one_in(50) => {
                    windows.close_all();
                    "close all"
                }
                _ => {
                    windows.go_on(r.one_in(2));
                    "go on"
                }
            };
            reached.add(what);
            check(&windows, size, what);
            if let Some(had) = had
                && windows.focus().is_some_and(|w| w.number != had)
                && windows.get(had).is_some_and(|w| !w.is_hidden())
                && !windows.is_seen(had)
            {
                reached.add(format!("covered by {what}"));
            }
        }
        // The slow way agrees, on a screen that is small enough for it.
        if size.0 <= 300 {
            for w in windows.shown() {
                assert_eq!(windows.is_seen(w.number), seen(&windows, w.number, 1));
            }
            reached.add("looked at each pixel");
        }
    }
    reached.all(
        20,
        &[
            "open",
            "too many",
            "behind",
            "close",
            "hide",
            "show",
            "pop",
            "push",
            "fill",
            "begin",
            "go",
            "end",
            "resize",
            "letters",
            "close all",
            "covered by push",
            "covered by resize",
            "looked at each pixel",
        ],
    );
}

/// Which sides move, as the plain model has them.
fn sides(change: Change) -> Option<(i32, i32)> {
    let of = |side| match side {
        Side::First => -1,
        Side::Last => 1,
        Side::Neither => 0,
    };
    match change {
        Change::Move => None,
        Change::Size(sides) => Some((of(sides.across), of(sides.down))),
    }
}

/// The topmost window at a place decides, and the strip outside of a window is
/// there only where no other one lies.
#[test]
fn a_press_takes_hold_of_the_topmost_window() {
    let mut windows = screen();
    let low = windows.open(Holds::Pad(1)).unwrap();
    let top = windows.open(Holds::Pad(2)).unwrap();
    // The upper one lies inside of the lower one.
    for (number, to) in [
        (low, Area::new(100, 100, 600, 500)),
        (top, Area::new(300, 200, 300, 200)),
    ] {
        for (change, by) in [
            (SIZE, (-5_000, -5_000)),
            (Change::Move, (-5_000, -5_000)),
            (Change::Move, (to.x, to.y - BAR)),
            (SIZE, (to.wide - LEAST_WIDE, to.high - LEAST_HIGH)),
        ] {
            windows.begin(number, change);
            windows.go(by.0, by.1);
            windows.end(true);
        }
        assert_eq!(area(&windows, number), to);
    }
    let taken = |windows: &Windows, (x, y)| windows.grip(x, y).map(|(n, c)| (n, sides(c)));
    for (number, to) in [(low, area(&windows, low)), (top, area(&windows, top))] {
        for (name, at, wanted) in handles(&to) {
            // Beside the upper one is the text of the lower one.
            let is_beside = number == top && !to.has(at.0, at.1);
            let wanted = (!is_beside).then_some((number, wanted));
            assert_eq!(taken(&windows, at), wanted, "{number} {name}");
        }
    }
    // One pixel further there is nothing to take hold of.
    let of = area(&windows, top);
    let (right, below) = (of.right(), of.below());
    for at in [
        (of.x + 4, of.y + 26),
        (right - 5, of.y + 26),
        (right - 16, below - 5),
        (right - 5, below - 16),
        (of.x + 4, below - 5),
        (99 - 4, 300),
        (700 + 4, 300),
        (300, 99 - 4),
        (300, 600 + 4),
    ] {
        assert_eq!(taken(&windows, at), None, "{at:?}");
    }
    // Neither in the bar nor in the row at the bottom.
    windows.fill(top);
    assert_eq!(taken(&windows, (500, BAR - 1)), None);
    assert_eq!(taken(&windows, (500, 768 - BOTTOM)), None);
    assert_eq!(taken(&windows, (500, BAR)), Some((top, Some((0, -1)))));
    // A hidden one isn't there.
    windows.hide(top);
    windows.hide(low);
    assert_eq!(taken(&windows, (100, 300)), None);
}

/// A window that is hidden, closed or gone with its login is no longer dragged,
/// and what the mouse does then is nobody's. Another one's end changes nothing.
#[test]
fn what_goes_away_is_let_go() {
    type Way = (&'static str, bool, fn(&mut Windows, [u32; 2]));
    let ways: [Way; 5] = [
        ("hidden", true, |w, [one, _]| w.hide(one)),
        ("closed", true, |w, [one, _]| w.close(one)),
        ("all closed", true, |w, _| w.close_all()),
        ("another hidden", false, |w, [_, two]| w.hide(two)),
        ("another closed", false, |w, [_, two]| w.close(two)),
    ];
    for (what, ends, way) in ways {
        let (mut windows, n) = with(2);
        let was = area(&windows, n[0]);
        windows.take(n[0], SIZE, (700, 700));
        windows.drag((600, 600));
        way(&mut windows, [n[0], n[1]]);
        assert_eq!(windows.hollow().is_none(), ends, "{what}");
        windows.drag((500, 500));
        assert_eq!(windows.hollow().is_none(), ends, "{what}");
        windows.end(true);
        if let Some(w) = windows.get(n[0]) {
            assert_eq!(w.area == was, ends, "{what}");
        }
    }
}

/// Windows that are dragged about by chance on the three sizes of a screen that
/// people have, against the plain model that goes pixel by pixel. **What was
/// passed on the way makes no difference.**
#[test]
fn the_mouse_agrees_with_a_plain_model() {
    let mut reached = Reached::default();
    for seed in 0..runs(150) {
        let mut r = Rng(0xd7a6 + seed);
        let (wide, high) = *r.pick(&[(1024, 768), (1280, 1024), (1920, 1200)]);
        let mut windows = Windows::new(wide, high);
        let count = 1 + r.below(5) as u32;
        for pad in 0..count {
            windows.open(Holds::Pad(pad)).unwrap();
        }
        let room = Area::new(0, BAR, wide, high - BAR - BOTTOM);
        assert_eq!(windows.room(), room);
        for _ in 0..40 {
            let numbers = stack(&windows);
            let number = *r.pick(&numbers);
            if r.one_in(12) {
                windows.fill(number);
            }
            let (_, from, _) = *r.pick(&handles(&area(&windows, number)));
            let Some((number, change)) = windows.grip(from.0, from.1) else {
                reached.add("nothing there");
                continue;
            };
            let was = area(&windows, number);
            let was_full = windows.get(number).unwrap().is_full();
            windows.go_to(number);
            windows.take(number, change, from);
            let mut to = from;
            for _ in 0..1 + r.below(6) {
                to = match r.below(4) {
                    // Off the screen as well.
                    0 => (r.below(6_000) as i32 - 2_000, r.below(6_000) as i32 - 2_000),
                    1 => (from.0, to.1),
                    _ => (
                        from.0 + r.below(200) as i32 - 100,
                        from.1 + r.below(200) as i32 - 100,
                    ),
                };
                windows.drag(to);
                // The arrows have no part in it.
                windows.go(7, 7);
                let hollow = windows.hollow().unwrap();
                let by = (to.0 - from.0, to.1 - from.1);
                let wanted = match change {
                    Change::Move if was_full => was,
                    _ => plain(&room, was, sides(change), by),
                };
                assert_eq!(hollow.area, wanted, "{seed}: {change:?} {was:?} {by:?}");
                assert_eq!(area(&windows, number), was);
                check(&windows, (wide, high), "a drag");
            }
            let to = windows.hollow().unwrap().area;
            let keeps = !r.one_in(4);
            windows.end(keeps);
            assert_eq!(area(&windows, number), if keeps { to } else { was });
            assert_eq!(
                windows.get(number).unwrap().is_full(),
                was_full && area(&windows, number) == was
            );
            check(&windows, (wide, high), "the end of a drag");
            reached.add(format!("{:?}", sides(change)));
            reached.add(if keeps { "kept" } else { "given up" });
            if was_full {
                reached.add("a full one");
            }
        }
    }
    reached.all(
        20,
        &[
            "None",
            "Some((-1, -1))",
            "Some((-1, 0))",
            "Some((-1, 1))",
            "Some((0, -1))",
            "Some((0, 1))",
            "Some((1, -1))",
            "Some((1, 0))",
            "Some((1, 1))",
            "a full one",
            "given up",
            "kept",
            "nothing there",
        ],
    );
}
