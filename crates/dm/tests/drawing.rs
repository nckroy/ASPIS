// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What dm sends to Display SVG, and how much of it: one change of a surface at
//! a time, at most 30 a second, and small ones. `stage.rs` stops any test in
//! which dm sends a second change before the first has its answer, or goes past
//! a limit of Display SVG's.
//!
//! The numbers that this prints are in the chunk's notes. The time that they
//! take in QEMU is measured once there is a program.

mod common;
#[path = "common/stage.rs"]
mod stage;
#[path = "common/world.rs"]
mod world;

use aspis_display_svg::limits;
use aspis_dm::{
    limits::{BATCH, DRAWS, PADS, PIXELS, WINDOWS},
    pads::By,
    windows::Holds,
};
use common::{MILLISECOND, SECOND};
use stage::Stage;
use world::{DOWN, ENTER, LEFT, RIGHT, UP, World, f};

const WIDE_LINE: &str = "drwxr-xr-x  2 ada  staff   4096  2026-12-22 10:14  notes about the \
                         window manager and its pads";

#[test]
fn dm_knows_display_svgs_limits() {
    assert_eq!(PIXELS, i64::from(limits::PIXELS));
    const {
        // What dm counts is no less than what an operation takes.
        assert!(BATCH < limits::BATCH);
        // The root document, a pad for passphrases and the console's.
        assert!(WINDOWS + 3 <= limits::SURFACES);
        assert!(DRAWS < limits::CHANGES.per_second);
    }
}

fn full(stage: Stage) -> (World, By) {
    let mut w = World::logged_in(stage);
    let by = w.run_in(1);
    for _ in 0..100 {
        w.write(by, WIDE_LINE);
    }
    w.rest();
    // The bursts of the rates are there again.
    w.stage.now += 2_000 * MILLISECOND;
    w.rest();
    (w, by)
}

/// What `what` sends of the first pad's surface and of the root's: changes,
/// operations and octets.
fn sent(w: &mut World, what: impl FnOnce(&mut World)) -> [(u64, u64, u64); 2] {
    let of = |w: &World| {
        let pad = w.dm.canvas(1).unwrap().surface().unwrap();
        let root = w.dm.root().surface().unwrap();
        [pad, root].map(|s| w.stage.sent.get(&s).copied().unwrap_or_default())
    };
    let before = of(w);
    what(w);
    w.rest();
    let after = of(w);
    core::array::from_fn(|n| {
        let (a, b) = (after[n], before[n]);
        let less = |a: u64, b: u64| a.saturating_sub(b);
        (less(a.0, b.0), less(a.1, b.1), less(a.2, b.2))
    })
}

/// How much goes over for what people see most often. A full window of 34 rows
/// is there to compare with.
#[test]
fn small_things_send_little() {
    let (mut w, by) = full(Stage::real(1024, 768));
    let mut all = Vec::new();
    let mut measure = |what: &str, w: &mut World, does: &mut dyn FnMut(&mut World)| {
        let [pad, root] = sent(w, |w| does(w));
        println!("{what}: the pad {pad:?}, the root {root:?} (changes, operations, octets)");
        w.stage.now += 1_000 * MILLISECOND;
        all.push((pad, root));
    };
    measure("one line of output", &mut w, &mut |w| {
        w.write(by, WIDE_LINE);
    });
    measure("one line of three words", &mut w, &mut |w| {
        w.write(by, "it is done");
    });
    measure("ten lines at once", &mut w, &mut |w| {
        for _ in 0..10 {
            w.write(by, WIDE_LINE);
        }
    });
    measure("one letter typed", &mut w, &mut |w| w.types("a"));
    measure("a line entered", &mut w, &mut |w| w.tap(ENTER, 0));
    measure("a page back", &mut w, &mut |w| w.tap(0x7_004b, 0));
    measure("a page forward", &mut w, &mut |w| w.tap(0x7_004e, 0));
    measure("another window", &mut w, &mut |w| w.tap(f(1), 1));
    measure("the focus moves", &mut w, &mut |w| w.tap(f(2), 0));
    measure("a hollow window", &mut w, &mut |w| w.tap(f(4), 1));
    measure("it moves", &mut w, &mut |w| w.tap(RIGHT, 0));
    measure("it is kept", &mut w, &mut |w| w.tap(ENTER, 0));
    let surface = w.dm.canvas(1).unwrap().surface().unwrap();
    w.stage.desk.close(stage::DM, surface).unwrap();
    w.hear(stage::Heard::Ended(surface));
    w.rest();
    // The most that each may send, of the pad's surface and of the root's: changes,
    // operations and octets. A full page of long rows is 34 rows, and no picture of
    // the whole screen ever goes over.
    let most: [[(u64, u64, u64); 2]; 12] = [
        [(1, 8, 250), (0, 0, 0)],
        [(1, 8, 120), (0, 0, 0)],
        [(1, 80, 2_500), (0, 0, 0)],
        [(1, 6, 120), (0, 0, 0)],
        [(1, 6, 120), (0, 0, 0)],
        [(1, 240, 6_500), (0, 0, 0)],
        [(1, 240, 6_500), (0, 0, 0)],
        [(0, 0, 0), (1, 90, 1_100)],
        [(1, 6, 120), (1, 12, 200)],
        // What dm says of the hollow window takes two rows, where it took one with
        // the console's narrower letters. The next key brings that back to one.
        [(0, 0, 0), (1, 65, 850)],
        [(0, 0, 0), (1, 20, 300)],
        [(0, 0, 0), (1, 12, 150)],
    ];
    assert_eq!(all.len(), most.len());
    for (nth, (sent, most)) in all.iter().zip(&most).enumerate() {
        for (is, may) in [(sent.0, most[0]), (sent.1, most[1])] {
            let fits = is.0 <= may.0 && is.1 <= may.1 && is.2 <= may.2;
            assert!(fits, "the change {nth} sent {is:?}, and may send {may:?}");
        }
    }
    let line = all[0].0;
    // One row comes, one goes, and the group of all rows moves.
    assert_eq!(all[0], ((1, line.1, line.2), (0, 0, 0)));
    assert!(line.1 <= 8 && line.2 <= 250, "{line:?}");
    let ten = all[2].0;
    assert!(ten.0 == 1 && ten.1 <= 10 * line.1, "{ten:?}");
    let letter = all[3].0;
    assert!(letter.1 <= 6 && letter.2 <= 120, "{letter:?}");
    let whole = w.stage.sent[&w.dm.canvas(1).unwrap().surface().unwrap()];
    println!("a page from nothing: {whole:?}");
    assert!(whole.2 > 10 * line.2, "{whole:?}");
    w.check();
}

/// Sixteen programs that write as fast as they can, in windows that are all
/// shown, and one that sets its title over and over. No surface has more than
/// 30 changes in a second, nothing is ever held back for being too much, and
/// whoever types sees each letter.
#[test]
fn a_flood_is_drawn_thirty_times_a_second() {
    let mut w = World::logged_in(Stage::small(1024, 768));
    while w.pads.iter().len() < PADS {
        w.command("cp");
    }
    let programs: Vec<By> = (1..=PADS as u16).map(|n| w.shell(n)).collect();
    w.rest();
    w.stage.now += 2_000 * MILLISECOND;
    w.stage.sent.clear();
    let begun = w.stage.now;
    let mut lines = 0;
    for nth in 0..100 {
        for by in &programs {
            w.pads
                .set_title(*by, format!("title {nth}").as_bytes())
                .unwrap();
        }
        lines += w.flood(&programs, 10, 20);
        if nth % 10 == 0 {
            w.down(0x7_0004, 0, "a");
            w.up(0x7_0004);
        }
    }
    assert!(lines > 50_000, "{lines}");
    let most = w.stage.sent.values().map(|s| s.0).max().unwrap();
    let octets: u64 = w.stage.sent.values().map(|s| s.2).sum();
    println!("{lines} lines in 1.2 seconds: {most} changes of a surface, {octets} octets in all");
    // It begins and ends with one.
    let time = w.stage.now - begun;
    let allowed = time * u64::from(DRAWS) / SECOND + 1;
    assert!(most <= allowed, "{most} in {time} ns");
    assert_eq!(w.stage.later, 0);
    // Of the 80 KiB of each program's second a window's worth is drawn.
    let per_surface = octets / w.stage.sent.len() as u64;
    assert!(
        per_surface < u64::from(limits::OCTETS.per_second) / 4,
        "{per_surface}"
    );
    w.rest();
    assert_eq!(w.input(), "a".repeat(10));
    w.check();
}

/// The largest screen that dm has windows for: not all windows can have their
/// pixels, and those in front do.
#[test]
fn sixteen_full_windows_stay_within_the_pixels() {
    let mut w = World::logged_in(Stage::small(2560, 1440));
    w.command("wfull");
    while w.pads.iter().len() < PADS {
        w.command("cp");
        w.command("wfull");
        w.check();
    }
    let pixels = |w: &World| -> i64 {
        let sizes = (1..=PADS as u32).map(|pad| w.dm.canvas(pad).unwrap().size());
        sizes.map(|(wide, high)| i64::from(wide * high)).sum()
    };
    assert!(pixels(&w) <= PIXELS);
    // Whichever comes to the front is drawn.
    for _ in 0..PADS {
        w.command("tn");
        w.check();
        let canvas = w.dm.canvas(w.pad()).unwrap();
        assert!(canvas.size().0 > 2_000, "{:?}", canvas.size());
        assert!(pixels(&w) <= PIXELS);
    }
    assert!(matches!(
        w.dm.windows().focus().unwrap().holds,
        Holds::Pad(_)
    ));
}

/// Sixteen large windows that lie on each other like cards, each full of text
/// and with all of it marked. Display SVG bounds the work of a document.
#[test]
fn no_document_is_too_much_work() {
    for (wide, high) in [(1024, 768), (2560, 1440), (3840, 2160)] {
        let mut w = World::new(Stage::small(wide, high));
        w.logs = true;
        w.log_in();
        w.command("wi -w console");
        for nth in 0..PADS as i32 - 1 {
            if nth > 0 {
                w.command("cp");
            }
            let by = w.run_in(w.pad());
            w.command("wfull");
            // All are smaller by as much, and each is further down.
            for (key, does) in [(f(4), [LEFT, UP]), (f(4), [RIGHT, DOWN])] {
                let is_move = does[0] == RIGHT;
                w.tap(key, u8::from(is_move));
                for _ in 0..if is_move { nth } else { 15 } {
                    for key in does {
                        w.tap(key, 0);
                    }
                }
                w.tap(ENTER, 0);
            }
            for _ in 0..80 {
                w.write(by, &"wide ".repeat(80));
            }
            w.command("pt");
            w.command("dr");
            w.command("pb");
        }
        w.check();
        let root = w.root().work();
        let pads = (1..PADS as u32).map(|pad| {
            let surface = w.dm.canvas(pad).unwrap().surface().unwrap();
            w.document(surface).work()
        });
        let most = pads.max().unwrap();
        println!("{wide} by {high}: work of the root {root}, of a pad {most}");
        assert!(root < aspis_svg::limits::WORK * 9 / 10, "{root}");
        assert!(most < aspis_svg::limits::WORK * 9 / 10, "{most}");
    }
}

/// Refused, held back or lost: what is shown in the end is the same.
#[test]
fn a_change_that_fails_is_made_up_for() {
    for refused in 1..12 {
        let (mut w, by) = full(Stage::small(1024, 768));
        w.stage.refuse = refused;
        w.write(by, "the last line");
        w.pads.set_title(by, b"the last title").unwrap();
        w.rest();
        assert_eq!(w.stage.refuse, 0);
        assert!(w.seen().contains("the last line"));
        assert!(w.seen().contains("the last title"));
        w.check();
    }
}
