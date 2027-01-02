// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Where everything is on the three screens that dm is made for: the one that the
//! firmware sets up, the one that a person's window has, and the largest one that
//! the graphics card's driver takes. The numbers stand here once more, as the plan
//! has them, for letters of 15 pixels in cells of 9 by 19.
//!
//! `ASPIS_PICTURES=DIR` writes a picture of each as a file, in the format PPM:
//!
//! ```text
//! ASPIS_PICTURES=/some/dir cargo test -p aspis-dm --test layout
//! ```

mod common;
#[path = "common/stage.rs"]
mod stage;
#[path = "common/world.rs"]
mod world;

use aspis_display_svg::Mode;
use aspis_dm::{
    dm::Dm,
    limits::PADS,
    look::{LETTERS, PAD_HIGH, PAD_WIDE},
    root::{self, NO_ROOM},
    windows::{Area, Holds},
};
use aspis_svg::{Handle, Kind, ROOT};
use stage::{Stage, text};
use world::{ENTER, World, f, texts};

const SHIFT: u8 = 1;

/// A screen, and what the plan says about it.
struct Screen {
    size: (i32, i32),
    /// The rows between the bar and the bottom row: the first one and how many.
    room: (i32, i32),
    /// How wide the large and the narrow column are.
    columns: (i32, i32),
    /// The first column of the alarm's window.
    alarm: i32,
}

const SCREENS: [Screen; 3] = [
    Screen {
        size: (1024, 768),
        room: (30, 708),
        columns: (725, 299),
        alarm: 486,
    },
    Screen {
        size: (1280, 1024),
        room: (30, 964),
        columns: (725, 555),
        alarm: 556,
    },
    Screen {
        size: (1920, 1200),
        room: (30, 1140),
        columns: (725, 1195),
        alarm: 731,
    },
];

fn small((wide, high): (i32, i32)) -> Stage {
    Stage::small(wide, high)
}

/// All elements of the root document that lie in it by themselves: their kinds
/// and where they are.
fn on_root(w: &World) -> Vec<(Handle, Kind, Area)> {
    let root = w.root();
    let looks = root.children(ROOT).filter_map(|number| {
        let look = root.look(number)?;
        let at = look.drawn?.covers_all;
        let area = Area::new(at.x0, at.y0, at.x1 - at.x0, at.y1 - at.y0);
        (!area.is_empty()).then_some((number, look.kind, area))
    });
    looks.collect()
}

/// Whether there is a rectangle just there.
fn has(w: &World, area: Area) -> bool {
    let all = on_root(w);
    all.iter()
        .any(|(_, kind, at)| *kind == Kind::Rect && *at == area)
}

#[test]
fn the_first_windows_have_their_places() {
    for screen in &SCREENS {
        let ((wide, high), (top, rows)) = (screen.size, screen.room);
        let (large, narrow) = screen.columns;
        assert_eq!(large + narrow, wide);
        let mut w = World::new(small(screen.size));
        w.logs = true;
        w.log_in();
        let windows = w.dm.windows();
        assert_eq!(windows.room(), Area::new(0, top, wide, rows));
        let first = Area::new(0, top, large, rows);
        assert_eq!(w.area(1), first);
        // It has 80 characters, and all of its lines are used.
        let sizes = windows.sizes();
        assert_eq!(sizes.columns(large), 80);
        let left = rows - 62 - sizes.lines(rows) as i32 * LETTERS.line;
        assert!((0..LETTERS.line).contains(&left), "{left}");
        // Whoever may see the log has it beside that.
        let console = windows.of(Holds::Console).unwrap().area;
        assert_eq!(console, Area::new(large, top, narrow, rows));
        // The third one lies on the first or the second, with that one's title
        // free, and ends where all do.
        w.tap(f(1), SHIFT);
        let third = w.area(2);
        assert_eq!((third.y, third.below()), (top + 28, high - 30));
        assert!([0, large].contains(&third.x));
        // One that fills the screen leaves the bar and the bottom row.
        w.command("wfull");
        assert_eq!(w.area(2), Area::new(0, top, wide, rows));
        w.check();
    }
}

#[test]
fn the_bar_and_the_bottom_row_reach_from_side_to_side() {
    for screen in &SCREENS {
        let (wide, high) = screen.size;
        let mut w = World::logged_in(small(screen.size));
        w.command("nonsense");
        w.tap(world::LEFT, 0);
        assert!(has(&w, Area::new(0, 0, wide, 30)));
        let y = high - 30;
        let alarm = screen.alarm;
        let row = [
            Area::new(0, y, alarm + 1, 30),
            Area::new(alarm, y, 53, 30),
            Area::new(alarm + 52, y, wide - alarm - 52, 30),
        ];
        assert_eq!(root::bottom(w.dm.windows().sizes(), screen.size), row);
        for area in row {
            assert!(has(&w, area), "{area:?} on {wide}");
        }
        // Each text of the root ends on the screen, and none lies on another.
        let mut all: Vec<Area> = Vec::new();
        for ((y, x, _), text) in texts(w.root()) {
            let long = text.chars().count() as i32 * LETTERS.width;
            let at = Area::new(x, y, long, LETTERS.size);
            assert!(x >= 0 && at.right() <= wide, "{text:?} at {at:?}");
            assert!(y >= 0 && at.below() <= high, "{text:?} at {at:?}");
            for other in &all {
                assert!(!other.meets(&at), "{text:?}: {at:?} and {other:?}");
            }
            all.push(at);
        }
        w.check();
    }
}

/// The pad that has the keys now, which is dm's own: in the middle of the screen,
/// whole, and with each of its lines on it. Beside it there is the bar alone.
fn check_entry(w: &World, what: &str) {
    let (wide, high) = w.dm.screen();
    let sizes = w.dm.windows().sizes();
    let pad = w.dm.entry().surface().unwrap();
    assert_eq!(w.stage.mode(), Mode::Entry { pad }, "{what}");
    let is_pad = |(_, kind, _): &&(Handle, Kind, Area)| *kind == Kind::Surface;
    let all = on_root(w);
    let pads: Vec<_> = all.iter().filter(is_pad).collect();
    let [(_, _, area)] = pads[..] else {
        panic!("{what}: {pads:?}");
    };
    assert_eq!((area.wide, area.high), (PAD_WIDE, PAD_HIGH), "{what}");
    // As far from one side as from the other, or one more.
    let across = wide - area.right() - area.x;
    let along = high - area.below() - area.y;
    assert!([0, 1].contains(&across), "{what}: {area:?} on {wide}");
    assert!([0, 1].contains(&along), "{what}: {area:?} on {high}");
    assert!(area.y > sizes.bar, "{what}: {area:?}");
    let inside = Area::new(0, 0, area.wide, area.high);
    let lines = texts(w.document(pad));
    assert!(!lines.is_empty(), "{what}");
    for ((y, x, _), text) in lines {
        let long = text.chars().count() as i32 * LETTERS.width;
        let at = Area::new(x, y, long, LETTERS.size);
        assert!(inside.holds(&at), "{what}: {text:?} at {at:?}");
    }
}

/// Each thing that dm's own pad is for.
fn entries(stage: impl Fn() -> Stage, mut look: impl FnMut(&World, &str)) {
    let mut w = World::new(stage());
    w.f12();
    w.types(world::NAME);
    look(&w, "login");
    w.tap(ENTER, 0);
    w.types("wrong horse battery");
    w.tap(ENTER, 0);
    assert!(w.answer(false));
    // Another try needs another press.
    w.f12();
    look(&w, "login-again");
    let mut w = World::logged_in(stage());
    w.lock();
    w.f12();
    look(&w, "lock");
    let mut w = World::logged_in(stage());
    w.f12();
    look(&w, "f12");
}

#[test]
fn dms_own_pad_is_in_the_middle() {
    for screen in &SCREENS {
        entries(
            || small(screen.size),
            |w, what| {
                check_entry(w, what);
                w.check();
            },
        );
        // And in a trial without a login.
        let w = World::of(small(screen.size), Dm::trial);
        let (wide, high) = screen.size;
        for ((y, x, _), text) in texts(w.root()) {
            let long = text.chars().count() as i32 * LETTERS.width;
            assert!(x >= 0 && x + long <= wide && y < high, "{text:?}");
        }
    }
}

/// Windows as a person has them, for the eye.
fn desk(stage: Stage) -> World {
    let mut w = World::new(stage);
    w.logs = true;
    w.log_in();
    let by = w.run_in(1);
    for nth in 0..60 {
        w.write(
            by,
            &format!("{nth:>4}  notes about the window manager, its pads and its windows"),
        );
    }
    w.pads.set_title(by, b"shell").unwrap();
    w.pads.set_prompt(by, b"$ ").unwrap();
    w.types("dir /");
    w.tap(f(1), SHIFT);
    w.command("nonsense");
    w
}

fn write(w: &World, name: &str) {
    let Some(place) = std::env::var_os("ASPIS_PICTURES") else {
        return;
    };
    let (wide, high) = w.dm.screen();
    let mut file = format!("P6 {wide} {high} 255\n").into_bytes();
    for pixel in w.stage.pixels().chunks(4) {
        file.extend([pixel[2], pixel[1], pixel[0]]);
    }
    let name = format!("dm-{name}-{wide}x{high}.ppm");
    std::fs::write(std::path::Path::new(&place).join(name), file).unwrap();
}

/// The same with real pictures and the letters of the shipped fonts. Every pixel of the
/// screen is drawn: the empty screen between the windows has a color too.
#[test]
fn each_screen_is_drawn_whole() {
    for screen in &SCREENS {
        let (wide, high) = screen.size;
        let real = || {
            let mut stage = Stage::real(wide, high);
            stage.fonts(text::shipped());
            stage
        };
        let w = desk(real());
        write(&w, "windows");
        let pixels = w.stage.pixels();
        assert_eq!(pixels.len(), (wide * high * 4) as usize);
        let at = |x: i32, y: i32| {
            let from = ((y * wide + x) * 4) as usize;
            [pixels[from + 2], pixels[from + 1], pixels[from]]
        };
        // The dark line around the bar and around the output, at the last column
        // and the last row.
        for place in [(wide - 1, 0), (wide - 1, 29), (0, 29)] {
            assert_eq!(at(place.0, place.1), [0x3c, 0x3c, 0xc8], "{place:?}");
        }
        assert_eq!(at(wide - 1, high - 1), [0x1e, 0x9b, 0x00]);
        assert_eq!(at(0, high - 1), [0x3c, 0x3c, 0xc8]);
        entries(real, |w, name| {
            check_entry(w, name);
            write(w, name);
        });
    }
}

/// As many windows as there may be, on each screen. All windows together have a
/// limit of pixels, so on a large screen some are without their text. **The one with
/// the focus never is,** and one that can be seen and has none says so and what
/// helps: a click there.
#[test]
fn a_window_without_room_says_so() {
    for (screen, some) in SCREENS.iter().zip([false, true, true]) {
        let mut w = World::logged_in(small(screen.size));
        let mut told = 0;
        while w.pads.iter().len() < PADS {
            w.tap(f(1), SHIFT);
            w.check();
            let lacks = |w: &World| -> Vec<(u32, Area)> {
                let windows = w.dm.windows();
                let seen = windows.shown().filter(|x| windows.is_seen(x.number));
                let pads = seen.filter_map(|x| match x.holds {
                    Holds::Pad(pad) => Some((pad, x.area)),
                    Holds::Console => None,
                });
                pads.filter(|(pad, _)| w.dm.canvas(*pad).unwrap().size() == (1, 1))
                    .collect()
            };
            let all = lacks(&w);
            let says = |w: &World| {
                let texts = texts(w.root());
                NO_ROOM.map(|row| texts.values().filter(|t| *t == row).count())
            };
            assert_eq!(says(&w), [all.len(); 2], "{:?}", screen.size);
            for (pad, area) in all {
                assert_ne!(w.pad(), pad);
                // Wherever anything of it can be seen.
                let windows = w.dm.windows();
                let is_its = |(x, y): &(i32, i32)| {
                    let at = windows.at(*x, *y).map(|x| x.holds);
                    at == Some(Holds::Pad(pad))
                };
                let rows = area.y..area.below();
                let mut all = rows.flat_map(|y| (area.x..area.right()).map(move |x| (x, y)));
                // A window that a click brought to the front may cover it by now.
                let Some(at) = all.find(is_its) else {
                    continue;
                };
                told += 1;
                w.click(at);
                assert_eq!(w.pad(), pad, "{:?}", screen.size);
                assert_ne!(w.dm.canvas(pad).unwrap().size(), (1, 1));
                w.check();
            }
            // And back to the newest one.
            let newest = w.pads.iter().map(|p| p.number()).max().unwrap();
            while w.pad() != newest {
                w.tap(f(2), 0);
            }
        }
        assert_eq!(told > 0, some, "{:?}", screen.size);
    }
}

/// A window that gets the focus has room for its text, also if it stays behind
/// others.
#[test]
fn the_window_with_the_focus_has_room_first() {
    let mut w = World::new(small((1920, 1200)));
    w.log_in();
    for _ in 2..=9 {
        w.tap(f(1), SHIFT);
    }
    // The four that lie on the first one end above its input line.
    for _ in 0..4 {
        w.drag((300, 1169), (300, 1000));
    }
    w.click((1500, 600));
    let has_room = |w: &World| w.dm.canvas(1).unwrap().size() != (1, 1);
    assert!(!has_room(&w));
    w.click((300, 1100));
    assert_eq!(w.pad(), 1);
    let front = w.dm.windows().shown().next_back().unwrap();
    assert_ne!(front.holds, Holds::Pad(1));
    assert!(has_room(&w));
    w.types("ld");
    assert_eq!(w.input(), "ld");
    w.check();
}
