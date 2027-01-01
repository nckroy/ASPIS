// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A person moves windows by their titles and sizes them by their sides, with
//! the mouse. Display SVG's half that takes the pointer is the real one, so each
//! event comes to the surface that it comes to on a screen.

mod common;
#[path = "common/hand.rs"]
mod hand;
#[path = "common/stage.rs"]
mod stage;
#[path = "common/world.rs"]
mod world;

use std::{cell::RefCell, collections::VecDeque, rc::Rc};

use aspis_display_svg::{Action, Desk, Glass, Key as Pressed, PIXEL, Point};
use aspis_dm::{
    dm::Dm,
    pads::Mode,
    person::Up,
    typed::Typed,
    windows::{Area, Holds},
};
use aspis_interfaces::aspis::surface::v1::types::{Modifiers, PointerAction};
use hand::{handles, plain};
use stage::{Half, Heard, Stage};
use world::{DOWN, ENTER, ESCAPE, PHRASE, RIGHT, World, drawn, f, middle};

const SHIFT: u8 = 1;
const CONTROL: u8 = 2;
const A: u32 = 0x7_0004;

/// Three windows, smaller than they came: two pads' beside each other in the
/// middle, and the console's below. The second pad's is in front and has the
/// focus.
fn scene(stage: Stage) -> World {
    let mut w = World::new(stage);
    w.logs = true;
    w.log_in();
    w.tap(f(1), SHIFT);
    for (holds, to) in [
        (Holds::Pad(1), Area::new(100, 100, 300, 250)),
        (Holds::Pad(2), Area::new(420, 100, 300, 250)),
        (Holds::Console, Area::new(200, 380, 400, 300)),
    ] {
        put(&mut w, holds, to);
    }
    let two = w.area(2);
    w.click((two.x + 40, two.y + 10));
    w.check();
    w
}

fn small() -> World {
    scene(Stage::small(1024, 768))
}

fn area(w: &World, holds: Holds) -> Area {
    w.dm.windows().of(holds).unwrap().area
}

/// Puts a window somewhere with the mouse, in front of the others: small, then
/// to its place, then to its size.
fn put(w: &mut World, holds: Holds, to: Area) {
    while w.dm.windows().focus().unwrap().holds != holds {
        w.tap(f(2), 0);
    }
    w.command("wp -t");
    for step in 0..3 {
        let now = area(w, holds);
        let sign = (now.right() - 5, now.below() - 5);
        match step {
            0 => w.drag(sign, (now.x, now.y)),
            1 => w.drag((now.x + 40, now.y + 12), (to.x + 40, to.y + 12)),
            _ => w.drag(sign, (to.right() - 5, to.below() - 5)),
        }
    }
    assert_eq!(area(w, holds), to);
}

/// Each place to take hold of, for a pad's window and the console's, a little
/// and as far as it goes in each direction. The window stays while the hollow
/// rectangle follows, and is there once the button is up. **The other side never
/// moves,** also at the smallest size and at the room's edge.
#[test]
fn a_window_is_moved_and_sized_with_the_mouse() {
    let far = 2_000;
    let ways = [
        (3, 0),
        (0, -3),
        (-37, 23),
        (60, -41),
        (-far, -far),
        (far, far),
        (far, -far),
        (-far, far),
    ];
    let mut w = small();
    let room = w.dm.windows().room();
    for holds in [Holds::Pad(1), Holds::Pad(2), Holds::Console] {
        let was = area(&w, holds);
        for (name, from, sides) in handles(&was) {
            for by in ways {
                let to = (from.0 + by.0, from.1 + by.1);
                let on_screen = (to.0.clamp(0, 1023), to.1.clamp(0, 767));
                let by = (on_screen.0 - from.0, on_screen.1 - from.1);
                let wanted = plain(&room, was, sides, by);
                w.press(from);
                assert_eq!(w.dm.windows().hollow(), None, "{name}");
                w.moves(to);
                let hollow = w.dm.windows().hollow().expect(name);
                assert_eq!(hollow.area, wanted, "{holds:?}: {name} {by:?}");
                assert_eq!(area(&w, holds), was);
                w.check();
                w.lets_go(to);
                assert_eq!(area(&w, holds), wanted);
                assert_eq!(w.dm.windows().hollow(), None);
                assert_eq!(w.dm.windows().focus().unwrap().holds, holds);
                w.check();
                put(&mut w, holds, was);
            }
        }
    }
}

/// What the mouse does is what the arrows do: the whole screen is the same
/// afterwards, and all documents in it.
#[test]
fn the_mouse_and_the_arrows_do_the_same() {
    for holds in [Holds::Pad(1), Holds::Pad(2), Holds::Console] {
        for (modifiers, by) in [
            (0, (5i32, 4i32)),
            (0, (-7, -2)),
            (SHIFT, (6, 3)),
            (SHIFT, (-9, -4)),
        ] {
            let after = |does: &dyn Fn(&mut World, Area)| {
                let mut w = small();
                let was = area(&w, holds);
                w.click((was.x + 40, was.y + 10));
                does(&mut w, was);
                // dm has said how the arrows work, and nothing for the mouse.
                w.command("nonsense");
                assert_ne!(area(&w, holds), was);
                w.check();
                let mut all = drawn(w.root());
                for pad in [1, 2] {
                    let surface = w.dm.canvas(pad).unwrap().surface().unwrap();
                    all.extend(drawn(w.document(surface)));
                }
                all
            };
            let keys = after(&|w, _| {
                w.tap(f(4), modifiers);
                let across = if by.0 > 0 { RIGHT } else { world::LEFT };
                let along = if by.1 > 0 { DOWN } else { world::UP };
                (0..by.0.abs()).for_each(|_| w.tap(across, 0));
                (0..by.1.abs()).for_each(|_| w.tap(along, 0));
                w.tap(ENTER, 0);
            });
            let mouse = after(&|w, was| {
                let from = match modifiers {
                    SHIFT => (was.x + 60, was.y + 9),
                    _ => (was.right() - 2, was.below() - 2),
                };
                w.drag(from, (from.0 + 9 * by.0, from.1 + 19 * by.1));
            });
            assert_eq!(mouse, keys, "{holds:?} {by:?}");
        }
    }
}

/// A click on a title, an edge or the sign gives the window the focus and
/// changes no place and no size, also if the hand shakes by two pixels. The
/// window stays, and so does the hollow rectangle that isn't there.
#[test]
fn a_click_moves_nothing() {
    for holds in [Holds::Pad(1), Holds::Console] {
        for (name, at, _) in handles(&area(&small(), holds)) {
            for (x, y) in [(0, 0), (2, -2), (-2, 1)] {
                let mut w = small();
                w.types("words");
                let areas: Vec<Area> = w.dm.windows().iter().map(|w| w.area).collect();
                w.press(at);
                w.moves((at.0 + x, at.1 + y));
                assert_eq!(w.dm.windows().hollow(), None, "{name}");
                w.lets_go((at.0 + x, at.1 + y));
                let now: Vec<Area> = w.dm.windows().iter().map(|w| w.area).collect();
                assert_eq!(now, areas, "{name}");
                // Beside the window there is nothing to click on.
                let had = w.dm.windows().focus().unwrap().holds;
                let is_beside = name.contains("outside") || !area(&w, holds).has(at.0, at.1);
                assert_eq!(had, if is_beside { Holds::Pad(2) } else { holds }, "{name}");
                w.check();
                // And afterwards a movement is nobody's.
                w.moves((500, 500));
                assert_eq!(w.dm.windows().hollow(), None);
            }
        }
    }
}

/// A click in the strip or on the sign does in the text what it did: the text
/// cursor goes there, and a name goes into the input line. It does so once the
/// button is up, since a drag does nothing in a pad.
#[test]
fn a_click_on_the_strip_is_one_in_the_text() {
    let mut w = small();
    let by = w.run_in(2);
    let all = w.area(2);
    let span = aspis_pad::transcript::Span {
        text: b"notes",
        kind: aspis_pad::transcript::Kind::Path,
        names: Some(b"/home/notes"),
    };
    w.pads.write(w.stage.now, by, &[&[span]]).unwrap();
    w.rest();
    let (_, y) = w.place(2, "notes", 0);
    let at = (all.x + 3, y);
    w.press(at);
    assert_eq!(w.input(), "");
    w.lets_go(at);
    assert_eq!(w.input(), "/home/notes");
    // On the sign it is the input line, at its end.
    w.click((all.x + 50, y));
    w.drag(at, (at.0 - 40, at.1));
    assert_eq!(w.input(), "/home/notes");
    assert_ne!(w.area(2), all);
    // Its lower right corner is where it was.
    w.click((all.right() - 6, all.below() - 9));
    w.types("!");
    assert_eq!(w.input(), "/home/notes!");
    w.check();
}

/// A press beside a window, in its frame or on its title answers a question
/// with no and leaves dm's line, as before, whether a drag follows or not.
#[test]
fn a_press_does_what_it_did() {
    for drags in [false, true] {
        for (name, at, _) in handles(&area(&small(), Holds::Pad(2))) {
            let mut w = small();
            w.run_in(2);
            w.command("wc");
            assert!(w.dm.asks());
            w.press(at);
            assert!(!w.dm.asks(), "{name}");
            if drags {
                w.moves((at.0 + 30, at.1 + 30));
                assert!(w.dm.windows().hollow().is_some(), "{name}");
            }
            w.lets_go(at);
            assert_eq!(w.dm.windows().iter().len(), 3);
            w.check();
            w.tap(f(1), 0);
            assert!(w.dm.is_in_line());
            w.press(at);
            let is_beside = !w.area(2).has(at.0, at.1);
            assert_eq!(w.dm.is_in_line(), is_beside, "{name}");
            if drags {
                w.moves((at.0 + 30, at.1 + 30));
                assert!(!w.dm.is_in_line(), "{name}");
            }
            w.lets_go(at);
            w.check();
        }
    }
}

/// A window that fills the screen can't be moved. One that gets a size is no
/// longer full, and stays where it is.
#[test]
fn a_window_that_fills_the_screen() {
    let mut w = small();
    let was = w.area(2);
    w.tap(f(11), 0);
    let room = w.dm.windows().room();
    let is_full = |w: &World| w.dm.windows().focus().unwrap().is_full();
    assert!(w.area(2) == room && is_full(&w));
    w.drag((500, 40), (700, 400));
    assert!(w.area(2) == room && is_full(&w));
    // And a drag that comes back changes nothing.
    w.press((1020, 400));
    w.moves((800, 400));
    w.moves((1021, 400));
    w.lets_go((1020, 400));
    assert!(w.area(2) == room && is_full(&w));
    w.drag((2, 400), (300, 400));
    let narrow = Area::new(300, room.y, room.wide - 298, room.high);
    assert_eq!(w.area(2), Area { x: 298, ..narrow });
    assert!(!is_full(&w));
    // So it goes to the whole room again, and back to this.
    w.tap(f(11), 0);
    assert_eq!(w.area(2), room);
    w.tap(f(11), 0);
    assert_ne!(w.area(2), was);
    w.check();
}

/// Somebody drags a window, whichever surface has the pointer: the title is the
/// root document's, and the side inside of the frame the pad's.
const FROM: [(&str, (i32, i32)); 2] = [("the title", (600, 110)), ("the side", (423, 220))];

fn dragging(w: World, from: (i32, i32)) -> World {
    held(w, from, true)
}

/// The same, or with the button just pressed.
fn held(mut w: World, from: (i32, i32), goes: bool) -> World {
    w.press(from);
    if goes {
        w.moves((from.0 + 50, from.1 + 50));
        assert!(w.dm.windows().hollow().unwrap().is_mouses());
    }
    w
}

/// It was given up: nothing has another place, and the button that is still down
/// does nothing until it is pressed again.
fn is_given_up(w: &mut World, areas: &[Area], what: &str) {
    let now = |w: &World| -> Vec<Area> { w.dm.windows().iter().map(|w| w.area).collect() };
    let is_mouses = |w: &World| w.dm.windows().hollow().is_some_and(|h| h.is_mouses());
    assert!(!is_mouses(w), "{what}");
    assert_eq!(now(w), areas, "{what}");
    for to in [(300, 300), (900, 600), (120, 110)] {
        w.moves(to);
        assert!(!is_mouses(w), "{what}");
    }
    w.lets_go((120, 110));
    w.moves((200, 200));
    assert!(!is_mouses(w), "{what}");
    assert_eq!(now(w), areas, "{what}");
    w.check();
}

/// Everything that gives a drag up.
#[test]
fn a_drag_is_given_up() {
    let numbers = (1..=11).chain(13..=24);
    let keys = numbers.map(|n| if n < 13 { f(n) } else { 0x7_0068 + n - 13 });
    let keys: Vec<u32> = keys.collect();
    for ((name, from), goes) in FROM.into_iter().flat_map(|f| [(f, true), (f, false)]) {
        // The areas are those of before, but for what the key itself does.
        let areas: Vec<Area> = small().dm.windows().iter().map(|w| w.area).collect();
        let was = small().area(2);
        let mut w = dragging(small(), from);
        w.tap(ESCAPE, 0);
        is_given_up(&mut w, &areas, name);
        // The next press is one again.
        w.drag((600, 110), (610, 120));
        assert_eq!(w.area(2), Area::new(430, 110, 300, 250));

        for key in &keys {
            for modifiers in [0, SHIFT, CONTROL] {
                let mut w = held(small(), from, goes);
                w.down(*key, modifiers, "");
                w.rest();
                let after: Vec<Area> = w.dm.windows().iter().map(|w| w.area).collect();
                let two = w.dm.windows().of(Holds::Pad(2)).map(|w| w.area);
                // F11 fills the screen, F10 closes the window.
                let moved = two.is_some_and(|a| a != was && a != w.dm.windows().room());
                assert!(!moved, "{key:#x}");
                is_given_up(&mut w, &after, "a key of dm's");
                w.up(*key);
            }
        }

        type Way = (&'static str, fn(&mut World));
        let ways: [Way; 6] = [
            ("F12", World::f12),
            ("a lock", World::lock),
            ("a lock by itself", |w| {
                w.stage.now += aspis_login::taste::LOCKS_AFTER + 1;
                w.turn();
            }),
            ("lost keys", |w| w.stage.desk.lost()),
            ("lost events of the screen's", |w| w.hear(Heard::Lost(None))),
            ("an end of the surface", |w| {
                let surface = w.dm.canvas(2).unwrap().surface().unwrap();
                w.stage.desk.close(stage::DM, surface).unwrap();
                w.hear(Heard::Ended(surface));
                let root = w.dm.root().surface().unwrap();
                w.stage.desk.close(stage::DM, root).unwrap();
                w.hear(Heard::Ended(root));
            }),
        ];
        for (what, way) in ways {
            // Lost keys take nothing from a button that is only pressed.
            if what == "lost keys" && !goes {
                continue;
            }
            let mut w = held(small(), from, goes);
            way(&mut w);
            w.rest();
            let is_open = w.dm.person().up() == Up::Windows;
            assert_eq!(
                is_open,
                what.contains("lost") || what.contains("end"),
                "{what}"
            );
            assert_eq!(w.dm.windows().hollow(), None);
            if !is_open {
                // Somebody opens it with the button still down.
                if w.dm.person().up() != Up::Choices {
                    w.f12();
                    w.types(PHRASE);
                    w.tap(ENTER, 0);
                    assert!(w.answer(true));
                } else {
                    w.tap(ESCAPE, 0);
                }
                assert_eq!(w.dm.person().up(), Up::Windows, "{what}");
            }
            is_given_up(&mut w, &areas, what);
            w.drag((600, 110), (610, 120));
            assert_eq!(w.area(2), Area::new(430, 110, 300, 250), "{what}");
        }

        // Another screen, on which the windows still have room.
        let mut w = held(small(), from, goes);
        w.stage.desk.set_screen(aspis_display_svg::Size {
            width: 1280,
            height: 1024,
        });
        w.rest();
        is_given_up(&mut w, &areas, "another screen");

        // The events of the surface that has the pointer don't all arrive.
        let mut w = held(small(), from, goes);
        for i in 0..300 {
            w.stage.point(PointerAction::WHEEL, (500 + i % 9, 300), 1);
        }
        w.rest();
        is_given_up(&mut w, &areas, "lost events");

        let mut w = held(small(), from, goes);
        w.log_out();
        assert_eq!(w.dm.windows().iter().len(), 0);
        w.moves((300, 300));
        w.lets_go((300, 300));
        w.check();
        w.log_in();
        assert_eq!(w.dm.windows().hollow(), None);
        w.check();

        // A new run of Display SVG's, which knows of no button.
        let mut w = held(small(), from, goes);
        w.stage = Stage::small(1024, 768);
        let console = w.stage.desk.console();
        w.with(|dm, cx| dm.reopened(cx, (1024, 768), console));
        w.rest();
        assert_eq!(w.dm.windows().hollow(), None);
        w.f12();
        w.types(PHRASE);
        w.tap(ENTER, 0);
        assert!(w.answer(true));
        is_given_up(&mut w, &areas, "a new run of Display SVG");
    }
}

/// A key of dm's that was held before the button went down only repeats.
#[test]
fn a_key_that_is_held_already_gives_nothing_up() {
    let mut w = small();
    w.down(f(4), 0, "");
    w.rest();
    let mut w = dragging(w, (600, 110));
    let hollow = w.dm.windows().hollow();
    w.stage.key(f(4), Action::Repeat, 0, "");
    w.rest();
    assert_eq!(w.dm.windows().hollow(), hollow);
    w.up(f(4));
    w.rest();
    assert_eq!(w.dm.windows().hollow(), hollow);
    w.down(f(4), 0, "");
    w.rest();
    assert!(!w.dm.windows().hollow().unwrap().is_mouses());
}

/// The window ends under the mouse, without a key: in a trial its shell ends the
/// session.
#[test]
fn the_window_ends_while_it_is_dragged() {
    for from in [(200, 0), (0, 200)] {
        let mut w = World::of(Stage::small(1024, 768), Dm::trial);
        w.f12();
        w.tap(ENTER, 0);
        w.tap(f(1), SHIFT);
        let pad = w.pad();
        let at = w.area(pad);
        let at = (at.x + from.0 + 2, at.y + from.1 + 6);
        w.press(at);
        w.moves((at.0 + 60, at.1 + 60));
        assert!(w.dm.windows().hollow().is_some());
        w.with(|dm, cx| dm.shell_logs_out(cx, pad));
        w.rest();
        assert!(w.dm.canvas(pad).is_none());
        let areas: Vec<Area> = w.dm.windows().iter().map(|w| w.area).collect();
        is_given_up(&mut w, &areas, "the window's end");
    }
}

/// While the mouse has a window, Enter and the arrows and the wheel do nothing,
/// and a letter is nobody's.
#[test]
fn keys_do_nothing_to_a_drag() {
    for (name, from) in FROM {
        let mut w = small();
        let by = w.run_in(2);
        for nth in 0..100 {
            w.write(by, &format!("line {nth}"));
        }
        w.types("mine");
        let was = w.area(2);
        let mut w = dragging(w, from);
        let hollow = w.dm.windows().hollow();
        for key in [ENTER, 0x7_0058, RIGHT, DOWN, world::TAB] {
            w.tap(key, 0);
            assert_eq!(w.dm.windows().hollow(), hollow, "{name}");
        }
        w.types("x");
        w.stage.point(PointerAction::WHEEL, (500, 200), 3);
        w.rest();
        assert!(w.seen().contains("line 99"), "{name}");
        w.lets_go((from.0 + 50, from.1 + 50));
        assert_ne!(w.area(2), was);
        w.check();
        w.types("!");
        assert_eq!(w.input(), "mine!");
    }
}

/// A window that the mouse has takes no letter, so it has no text cursor, whichever
/// surface hears of the button. A press alone takes none away, and when the drag is
/// over the cursor is there again at once: in the line of the window with the keys.
/// Each step here waits until dm has nothing left to do, so a difference that stays
/// would never end.
#[test]
fn no_text_cursor_while_the_mouse_has_the_window() {
    let of = |w: &World, pad| w.dm.canvas(pad).unwrap().surface().unwrap();
    let at = |w: &World| w.stage.cursor.map(|(surface, _)| surface);
    for (name, from) in FROM {
        let mut w = small();
        let by = w.run_in(2);
        w.types("mine");
        let had = w.stage.cursor;
        let pad = Some(of(&w, 2));
        assert_eq!(at(&w), pad, "{name}");
        w.press(from);
        assert_eq!(w.stage.cursor, had, "{name}: it is no drag yet");
        for step in 1..20 {
            w.moves((from.0 + 5 * step, from.1 + 50));
            assert_eq!(at(&w), None, "{name}");
            // What a program writes brings none.
            w.write(by, &format!("line {step}"));
            w.rest();
            assert_eq!(at(&w), None, "{name}");
        }
        w.lets_go((from.0 + 95, from.1 + 50));
        assert_eq!(at(&w), pad, "{name}");
        w.types("!");
        assert_eq!(w.input(), "mine!");

        // Whatever else ends it.
        let mut w = dragging(small(), from);
        assert_eq!(at(&w), None, "{name}");
        w.tap(ESCAPE, 0);
        assert_eq!(at(&w), Some(of(&w, 2)), "{name}");
        let mut w = dragging(small(), from);
        w.f12();
        assert_eq!(at(&w), None, "{name}: the choices have none");
        w.tap(ESCAPE, 0);
        assert_eq!(at(&w), Some(of(&w, 2)), "{name}");

        // The arrows have a window: the same.
        let mut w = small();
        w.tap(f(4), 0);
        assert_eq!(at(&w), None, "{name}");
        w.tap(ENTER, 0);
        assert_eq!(at(&w), Some(of(&w, 2)), "{name}");
    }
    // Another window than the one with the keys gets them with the drag.
    let mut w = dragging(small(), (200, 110));
    assert_eq!(at(&w), None);
    w.lets_go((250, 160));
    assert_eq!(at(&w), Some(of(&w, 1)));
}

/// A press while the arrows have a window gives that one up.
#[test]
fn a_press_takes_a_window_from_the_arrows() {
    let mut w = small();
    let was = w.area(2);
    w.tap(f(4), 0);
    w.tap(DOWN, 0);
    let arrows = w.dm.windows().hollow().unwrap();
    assert!(!arrows.is_mouses());
    // A movement alone doesn't.
    w.moves((500, 500));
    assert_eq!(w.dm.windows().hollow(), Some(arrows));
    w.press((600, 110));
    assert_eq!(w.dm.windows().hollow(), None);
    assert_eq!(w.area(2), was);
    // It is a press as any other.
    w.moves((610, 120));
    w.lets_go((610, 120));
    assert_eq!(w.area(2), Area::new(430, 110, 300, 250));
    // The arrows begin while the button is still down: the mouse has no part
    // in that.
    let mut w = dragging(small(), (600, 110));
    w.tap(f(4), SHIFT);
    let arrows = w.dm.windows().hollow().unwrap();
    assert!(!arrows.is_mouses() && arrows.area == was);
    w.moves((700, 300));
    w.lets_go((700, 300));
    assert_eq!(w.dm.windows().hollow(), Some(arrows));
    w.tap(RIGHT, 0);
    w.tap(ENTER, 0);
    assert_eq!(
        w.area(2),
        Area {
            x: was.x + 9,
            ..was
        }
    );
}

/// The button goes up over another window, over the console, on the bar, in the
/// row at the bottom and in the corner of the screen. No other window hears of
/// it.
#[test]
fn a_drag_ends_wherever_the_button_goes_up() {
    for (_, from) in FROM {
        for to in [
            (200, 200),
            (300, 500),
            (512, 5),
            (100, 760),
            (1023, 767),
            (0, 0),
        ] {
            let mut w = small();
            let room = w.dm.windows().room();
            let (was, one, console) = (w.area(2), w.area(1), area(&w, Holds::Console));
            let sides = (from == FROM[1].1).then_some((-1, 0));
            let by = (to.0 - from.0, to.1 - from.1);
            w.drag(from, to);
            assert_eq!(w.area(2), plain(&room, was, sides, by), "{to:?}");
            assert_eq!((w.area(1), area(&w, Holds::Console)), (one, console));
            assert_eq!(w.pad(), 2);
            assert!(!w.dm.is_in_line());
            w.check();
        }
    }
}

/// Also if dm hears of all of it at once, and of the click last, on a stream of
/// its own.
#[test]
fn a_drag_that_is_over_before_dm_looks() {
    for from in [(200, 110), (103, 200), (397, 340)] {
        let mut w = small();
        let was = w.area(1);
        w.stage.point(PointerAction::DOWN, from, 0);
        w.stage.point(PointerAction::MOVED, (from.0 + 9, from.1), 0);
        w.stage
            .point(PointerAction::MOVED, (from.0 + 11, from.1), 0);
        // This one goes up beside where it was last.
        w.stage.point(PointerAction::UP, (from.0 + 12, from.1), 0);
        w.rest();
        let now = w.area(1);
        assert_eq!(
            (now.x, now.right()),
            match from.0 {
                200 => (was.x + 12, was.right() + 12),
                103 => (was.x + 12, was.right()),
                _ => (was.x, was.right() + 12),
            }
        );
        assert_eq!(w.pad(), 1);
        w.check();
        // The studio answers, and dm looks, after the press alone.
        let mut w = small();
        w.stage.point(PointerAction::DOWN, from, 0);
        w.stage.work();
        w.stage
            .point(PointerAction::MOVED, (from.0 + 12, from.1), 0);
        w.turn();
        assert!(
            w.dm.windows().hollow().is_some(),
            "the click came behind it"
        );
        w.lets_go((from.0 + 12, from.1));
        assert_eq!(w.area(1), now);
    }
}

/// The second button does nothing, alone and beside the first, in any order.
#[test]
fn the_second_button() {
    let up = PointerAction::UP;
    let down = PointerAction::DOWN;
    for (name, from) in FROM {
        let mut w = small();
        let was = w.area(2);
        let to = (from.0 + 50, from.1 + 50);
        let now = plain(
            &w.dm.windows().room(),
            was,
            (name == FROM[1].0).then_some((-1, 0)),
            (50, 50),
        );
        let button = |w: &mut World, action, at, n| {
            w.stage.button(action, at, n, 0);
            w.rest();
        };
        for n in [2, 3, 8] {
            button(&mut w, down, from, n);
            w.moves(to);
            button(&mut w, up, to, n);
            assert_eq!((w.area(2), w.dm.windows().hollow()), (was, None));
        }
        // While the first is held.
        w.press(from);
        button(&mut w, down, from, 2);
        w.moves(to);
        button(&mut w, up, to, 2);
        assert!(w.dm.windows().hollow().is_some(), "{name}");
        w.lets_go(to);
        assert_eq!(w.area(2), now, "{name}");
        put(&mut w, Holds::Pad(2), was);
        // It goes down before the first one, and up after it.
        button(&mut w, down, (200, 200), 2);
        w.press(from);
        w.moves(to);
        w.lets_go(to);
        assert_eq!(w.area(2), now, "{name}");
        w.moves((300, 300));
        button(&mut w, up, (300, 300), 2);
        assert_eq!(w.area(2), now, "{name}");
        w.check();
    }
}

/// A release that never came. The next press begins anew, and what was held is
/// given up.
#[test]
fn a_release_that_is_lost() {
    for (name, from) in FROM {
        let mut w = dragging(small(), from);
        let (one, two) = (w.area(1), w.area(2));
        w.press((200, 110));
        assert_eq!(w.dm.windows().hollow(), None, "{name}");
        assert_eq!(w.area(2), two);
        w.moves((210, 120));
        w.lets_go((210, 120));
        let moved = Area {
            x: one.x + 10,
            y: one.y + 10,
            ..one
        };
        assert_eq!((w.area(1), w.area(2), w.pad()), (moved, two, 1), "{name}");
        w.check();
    }
}

/// Text is marked as before, also when the pointer leaves the window on the
/// way, over whatever is there. It never takes hold of an edge, nor of another
/// window.
#[test]
fn marking_goes_on_beside_the_window() {
    let mut w = small();
    let by = w.run_in(2);
    for nth in 100..140 {
        w.write(by, &format!("word{nth} and more"));
        w.stage.now += 10_000_000;
    }
    w.rest();
    let areas: Vec<Area> = w.dm.windows().iter().map(|w| w.area).collect();
    let from = w.place(2, "word139", 2);
    for (to, want) in [
        // Back over the left side, to the first pad.
        ((419, from.1), "wo"),
        ((300, from.1), "wo"),
        ((0, from.1), "wo"),
        // To the right, over the sign's column and out.
        ((718, from.1), "rd139 and more"),
        ((1000, from.1), "rd139 and more"),
    ] {
        w.press(from);
        w.moves(to);
        w.lets_go(to);
        w.tap(f(6), 0);
        assert_eq!(w.dm.copied().text(), want, "{to:?}");
        assert_eq!(w.dm.windows().hollow(), None);
        assert_eq!(w.pad(), 2);
        w.check();
    }
    // Above the window it is all that is seen, up to the first row.
    w.press(from);
    w.moves((from.0, 50));
    w.lets_go((from.0, 50));
    w.tap(f(6), 0);
    let text = w.dm.copied().text().to_string();
    assert!(text.lines().count() > 5 && text.ends_with("wo"), "{text}");
    let now: Vec<Area> = w.dm.windows().iter().map(|w| w.area).collect();
    assert_eq!(now, areas);
}

/// Over the console's text dm hears of the pointer as over its own frames. So a
/// click there gives that window the focus, and whoever only moves the mouse
/// there finds the screen open.
#[test]
fn the_pointer_over_the_console_is_dms() {
    let mut w = small();
    let console = area(&w, Holds::Console);
    let at = middle(&console);
    for step in 0..20 {
        w.stage.now += aspis_login::taste::LOCKS_AFTER / 3;
        w.moves((at.0 + step, at.1));
    }
    assert_eq!(w.dm.person().up(), Up::Windows);
    assert_eq!(w.pad(), 2);
    w.click(at);
    assert_eq!(w.dm.windows().focus().unwrap().holds, Holds::Console);
    w.drag(at, (at.0 + 100, at.1 + 50));
    assert_eq!(area(&w, Holds::Console), console);
    w.check();
    w.stage.now += aspis_login::taste::LOCKS_AFTER + 1;
    w.rest();
    assert_eq!(w.dm.person().up(), Up::Locked);
}

/// So many movements between two frames are one change of the root document at
/// most, and none of any pad's. What a program writes in another pad goes out as
/// soon as without a drag.
#[test]
fn a_thousand_movements_are_one_change() {
    let mut turns = Vec::new();
    for drags in [false, true] {
        let mut w = small();
        let by = w.run_in(1);
        w.stage.now += 1_000_000_000;
        w.rest();
        let from = (600, 110);
        if drags {
            w.press(from);
            w.moves((from.0 + 5, from.1));
            w.stage.now += 1_000_000_000;
            w.rest();
        }
        let root = w.dm.root().surface().unwrap();
        w.stage.sent.clear();
        let events = |w: &mut World, turns: i32| {
            for i in 0..1_000 {
                if drags {
                    w.stage
                        .point(PointerAction::MOVED, (100 + i * 7 % 800, 200 + i % 300), 0);
                }
                // dm looks now and then, or once at the end.
                if i % (1_000 / turns) == 0 {
                    w.stage.work();
                    w.turn();
                }
            }
        };
        for (turns, after) in [(1, 1), (1_000, 2)] {
            events(&mut w, turns);
            let sent = w.stage.sent.get(&root).map_or(0, |s| s.0);
            assert!(sent <= after, "{sent}");
            let others = w.stage.sent.keys().filter(|s| **s != root).count();
            assert_eq!(others, 0, "a pad was drawn again");
            // The next frame.
            w.stage.now += 1_000_000_000;
        }
        events(&mut w, 10);
        w.write(by, "a letter");
        let surface = w.dm.canvas(1).unwrap().surface().unwrap();
        let mut waited = 0;
        while !w.stage.sent.contains_key(&surface) {
            w.turn();
            waited += 1;
            assert!(waited < 10);
        }
        turns.push(waited);
    }
    assert_eq!(turns[0], turns[1]);
}

/// Takes all pixels, and keeps none.
struct Away;

impl Glass for Away {
    fn row(&mut self, _: u32, _: u32, _: &[u8]) {}
}

/// While a window is dragged, only the lines of the hollow rectangle are drawn:
/// the old ones and the new ones. The inside of no window is, also with a
/// text cursor that blinks and with movements in both directions.
#[test]
fn a_drag_draws_no_window_again() {
    for from in [(600, 110), (423, 220), (717, 347)] {
        let mut w = scene(Stage::real(1024, 768));
        let lacks = |w: &mut World| -> u64 {
            let Half::Real(real) = &mut w.stage.half else {
                panic!("it has no pictures");
            };
            let damage = real.1.put(None, &mut Away);
            damage.rects().iter().map(|r| r.area()).sum()
        };
        w.press(from);
        w.moves((from.0 - 5, from.1 - 5));
        lacks(&mut w);
        let mut most = 0;
        for i in 1..60 {
            let (x, y) = [(3, 2), (-7, 11), (40, -30)][i % 3];
            w.moves((from.0 - 30 + x, from.1 + 60 + y + i as i32));
            most = most.max(lacks(&mut w));
        }
        // Both rectangles have two lines of at most 2 * (1024 + 768) pixels.
        println!("from {from:?}: {most} pixels at most");
        assert!(most <= 4 * 2 * (1024 + 768), "{most}");
        w.check();
    }
}

/// A program can't begin, end or see any of it: in the pad that is dragged, in
/// one that the pointer goes over, in key mode, with titles and with writing
/// without an end.
#[test]
fn a_program_has_no_part_in_a_drag() {
    for (_, from) in FROM {
        let mut w = small();
        let programs = [w.run_in(1), w.run_in(2)];
        for by in programs {
            w.pads.set_mode(by, Mode::Keys).unwrap();
        }
        w.rest();
        let read = |w: &mut World| {
            programs.map(|by| w.pads.keys(by, 0).map_or(0, |(_, keys)| keys.count()))
        };
        assert_eq!(read(&mut w), [0, 0]);
        let was = w.area(2);
        w.press(from);
        for step in 1..60 {
            w.moves((from.0 - 5 * step, from.1 + step));
            for (nth, by) in programs.into_iter().enumerate() {
                let title = format!("Enter keeps it {step} {nth}");
                w.pads.set_title(by, title.as_bytes()).unwrap();
                let mode = [Mode::Line, Mode::Keys][step as usize % 2];
                w.pads.set_mode(by, mode).unwrap();
            }
            w.flood(&programs, 10, 20);
            assert!(w.dm.windows().hollow().unwrap().is_mouses());
            assert_eq!(w.area(2), was);
        }
        let to = (from.0 - 295, from.1 + 59);
        w.lets_go(to);
        let sides = (from == FROM[1].1).then_some((-1, 0));
        let room = w.dm.windows().room();
        assert_eq!(w.area(2), plain(&room, was, sides, (-295, 59)));
        assert_eq!(read(&mut w), [0, 0]);
        // A letter is still the program's.
        w.down(A, 0, "a");
        w.up(A);
        w.rest();
        assert!(read(&mut w)[1] > 0);
        w.check();
    }
}

/// A button or a key, as it comes from its device.
#[derive(Clone, Copy)]
enum Act {
    Point(PointerAction, (i32, i32)),
    Key(u32, Action, &'static str),
}

impl Act {
    fn does(self, desk: &mut Desk<u8>) {
        match self {
            Act::Point(action, at) => desk.point(Point {
                action,
                x: at.0 * PIXEL + PIXEL / 2,
                y: at.1 * PIXEL + PIXEL / 2,
                button: u16::from(action != PointerAction::MOVED),
                wheel: 0,
                modifiers: Modifiers(0),
            }),
            Act::Key(usage, action, text) => {
                desk.key(&Pressed::new(usage, action, Modifiers(0), text).unwrap());
            }
        }
    }
}

/// Another window is dragged and let go, and a click gives the pad the keys at once.
/// Whenever dm comes to look, also between two of its streams, what is typed once all
/// is still goes to the pad: the letter from before the drag can be taken back.
#[test]
fn a_click_right_behind_a_drag_gives_the_keys() {
    const BACKSPACE: u32 = 0x7_002a;
    for seed in 0..common::runs(60) {
        let mut rng = common::Rng(seed);
        let mut w = small();
        let two = w.area(2);
        let console = area(&w, Holds::Console);
        let title = (console.x + 60, console.y + 12);
        let line = (two.x + 60, two.below() - 12);
        w.click(line);
        w.click(line);
        for round in 0..20 {
            let acts: Rc<RefCell<VecDeque<Act>>> = Rc::default();
            let mut plays = |w: &mut World, all: &[Act]| {
                acts.borrow_mut().extend(all);
                let (does, mut dice) = (acts.clone(), common::Rng(rng.next()));
                w.stage.meanwhile = Some(Box::new(move |desk| {
                    while dice.one_in(3)
                        && let Some(act) = does.borrow_mut().pop_front()
                    {
                        act.does(desk);
                    }
                }));
                while !acts.borrow().is_empty() {
                    if rng.one_in(2)
                        && let Some(act) = acts.borrow_mut().pop_front()
                    {
                        act.does(&mut w.stage.desk);
                    }
                    if rng.one_in(2) {
                        w.stage.work();
                    }
                    if rng.one_in(2) {
                        w.turn();
                    }
                    w.stage.now += rng.next() % 3_000_000;
                }
                w.stage.meanwhile = None;
                w.rest();
            };
            let (down, up, moved) = (PointerAction::DOWN, PointerAction::UP, PointerAction::MOVED);
            let click = [
                Act::Point(moved, line),
                Act::Point(down, line),
                Act::Point(up, line),
            ];
            let to = (title.0 - 60, title.1);
            plays(&mut w, &click);
            assert_eq!(w.input(), "", "seed {seed}, round {round}");
            plays(
                &mut w,
                &[
                    Act::Key(A, Action::Down, "x"),
                    Act::Key(A, Action::Up, ""),
                    Act::Point(moved, title),
                    Act::Point(down, title),
                    Act::Point(moved, (title.0 - 30, title.1)),
                    Act::Point(moved, to),
                ],
            );
            assert!(
                w.dm.windows().hollow().is_some(),
                "seed {seed}, round {round}"
            );
            let mut ends = vec![Act::Point(moved, title), Act::Point(up, title)];
            ends.extend(click);
            plays(&mut w, &ends);
            assert_eq!(w.input(), "x", "seed {seed}, round {round}");
            plays(
                &mut w,
                &[
                    Act::Key(BACKSPACE, Action::Down, ""),
                    Act::Key(BACKSPACE, Action::Up, ""),
                ],
            );
            assert_eq!(w.input(), "", "seed {seed}, round {round}");
        }
        w.check();
    }
}

/// How a window's change ends, and the key that a person types right behind it.
fn ends(w: &mut World, to: Option<(i32, i32)>, text: &str) {
    match to {
        Some(to) => w.stage.point(PointerAction::UP, to, 0),
        None => {
            w.down(ESCAPE, 0, "");
            w.up(ESCAPE);
        }
    }
    for letter in text.chars() {
        w.down(A, 0, letter.encode_utf8(&mut [0; 4]));
        w.up(A);
    }
}

/// **What is typed right behind the end of a drag is the window's,** whether the
/// button goes up or Escape gives it up, as it is behind the arrows. What was typed
/// before the end is nobody's. dm may look whenever it likes.
#[test]
fn what_is_typed_right_behind_a_drag_is_the_windows() {
    // The console's window takes no letter, so another one has to have the focus.
    for with_escape in [false, true] {
        let mut w = small();
        w.tap(f(4), SHIFT);
        w.tap(RIGHT, 0);
        w.tap(if with_escape { ESCAPE } else { ENTER }, 0);
        w.down(A, 0, "k");
        w.up(A);
        w.rest();
        assert_eq!(w.input(), "k", "the arrows");
        for (name, from) in FROM {
            // So many turns, each with what Display SVG does, go by between the last
            // movement and the end, and between that and a second letter.
            for (before, after) in [(0, 0), (1, 0), (2, 1), (9, 9)] {
                let mut w = small();
                w.press(from);
                let to = (from.0 + 50, from.1 + 50);
                w.stage.point(PointerAction::MOVED, to, 0);
                let turns = |w: &mut World, n| {
                    for _ in 0..n {
                        w.turn();
                        w.stage.work();
                        w.stage.now += 5_000_000;
                    }
                };
                turns(&mut w, before);
                if before > 0 {
                    w.down(A, 0, "-");
                    w.up(A);
                }
                ends(&mut w, (!with_escape).then_some(to), "k");
                turns(&mut w, after);
                w.types("l");
                let what = format!("{name}, {with_escape}, {before} and {after} turns");
                assert_eq!((w.pad(), w.input()), (2, "kl".into()), "{what}");
                w.lets_go(to);
                w.check();
            }
        }
    }
}

/// A key that went down while the mouse had a window and is still down when the
/// button goes up: its repeats and its up are nobody's either.
#[test]
fn a_key_that_is_held_through_the_end_of_a_drag() {
    for (name, from) in FROM {
        let mut w = small();
        let by = w.run_in(2);
        w.pads.set_mode(by, Mode::Keys).unwrap();
        w.rest();
        // This one goes down before, so the program hears that it is up again.
        w.down(A + 1, 0, "b");
        let mut w = dragging(w, from);
        w.down(A, 0, "a");
        w.stage.key(A, Action::Repeat, 0, "a");
        w.up(A + 1);
        w.lets_go((from.0 + 50, from.1 + 50));
        w.stage.key(A, Action::Repeat, 0, "a");
        w.up(A);
        w.rest();
        let (number, keys) = w.pads.keys(by, 0).unwrap();
        let keys: Vec<Option<u32>> = keys
            .map(|typed| match typed {
                Typed::Key(key) => Some(key.usage),
                Typed::AllUp { .. } => None,
            })
            .collect();
        assert!(!keys.contains(&Some(A)), "{name}");
        assert!(keys.len() > 1, "{name}: the other one goes down and up");
        // And then it is a key as any other.
        w.down(A, 0, "a");
        w.up(A);
        w.rest();
        assert_eq!(w.pads.keys(by, number).unwrap().1.count(), 2, "{name}");
        w.check();
    }
}

/// Another button stays down in a pad while its window is dragged, twice and more.
/// Display SVG counts places from where the pad was at the first press, so the
/// window that is taken is the one under the pointer all the same.
#[test]
fn a_second_button_that_stays_down_through_drags() {
    let moved = |a: Area, by: (i32, i32)| Area {
        x: a.x + by.0,
        y: a.y + by.1,
        ..a
    };
    let mut w = small();
    let (one, two, console) = (w.area(1), w.area(2), area(&w, Holds::Console));
    w.stage.button(PointerAction::DOWN, (600, 250), 2, 0);
    w.rest();
    w.drag((600, 110), (600, 310));
    let two = moved(two, (0, 200));
    assert_eq!(w.area(2), two);
    // The same window where it is by now, by its title and by its left side.
    w.drag((600, 310), (620, 330));
    let two = moved(two, (20, 20));
    assert_eq!(w.area(2), two);
    w.drag((two.x, 400), (two.x - 30, 400));
    let two = Area {
        x: two.x - 30,
        wide: two.wide + 30,
        ..two
    };
    assert_eq!(w.area(2), two);
    // Another one, and the console's stays.
    w.drag((300, 110), (330, 130));
    assert_eq!(w.area(1), moved(one, (30, 20)));
    assert_eq!((w.area(2), area(&w, Holds::Console)), (two, console));
    assert_eq!(w.pad(), 1);
    // Once all are up it begins anew.
    w.stage.button(PointerAction::UP, (330, 130), 2, 0);
    w.rest();
    w.drag((330, 130), (300, 110));
    assert_eq!(w.area(1), one);
    w.check();
}

/// Display SVG forgets the surface that has the pointer, so dm makes a new one. No
/// release comes from the old one, so the window is let go.
#[test]
fn a_surface_that_is_made_anew_ends_its_drag() {
    for (name, from) in FROM {
        let mut w = dragging(small(), from);
        let was = w.area(2);
        let surface = |w: &World| match name {
            "the title" => w.dm.root().surface(),
            _ => w.dm.canvas(2).unwrap().surface(),
        };
        let (old, by) = (surface(&w), w.run_in(2));
        // The next change is lost: of the rectangle, or of the pad.
        w.stage.refuse = 1;
        match name {
            "the title" => w.moves((from.0 + 60, from.1 + 60)),
            _ => w.write(by, "something new"),
        }
        w.rest();
        assert_ne!(surface(&w), old, "{name}");
        assert_eq!((w.area(2), w.dm.windows().hollow()), (was, None), "{name}");
        w.check();
        w.types("here");
        assert_eq!(w.input(), "here", "{name}");
    }
}

/// The same whenever dm comes to look, also between two of its streams: no letter
/// that is typed behind an end is lost, and none from before it arrives.
#[test]
fn no_letter_behind_a_drag_is_lost() {
    let mut ended = [0; 2];
    for seed in 0..common::runs(60) {
        let mut rng = common::Rng(seed);
        let mut w = small();
        w.command("wp -t");
        let mut wanted = String::new();
        for _ in 0..12 {
            let two = w.area(2);
            let places = handles(&two);
            let inside = places.iter().map(|h| h.1).filter(|p| two.has(p.0, p.1));
            let from = *rng.pick(&Vec::from_iter(inside));
            let to = (
                from.0 + 20 + rng.below(30) as i32,
                from.1 + 20 + rng.below(30) as i32,
            );
            let with_escape = rng.one_in(2);
            ended[usize::from(with_escape)] += 1;
            let mut all = vec![
                Act::Point(PointerAction::DOWN, from),
                Act::Point(PointerAction::MOVED, to),
            ];
            let end = match with_escape {
                true => Act::Key(ESCAPE, Action::Down, ""),
                false => Act::Point(PointerAction::UP, to),
            };
            let behind = [
                end,
                Act::Key(A, Action::Down, "x"),
                Act::Key(A, Action::Up, ""),
                Act::Key(A, Action::Down, "y"),
                Act::Key(A, Action::Up, ""),
            ];
            // The drag has begun, or dm hears of all of it at once. An Escape from
            // before dm knows of the drag empties the line, as without one.
            let begins = with_escape || rng.one_in(4);
            if !begins {
                all.extend(behind);
            }
            for (nth, some) in [&all[..], &behind[..]].into_iter().enumerate() {
                if nth == 1 && !begins {
                    break;
                }
                let acts: Rc<RefCell<VecDeque<Act>>> =
                    Rc::new(RefCell::new(some.iter().copied().collect()));
                let (does, mut dice) = (acts.clone(), common::Rng(rng.next()));
                w.stage.meanwhile = Some(Box::new(move |desk| {
                    while dice.one_in(3)
                        && let Some(act) = does.borrow_mut().pop_front()
                    {
                        act.does(desk);
                    }
                }));
                while !acts.borrow().is_empty() {
                    if rng.one_in(2)
                        && let Some(act) = acts.borrow_mut().pop_front()
                    {
                        act.does(&mut w.stage.desk);
                    }
                    if rng.one_in(2) {
                        w.stage.work();
                    }
                    if rng.one_in(2) {
                        w.turn();
                    }
                    w.stage.now += rng.next() % 3_000_000;
                }
                w.stage.meanwhile = None;
                w.rest();
            }
            if with_escape {
                // The button is still down, and does nothing.
                w.up(ESCAPE);
                w.lets_go(to);
            }
            wanted += "xy";
            assert_eq!(
                (w.pad(), w.input()),
                (2, wanted.clone()),
                "seed {seed}, {from:?} to {to:?}, {with_escape}"
            );
            w.check();
        }
    }
    assert!(ended.iter().all(|n| *n > 100), "{ended:?}");
}
