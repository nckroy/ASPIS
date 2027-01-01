// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! While a button of the pointer is down, all that it does goes to the surface
//! where it went down: so a person can move a window, and mark text past the
//! edge of one.

mod common;

use aspis_display_svg::{
    Desk, Kind, Mode, PIXEL, Point, Size, ToDesk, ToStudio,
    limits::{EVENTS, GONE_AFTER, POINTS},
};
use aspis_interfaces::aspis::surface::v1::types::PointerAction;
use common::{
    DM, F12, NONE, Op, Reader, SMALL,
    Told::{self, Clicked, Lost, Pointer},
    World, shows,
};

const MOVED: PointerAction = PointerAction::MOVED;
const DOWN: PointerAction = PointerAction::DOWN;
const UP: PointerAction = PointerAction::UP;
const WHEEL: PointerAction = PointerAction::WHEEL;

fn does(action: PointerAction, x: i32, y: i32, button: u16) -> Point {
    Point {
        action,
        x: x * PIXEL,
        y: y * PIXEL,
        button,
        wheel: i32::from(action == WHEEL),
        modifiers: NONE,
    }
}

/// What a holder is told of that.
fn told(action: PointerAction, x: i32, y: i32, button: u16) -> Told {
    let wheel = i32::from(action == WHEEL);
    Pointer(action.0, [x * PIXEL, y * PIXEL], button, wheel, 0, None)
}

fn pointed(all: Vec<Told>) -> Vec<Told> {
    let all = all.into_iter();
    all.filter(|t| matches!(t, Pointer(..) | Lost(_))).collect()
}

/// Two programs' windows beside each other, each 100 by 50, on a screen that is
/// larger. The window manager holds the root document.
struct Scene {
    w: World,
    root: u64,
    windows: [u64; 2],
    /// Of the root and the windows.
    readers: Vec<Reader>,
    /// How often the studio was asked what is at a place.
    asked: u32,
}

impl Scene {
    fn open() -> Scene {
        let mut w = World::new();
        w.desk.set_screen(Size {
            width: 400,
            height: 300,
        });
        let windows = [w.window(1), w.window(2)];
        let root = w.root(&windows);
        let readers = [root, windows[0], windows[1]].map(|s| w.reads(s));
        let mut s = Scene {
            w,
            root,
            windows,
            readers: readers.into(),
            asked: 0,
        };
        s.w.rest();
        s.read();
        s.w.heard();
        s
    }

    fn point(&mut self, action: PointerAction, x: i32, y: i32, button: u16) {
        self.w.desk.point(does(action, x, y, button));
        self.rest();
    }

    fn rest(&mut self) {
        while let Some(m) = self.w.desk.next_message() {
            self.asked += u32::from(matches!(m, ToStudio::Hit { .. }));
            self.w.studio.take(m, &mut self.w.pictures);
        }
        self.w.rest();
    }

    /// What the root's holder and those of the windows were told of the
    /// pointer.
    fn read(&mut self) -> [Vec<Told>; 3] {
        let mut all = self.readers.iter_mut();
        let mut next = || all.next().unwrap().read(&mut self.w.desk);
        [next(), next(), next()].map(pointed)
    }
}

/// Moves, other buttons, the wheel and the release go to the surface where the
/// first button went down, wherever they are, at places in it, and without a
/// question to the studio. A program under the way hears nothing.
#[test]
fn all_goes_where_the_button_went_down() {
    let mut s = Scene::open();
    s.point(DOWN, 120, 10, 1);
    s.asked = 0;
    // Over the other window, past the screen's left and upper edge, over the
    // root document, and with a second button.
    s.point(MOVED, 30, 5, 0);
    s.point(MOVED, 0, 0, 0);
    s.point(DOWN, 30, 20, 2);
    s.point(WHEEL, 30, 20, 0);
    s.point(UP, 30, 20, 1);
    s.point(MOVED, 300, 200, 0);
    s.point(UP, 300, 200, 2);
    assert_eq!(s.asked, 0);
    let [root, a, b] = s.read();
    assert_eq!((root, a), (vec![], vec![]));
    let want = [
        told(DOWN, 20, 10, 1),
        // Of moves the newest waits.
        told(MOVED, -100, 0, 0),
        told(DOWN, -70, 20, 2),
        told(WHEEL, -70, 20, 0),
        told(UP, -70, 20, 1),
        told(MOVED, 200, 200, 0),
        told(UP, 200, 200, 2),
    ];
    assert_eq!(b, want);
    // It ended with the last release.
    s.point(MOVED, 30, 5, 0);
    assert_eq!(s.asked, 1);
    let [root, a, b] = s.read();
    assert_eq!((root, a), (vec![], vec![told(MOVED, 30, 5, 0)]));
    assert_eq!(b, []);
    // One that is begun beside the windows is the root document's, also when
    // it goes over a program's.
    s.point(DOWN, 300, 100, 1);
    s.point(MOVED, 130, 10, 0);
    s.point(UP, 30, 10, 1);
    let want = [
        told(DOWN, 300, 100, 1),
        told(MOVED, 130, 10, 0),
        told(UP, 30, 10, 1),
    ];
    assert_eq!(s.read(), [want.to_vec(), vec![], vec![]]);
}

/// A place is worked out from that of the press. So it is right also when the
/// window has another place by then, or the focus is elsewhere.
#[test]
fn a_place_is_worked_out_from_the_press() {
    let mut s = Scene::open();
    let [a, b] = s.windows;
    s.point(DOWN, 110, 10, 1);
    s.w.change(s.root, &[Op::Create(9, shows(a, 0, 0)), Op::Remove(1)])
        .unwrap();
    s.w.change(s.root, &[Op::Create(1, shows(b, 150, 30))])
        .unwrap();
    // It was hidden in between, so its holder heard that it is over.
    s.point(MOVED, 160, 40, 0);
    s.point(UP, 160, 40, 1);
    assert_eq!(s.read()[2], [told(DOWN, 10, 10, 1), Lost(1)]);

    // And now it never goes.
    s.point(DOWN, 160, 40, 1);
    s.w.change(s.root, &[Op::Create(8, shows(a, 0, 50))])
        .unwrap();
    s.w.desk.focus(DM.badge, Some(a)).unwrap();
    s.point(MOVED, 200, 100, 0);
    s.w.desk.focus(DM.badge, None).unwrap();
    s.point(UP, 201, 101, 1);
    let want = [
        told(DOWN, 10, 10, 1),
        told(MOVED, 50, 70, 0),
        told(UP, 51, 71, 1),
    ];
    assert_eq!(s.read()[2], want);
}

/// All is handed out in the order in which it came, also what needs no answer
/// of the studio's while that is slow with another.
#[test]
fn no_event_overtakes_another() {
    let mut s = Scene::open();
    let all = [
        does(MOVED, 5, 1, 0),
        does(DOWN, 10, 1, 1),
        does(MOVED, 150, 2, 0),
        does(UP, 150, 2, 1),
        does(WHEEL, 20, 3, 0),
        does(DOWN, 110, 4, 1),
        does(WHEEL, 10, 5, 0),
        does(UP, 10, 5, 1),
        does(DOWN, 40, 6, 2),
        does(UP, 41, 6, 2),
    ];
    // The studio has said nothing by then.
    for p in all {
        s.w.desk.point(p);
    }
    let mut hits = 0;
    let mut got: Vec<Told> = vec![];
    loop {
        // One question at a time. What is known by then was handed out.
        let mut one = None;
        while let Some(m) = s.w.desk.next_message() {
            if matches!(m, ToStudio::Hit { .. }) {
                assert!(one.is_none());
                hits += 1;
            }
            one = Some(m.clone());
            s.w.studio.take(m, &mut s.w.pictures);
        }
        let [root, a, b] = s.read();
        assert_eq!(root, []);
        got.extend(a);
        got.extend(b);
        if one.is_none() {
            break;
        }
        s.w.studio.turn(&mut s.w.pictures);
        while let Some(m) = s.w.studio.next_message() {
            s.w.desk.take(m);
        }
    }
    // The studio was asked of what comes while no button is down, and of the
    // press.
    assert_eq!(hits, 5);
    let want = [
        told(MOVED, 5, 1, 0),
        told(DOWN, 10, 1, 1),
        told(MOVED, 150, 2, 0),
        told(UP, 150, 2, 1),
        told(WHEEL, 20, 3, 0),
        told(DOWN, 10, 4, 1),
        told(WHEEL, -90, 5, 0),
        told(UP, -90, 5, 1),
        told(DOWN, 40, 6, 2),
        told(UP, 41, 6, 2),
    ];
    assert_eq!(got, want);
}

/// Every way in which a surface loses the pointer: its holder is told that
/// something is missing, if there still is one, and nobody hears more until all
/// buttons are up. Then a press is a press again.
#[test]
fn it_ends_with_the_surface() {
    enum Way {
        Closed,
        ProgramEnds,
        TakenFromThePicture,
        Attention,
        Lock,
    }
    use Way::*;
    for way in [Closed, ProgramEnds, TakenFromThePicture, Attention, Lock] {
        // Also before the studio has said whose the press is.
        for early in [false, true] {
            let mut s = Scene::open();
            let [_, b] = s.windows;
            s.w.desk.point(does(DOWN, 110, 10, 1));
            if !early {
                s.rest();
                s.point(DOWN, 110, 10, 2);
                assert_eq!(s.read()[2].len(), 2);
            }
            let mut there = true;
            match way {
                Closed => {
                    s.w.desk.close(DM.badge, b).unwrap();
                    there = false;
                }
                ProgramEnds => {
                    s.w.desk.settle(|_| true, |n| n != b);
                    there = false;
                }
                TakenFromThePicture => {
                    s.rest();
                    s.w.change(s.root, &[Op::Remove(1)]).unwrap();
                }
                Attention => s.w.down(F12, ""),
                Lock => s.w.desk.lock(DM.badge).unwrap(),
            }
            s.rest();
            if there {
                let got = s.read();
                let taken = matches!(way, TakenFromThePicture);
                let want = match early {
                    true if taken => vec![told(DOWN, 10, 10, 1), Lost(1)],
                    true => vec![],
                    false => vec![Lost(1)],
                };
                assert_eq!(got, [vec![], vec![], want]);
            } else {
                s.readers.pop();
                if early {
                    // By then the root document is what is there.
                    let got = pointed(s.readers[0].read(&mut s.w.desk));
                    let there = [110 * PIXEL, 10 * PIXEL];
                    assert!(matches!(got[..], [Pointer(2, at, ..)] if at == there));
                    continue;
                }
                let quiet = |r: &mut Reader| pointed(r.read(&mut s.w.desk)).is_empty();
                assert!(s.readers.iter_mut().all(quiet));
            }
            let quiet = |s: &mut Scene| {
                let all = s.readers.iter_mut();
                all.for_each(|r| assert_eq!(pointed(r.read(&mut s.w.desk)), []));
            };
            // The buttons are still down.
            s.point(MOVED, 10, 10, 0);
            s.point(WHEEL, 10, 10, 0);
            s.point(DOWN, 10, 10, 3);
            s.point(UP, 10, 10, 1);
            s.point(MOVED, 120, 10, 0);
            s.point(UP, 120, 10, 3);
            quiet(&mut s);
            if !early {
                s.point(MOVED, 11, 10, 0);
                quiet(&mut s);
                s.point(UP, 11, 10, 2);
                quiet(&mut s);
            }
            s.point(DOWN, 210, 10, 1);
            s.point(UP, 12, 10, 1);
            let got = pointed(s.readers[0].read(&mut s.w.desk));
            assert_eq!(got, [told(DOWN, 210, 10, 1), told(UP, 12, 10, 1)]);
        }
    }
}

/// The window manager ends while a button is down, and the next one starts.
/// Neither that nor the sentence that stands there meanwhile hears of the
/// release, and the next press is the new root document's.
#[test]
fn it_ends_with_the_window_manager() {
    for says in [false, true] {
        for up_between in [false, true] {
            let mut s = Scene::open();
            s.point(DOWN, 210, 10, 1);
            assert_eq!(s.read()[0].len(), 1);
            s.w.desk.settle(|_| false, |_| true);
            assert_eq!(s.w.desk.mode(), Mode::Locked);
            if says {
                assert!(s.w.desk.alone(1).is_some());
                s.w.desk.alone(1 + GONE_AFTER);
                s.rest();
            }
            s.point(MOVED, 220, 10, 0);
            if up_between {
                s.point(UP, 220, 10, 1);
            }
            s.w.desk.settle(|_| false, |_| false);
            s.w.desk.open(DM).unwrap();
            while s.w.desk.next_ended().is_some() {}
            s.rest();
            let root = s.w.root(&[]);
            let mut reader = s.w.reads(root);
            s.rest();
            if !up_between {
                s.point(MOVED, 230, 10, 0);
                s.point(UP, 230, 10, 1);
            }
            assert_eq!(pointed(reader.read(&mut s.w.desk)), [], "{says}");
            s.point(DOWN, 7, 7, 1);
            s.point(UP, 8, 8, 1);
            assert_eq!(
                pointed(reader.read(&mut s.w.desk)),
                [told(DOWN, 7, 7, 1), told(UP, 8, 8, 1)],
                "{says} {up_between}"
            );
        }
    }
}

/// A button that goes down and counts as down has lost its release. So the
/// press begins anew, where it is.
#[test]
fn a_release_that_is_lost() {
    let mut s = Scene::open();
    s.point(DOWN, 10, 10, 1);
    s.point(DOWN, 110, 10, 1);
    s.point(MOVED, 10, 20, 0);
    s.point(UP, 10, 20, 1);
    let [root, a, b] = s.read();
    assert_eq!(root, []);
    // The first one's holder isn't left with a button that is down.
    assert_eq!(a, [told(DOWN, 10, 10, 1), Lost(1)]);
    let want = [
        told(DOWN, 10, 10, 1),
        told(MOVED, -90, 20, 0),
        told(UP, -90, 20, 1),
    ];
    assert_eq!(b, want);
    // In the same surface the second press says it all.
    s.point(DOWN, 10, 10, 1);
    s.point(DOWN, 12, 10, 1);
    s.point(UP, 12, 10, 1);
    let want = [(DOWN, 10), (DOWN, 12), (UP, 12)];
    assert_eq!(s.read()[1], want.map(|(a, x)| told(a, x, 10, 1)));
    // A release whose press nobody took is nobody's.
    s.point(UP, 12, 10, 1);
    s.point(UP, 12, 10, 4);
    assert_eq!(s.read().concat(), []);
}

/// The studio is slow, and more comes than may wait. The release of a button
/// that is down waits all the same, so it never stays down. A press that is
/// dropped is dropped with its release.
#[test]
fn a_release_always_has_a_place() {
    let mut s = Scene::open();
    s.w.desk.point(does(DOWN, 10, 10, 1));
    s.w.desk.point(does(DOWN, 10, 10, 2));
    for _ in 0..2 * POINTS {
        s.w.desk.point(does(WHEEL, 10, 10, 0));
    }
    s.w.desk.point(does(DOWN, 10, 10, 3));
    for button in [1, 2, 3, 1, 2, 3] {
        s.w.desk.point(does(UP, 110, 10, button));
    }
    s.rest();
    let [root, a, b] = s.read();
    assert_eq!((root, b), (vec![], vec![]));
    // The first is with the studio, as many wait, and the two ups.
    assert_eq!(a.len(), 1 + POINTS + 2);
    let last = &a[a.len() - 2..];
    assert_eq!(last, [told(UP, 110, 10, 1), told(UP, 110, 10, 2)]);
    s.point(MOVED, 110, 11, 0);
    assert_eq!(s.read()[2], [told(MOVED, 10, 11, 0)]);
}

/// A holder that doesn't read has the beginning of it, and one `lost` where
/// the rest was. Nobody else gets any of it.
#[test]
fn a_holder_that_does_not_read() {
    let mut s = Scene::open();
    s.point(DOWN, 10, 10, 1);
    for i in 0..EVENTS as i32 {
        s.point(WHEEL, 150, i % 9, 0);
    }
    s.point(UP, 150, 10, 1);
    s.point(MOVED, 150, 10, 0);
    let [root, a, b] = s.read();
    assert_eq!((root, b), (vec![], vec![told(MOVED, 50, 10, 0)]));
    assert_eq!(a.len(), EVENTS + 1);
    assert_eq!(a[EVENTS], Lost(2));
}

/// The console's surface has no holder. What a person does over it goes to the
/// window manager's root document, at the screen's place. So the window manager
/// can take hold of its window there.
#[test]
fn over_the_console() {
    let mut s = Scene::open();
    let console = s.w.desk.make_console(SMALL).unwrap();
    s.w.change(s.root, &[Op::Create(5, shows(console, 200, 100))])
        .unwrap();
    s.point(MOVED, 210, 110, 0);
    s.point(DOWN, 211, 110, 1);
    s.point(MOVED, 10, 10, 0);
    s.point(UP, 11, 10, 1);
    // And one that ends there.
    s.point(DOWN, 20, 10, 1);
    s.point(UP, 220, 120, 1);
    s.point(WHEEL, 220, 120, 0);
    let [root, a, b] = s.read();
    let want = [
        told(MOVED, 210, 110, 0),
        told(DOWN, 211, 110, 1),
        told(MOVED, 10, 10, 0),
        told(UP, 11, 10, 1),
        told(WHEEL, 220, 120, 0),
    ];
    assert_eq!(root, want);
    assert_eq!(a, [told(DOWN, 20, 10, 1), told(UP, 220, 120, 1)]);
    assert_eq!(b, []);
    // It isn't a window that could have the focus.
    let clicks = s.w.heard();
    assert_eq!(
        clicks.iter().filter(|t| matches!(t, Clicked(_))).count(),
        1,
        "{clicks:?}"
    );
    // Without a root document nobody hears it.
    s.w.desk.close(DM.badge, s.root).unwrap();
    s.w.desk.point(does(DOWN, 211, 110, 1));
    s.readers.remove(0);
    s.w.rest();
    for r in &mut s.readers {
        assert_eq!(pointed(r.read(&mut s.w.desk)), []);
    }
}

/// The window manager hears of a click for the press that begins, and for no
/// button that goes down while another one is.
#[test]
fn a_click_is_the_first_press() {
    let mut s = Scene::open();
    let [a, _] = s.windows;
    s.point(DOWN, 10, 10, 1);
    assert_eq!(s.w.heard(), [Clicked(a)]);
    s.point(DOWN, 110, 10, 2);
    s.point(UP, 110, 10, 2);
    s.point(MOVED, 110, 10, 0);
    s.point(UP, 110, 10, 1);
    assert_eq!(s.w.heard(), []);
}

/// Keys go where they went, and a passphrase isn't wiped because a button was
/// down over its pad.
#[test]
fn a_pad_keeps_what_was_typed() {
    let mut s = Scene::open();
    let pad = s.w.make(aspis_display_svg::MANAGER, Kind::Pad).unwrap();
    s.w.change(s.root, &[Op::Create(7, shows(pad, 0, 100))])
        .unwrap();
    let mut reader = s.w.reads(pad);
    s.w.down(F12, "");
    s.w.up(F12);
    s.w.desk.focus(DM.badge, Some(pad)).unwrap();
    s.rest();
    s.point(DOWN, 10, 110, 1);
    s.w.types("ab");
    // The window manager takes it from the picture while it waits.
    s.w.change(s.root, &[Op::Remove(7)]).unwrap();
    s.point(UP, 200, 200, 1);
    let got = reader.read(&mut s.w.desk);
    assert!(!got.iter().any(|t| matches!(t, Lost(_))), "{got:?}");
    let typed = |t: &&Told| matches!(t, Told::Down(..));
    assert_eq!(got.iter().filter(typed).count(), 2);
    let pointed = pointed(got);
    assert_eq!(pointed, [told(DOWN, 10, 10, 1)]);
}

/// The farthest places there are.
#[test]
fn places_at_the_end_of_the_numbers() {
    let mut desk: Desk<u8> = Desk::new();
    desk.open(DM).unwrap();
    let root = desk
        .create(
            DM.badge,
            aspis_display_svg::MANAGER,
            Some(Kind::Root),
            SMALL,
        )
        .unwrap();
    let mut reader =
        Reader::open(&mut desk, aspis_display_svg::Whose::Surface(root), None).unwrap();
    // Without a size of the screen, places are as they come.
    let far = |action, v: i32| Point {
        x: v,
        y: -v,
        ..does(action, 0, 0, u16::from(action != MOVED))
    };
    desk.point(far(DOWN, i32::MIN + 1));
    let mut ticket = 0;
    while let Some(m) = desk.next_message() {
        if let ToStudio::Hit { ticket: t, .. } = m {
            ticket = t;
        }
    }
    let under = Some(aspis_display_svg::Under {
        surface: root,
        x: i32::MAX,
        y: i32::MIN,
        element: None,
    });
    desk.take(ToDesk::Hit { ticket, under });
    desk.point(far(MOVED, i32::MAX));
    desk.point(far(UP, i32::MIN + 1));
    let places = pointed(reader.read(&mut desk));
    let places: Vec<_> = places
        .iter()
        .map(|t| match t {
            Pointer(_, at, ..) => *at,
            t => panic!("{t:?}"),
        })
        .collect();
    assert_eq!(places.len(), 3);
    assert_eq!(places[1], [i32::MAX, i32::MIN]);
}

/// A pad of 100 by 50 that has the keys, in a root document that is larger.
struct AtPad {
    w: World,
    root: u64,
    pad: u64,
    at_pad: Reader,
    at_root: Reader,
}

/// At the pad, and beside it.
const ON: i32 = 10;
const BESIDE: i32 = 300;

impl AtPad {
    fn new() -> AtPad {
        let mut w = World::locked();
        w.desk.set_screen(Size {
            width: 400,
            height: 300,
        });
        let (root, pad) = w.with_pad(&[]);
        w.down(F12, "");
        w.up(F12);
        w.desk.focus(DM.badge, Some(pad)).unwrap();
        w.rest();
        assert_eq!(w.desk.mode(), Mode::Entry { pad });
        let (at_pad, at_root) = (w.reads(pad), w.reads(root));
        let mut s = AtPad {
            w,
            root,
            pad,
            at_pad,
            at_root,
        };
        s.at_pad.read(&mut s.w.desk);
        s.at_root.read(&mut s.w.desk);
        s
    }

    fn point(&mut self, action: PointerAction, x: i32) {
        let button = u16::from(matches!(action, DOWN | UP));
        self.w.desk.point(does(action, x, 5, button));
    }

    /// What the pad's holder reads, a letter by its text, and its up not at all.
    fn reads(&mut self) -> String {
        let all = self.at_pad.read(&mut self.w.desk).into_iter();
        all.map(|told| match told {
            Told::Down(.., text) => text,
            Told::Up(..) => String::new(),
            Pointer(action, [x, _], ..) => {
                let what = ["move", "down", "up", "wheel"][usize::from(action) - 1];
                format!("<{what} {}>", x / PIXEL)
            }
            Lost(_) => "<lost>".into(),
            Told::Focus(has) => format!("<focus {has}>"),
            t => panic!("{t:?}"),
        })
        .collect()
    }
}

/// **At a pad no letter overtakes a click,** nor does a click another thing of the
/// pointer's. What was typed before it is read at once, and what comes behind it once
/// the studio has said whose it is, also if it isn't the pad's.
#[test]
fn letters_wait_behind_a_click_at_a_pad() {
    let mut s = AtPad::new();
    s.w.types("a");
    s.point(MOVED, ON + 1);
    s.w.types("b");
    s.point(DOWN, ON);
    s.w.types("c");
    s.point(UP, ON);
    s.w.types("d");
    s.point(DOWN, ON + 20);
    s.point(UP, ON + 20);
    s.w.types("e");
    assert_eq!(s.reads(), "ab");
    // The bell of whoever waits rings once there is more.
    while s.w.desk.next_bell().is_some() {}
    s.w.rest();
    let bell = s.w.desk.bell(s.pad);
    assert!(std::iter::from_fn(|| s.w.desk.next_bell()).any(|b| Some(b) == bell));
    assert_eq!(s.reads(), "<move 11><down 10>c<up 10>d<down 30><up 30>e");
    assert_eq!(s.w.desk.remains(), []);

    // Beside the pad.
    s.point(DOWN, BESIDE);
    s.w.types("f");
    s.point(UP, BESIDE);
    s.w.types("g");
    assert_eq!(s.reads(), "");
    s.w.rest();
    assert_eq!(s.reads(), "fg");
    let want = [told(DOWN, BESIDE, 5, 1), told(UP, BESIDE, 5, 1)];
    assert_eq!(pointed(s.at_root.read(&mut s.w.desk)), want);

    // A movement alone keeps nothing back.
    s.point(MOVED, ON);
    s.w.types("h");
    assert_eq!(s.reads(), "h");
    s.w.rest();
    assert_eq!(s.reads(), "<move 10>");
}

/// The attention key waits for nobody, and wipes what a click kept back. An answer
/// that comes later brings nothing.
#[test]
fn what_waits_behind_a_click_is_wiped_too() {
    let mut s = AtPad::new();
    s.point(DOWN, ON);
    s.w.types("secret");
    assert!(!s.w.desk.remains().is_empty());
    s.w.down(F12, "");
    assert_eq!(s.w.desk.mode(), Mode::Pressed);
    assert_eq!(s.w.desk.remains(), []);
    assert_eq!(s.reads(), "<lost><focus false>");
    s.w.rest();
    assert_eq!(s.reads(), "");

    // Keys that the input side has lost: what was typed goes, and the click stays in
    // front of what comes next.
    let mut s = AtPad::new();
    s.point(DOWN, ON);
    s.w.types("abc");
    s.w.desk.lost();
    assert_eq!(s.w.desk.remains(), []);
    s.w.types("d");
    assert_eq!(s.reads(), "");
    s.w.rest();
    assert_eq!(s.reads(), "<down 10><lost>d");

    // The pad gives the keys to another surface before the answer.
    let mut s = AtPad::new();
    s.point(DOWN, ON);
    s.w.types("abc");
    s.w.desk.focus(DM.badge, Some(s.root)).unwrap();
    assert_eq!(s.w.desk.remains(), []);
    assert_eq!(s.reads(), "<lost><focus false>");
}

/// With no place left for a click, what is typed behind it is lost too, so it never
/// goes where the click would have led away from.
#[test]
fn a_click_without_a_place_takes_the_letters_with_it() {
    let mut s = AtPad::new();
    s.w.types(&"x".repeat(EVENTS / 2));
    s.point(DOWN, ON);
    s.w.types("secret");
    s.w.rest();
    let read = s.reads();
    assert_eq!(read, format!("{}<lost>", "x".repeat(EVENTS / 2)));
    assert_eq!(s.w.desk.remains(), []);
}

/// A click on nothing, and all until its button is up, keep nothing back once that is
/// known.
#[test]
fn a_click_on_nothing_frees_the_letters() {
    let mut s = AtPad::new();
    s.point(DOWN, ON);
    s.w.types("a");
    s.point(MOVED, BESIDE);
    s.w.types("b");
    s.point(UP, BESIDE);
    s.w.types("c");
    assert_eq!(s.reads(), "");
    let asked = std::iter::from_fn(|| s.w.desk.next_message()).find_map(|m| match m {
        ToStudio::Hit { ticket, .. } => Some(ticket),
        _ => None,
    });
    s.w.desk.take(ToDesk::Hit {
        ticket: asked.unwrap(),
        under: None,
    });
    assert_eq!(s.reads(), "abc");
}
