// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What waits for a reader: how much, in which order, what is merged and what
//! is lost, and that a key is wiped once it was read.

mod common;

use Told::{Answered, Down, End, Focus, Lost, Pointer, Repeat, Resized, Shown, Up, Visible};
use aspis_display_svg::{
    Bell, Kind, MANAGER, NotDone, Point, Refusal, ToStudio, Whose,
    limits::{EVENTS, POINTS, SURFACES},
};
use aspis_interfaces::aspis::surface::v1::types::PointerAction;
use common::{DM, NONE, PATIENCE, PIXEL, Reader, Told, World, rect, shows};

const A: u32 = 'a' as u32;
const B: u32 = 'b' as u32;

fn down(c: char) -> Told {
    Down(c.into(), 0, c.into())
}

fn repeat(c: char) -> Told {
    Repeat(c.into(), 0, c.into())
}

/// A window with the focus, and its reader, who has read all.
fn window() -> (World, u64, Reader) {
    let mut w = World::new();
    let s = w.window(1);
    w.desk.focus(DM.badge, Some(s)).unwrap();
    let mut r = w.reads(s);
    assert_eq!(r.read(&mut w.desk), [Focus(true)]);
    (w, s, r)
}

fn at(action: PointerAction, x: i32) -> Point {
    Point {
        action,
        x: x * PIXEL,
        y: PIXEL,
        button: u16::from(matches!(action, PointerAction::DOWN | PointerAction::UP)),
        wheel: 0,
        modifiers: NONE,
    }
}

#[test]
fn keys_come_in_order_and_are_wiped_once_read() {
    let (mut w, _, mut r) = window();
    w.types("ab");
    let all = r.peek(&mut w.desk, 9);
    let what: Vec<_> = all.iter().map(|(_, t)| t.clone()).collect();
    assert_eq!(what, [down('a'), Up(A, 0), down('b'), Up(B, 0)]);
    assert!(all.is_sorted_by(|a, b| a.0 < b.0));
    // The same pull again gets the same, and with less credit less of it.
    assert_eq!(r.peek(&mut w.desk, 9), all);
    assert_eq!(r.peek(&mut w.desk, 1), all[..1]);
    assert_eq!(w.desk.remains().len(), 4);
    // Who has read the first has it wiped, and nothing else changes.
    r.after = all[0].0;
    assert_eq!(r.peek(&mut w.desk, 9), all[1..]);
    let left = w.desk.remains();
    assert_eq!(left.len(), 3);
    assert!(left.iter().all(|(.., text)| !text.contains(&b'a')));
    assert_eq!(r.read(&mut w.desk).len(), 3);
    assert_eq!(w.desk.remains(), []);
    // A position that was read past gets a gap, never an old key.
    let mut old = Reader {
        after: 0,
        ..r.clone()
    };
    assert_eq!(old.read(&mut w.desk), [Lost(r.after)]);
    // One that nobody was given yet counts as the newest.
    r.after = u64::MAX;
    assert_eq!(r.peek(&mut w.desk, 9), []);
    w.types("a");
    assert_eq!(w.desk.remains().len(), 2);
}

/// What waits stays, and what comes past it is counted. After that no key is
/// down.
#[test]
fn a_full_queue_loses_the_newest() {
    let (mut w, s, mut r) = window();
    w.down(B, "b");
    w.down(1000, "x");
    // Two of the places are taken, and each of these takes two.
    w.types(&"x".repeat(EVENTS / 2 - 1));
    // The states don't need a place.
    w.desk.resize(DM.badge, s, common::SMALL).unwrap();
    let wider = aspis_display_svg::Size {
        width: 7,
        height: 8,
    };
    w.desk.resize(DM.badge, s, wider).unwrap();
    // These are lost, and with them that any key is down.
    w.down(A, "a");
    w.up(B);
    w.repeat(A, "a");
    let mut got = vec![];
    let mut more = 0;
    for _ in 0..PATIENCE {
        let batch = r.pull(&mut w.desk, 7);
        got.extend(batch.into_iter().map(|(_, t)| t));
        if got.len() == EVENTS + 1 {
            break;
        }
        // Until all of it was read, nothing more is taken. A letter counts
        // once: nobody knows of its down, so its up is nobody's.
        w.types("a");
        more += 1;
    }
    assert_eq!(got[0], down('b'));
    assert_eq!(got.last(), Some(&Resized(7, 8)));
    assert!(more > 10);
    assert_eq!(r.pull(&mut w.desk, 9)[0].1, Lost(1 + more));
    // The ups of keys that were told down before are nobody's now.
    w.up(1000);
    w.repeat(1000, "x");
    w.types("a");
    assert_eq!(r.read(&mut w.desk), [down('a'), Up(A, 0)]);
}

#[test]
fn one_repeat_waits() {
    let (mut w, _, mut r) = window();
    w.down(A, "a");
    for _ in 0..500 {
        w.repeat(A, "a");
    }
    assert_eq!(r.read(&mut w.desk), [down('a'), repeat('a')]);
    // The newest one waits, whichever key it is.
    w.repeat(A, "a");
    w.down(B, "b");
    w.repeat(B, "b");
    w.up(B);
    assert_eq!(r.read(&mut w.desk), [down('b'), repeat('b'), Up(B, 0)]);
}

/// Of a state only the newest value waits, at the newest place in the order.
#[test]
fn a_state_waits_once() {
    let mut w = World::new();
    let s = w.window(1);
    let mut r = w.reads(s);
    w.root(&[s]);
    w.rest();
    assert_eq!(r.read(&mut w.desk), [Visible(true)]);
    for i in 1..200 {
        w.change(s, &[common::Op::Create(i, rect(5, 1))]).unwrap();
        w.rest();
        w.measure(s, "x", None).unwrap();
        w.desk.focus(DM.badge, Some(s)).unwrap();
        w.desk.focus(DM.badge, None).unwrap();
    }
    assert_eq!(
        r.read(&mut w.desk),
        [Shown(199), Answered(199, 199), Focus(false)]
    );
    // An answer that is still to come isn't told.
    w.now += 1_000_000_000;
    let asked = w.desk.change(w.now, s, 200, &[]);
    assert_eq!(asked, Err(Refusal::Checking));
    w.measure(s, "x", None).unwrap();
    // Both were answered meanwhile, and one `answered` says so.
    w.rest();
    assert_eq!(r.read(&mut w.desk), [Shown(200), Answered(200, 200)]);
}

#[test]
fn a_pointer_event_finds_its_element() {
    let mut w = World::new();
    let (a, b) = (w.window(1), w.window(2));
    let root = w.root(&[a, b]);
    w.change(b, &[common::Op::Create(77, rect(50, 1))]).unwrap();
    let mut all = [root, a, b].map(|s| w.reads(s));
    w.rest();
    for r in &mut all {
        r.read(&mut w.desk);
    }
    // Neither the focus nor its loss has to do with it.
    w.desk.focus(DM.badge, Some(a)).unwrap();
    w.desk.point(at(PointerAction::DOWN, 120));
    w.desk.point(at(PointerAction::UP, 180));
    // Nobody was told of its down.
    w.desk.point(at(PointerAction::UP, 30));
    w.desk.point(at(PointerAction::WHEEL, 30));
    w.desk.point(at(PointerAction::DOWN, 900));
    w.rest();
    let place = |x: i32| [x * PIXEL, PIXEL];
    assert_eq!(
        all[2].read(&mut w.desk),
        [
            Pointer(2, place(20), 1, 0, 0, Some(77)),
            Pointer(3, place(80), 1, 0, 0, None)
        ]
    );
    let wheel = Pointer(4, place(30), 0, 0, 0, None);
    assert_eq!(all[1].read(&mut w.desk), [Focus(true), wheel]);
    let beside = Pointer(2, place(900), 1, 0, 0, None);
    assert_eq!(all[0].read(&mut w.desk), [beside]);
}

#[test]
fn moves_are_merged() {
    let mut w = World::new();
    let s = w.window(1);
    w.root(&[s]);
    w.rest();
    let mut r = w.reads(s);
    r.read(&mut w.desk);
    // One at the studio, and one that waits.
    for x in 0..500 {
        w.desk.point(at(PointerAction::MOVED, x % 90));
    }
    let hits = std::iter::from_fn(|| w.desk.next_message()).collect::<Vec<_>>();
    assert!(matches!(hits[..], [ToStudio::Hit { ticket: 1, .. }]));
    w.studio.take(hits[0].clone(), &mut w.pictures);
    w.rest();
    let moved = |x: i32| Pointer(1, [x * PIXEL, PIXEL], 0, 0, 0, None);
    // Both found the surface, and the second took the first one's place.
    assert_eq!(r.read(&mut w.desk), [moved(499 % 90)]);
    // Not over a click.
    for (action, x) in [(1, 1), (2, 2), (1, 3), (1, 4), (3, 4), (1, 5), (1, 6)] {
        w.desk.point(at(PointerAction(action), x));
        w.rest();
    }
    let click = |action, x: i32| Pointer(action, [x * PIXEL, PIXEL], 1, 0, 0, None);
    let want = [moved(1), click(2, 2), moved(4), click(3, 4), moved(6)];
    assert_eq!(r.read(&mut w.desk), want);
}

/// Clicks that nobody matches don't pile up.
#[test]
fn only_so_many_clicks_wait() {
    let mut w = World::new();
    let s = w.window(1);
    w.root(&[s]);
    w.rest();
    let mut r = w.reads(s);
    r.read(&mut w.desk);
    for i in 0..500 {
        w.desk.point(at(PointerAction::DOWN, i % 90));
    }
    w.rest();
    // The first is with the studio, and as many wait.
    assert_eq!(r.read(&mut w.desk).len(), 1 + POINTS);
}

#[test]
fn a_newer_stream_takes_over() {
    let (mut w, s, mut first) = window();
    w.types("a");
    let bell = w.desk.bell(s);
    while w.desk.next_bell().is_some() {}
    let mut second = w.reads(s);
    // Whoever waits with the older one is woken, and told.
    assert_eq!(w.desk.next_bell(), bell);
    assert_eq!(first.read(&mut w.desk), [End(5)]);
    // It has all that wasn't read.
    assert_eq!(second.read(&mut w.desk), [down('a'), Up(A, 0)]);
    // The third is told which is to be closed first: the runtime has two.
    let third = w.desk.listen(s).unwrap();
    assert_eq!(third.close, Some(first.cookie as u32));
    w.desk.ended(first.cookie);
    assert_eq!(w.desk.listen(s).unwrap().close, None);
    // One that ends by itself leaves the events for the next.
    w.desk.ended(second.cookie);
    w.types("b");
    assert_eq!(second.read(&mut w.desk), [End(5)]);
    let mut last = Reader::open(&mut w.desk, Whose::Surface(s), Some(second.after)).unwrap();
    assert_eq!(last.read(&mut w.desk), [down('b'), Up(B, 0)]);
    // Nobody else's.
    let screen = w.desk.listen_screen(DM.badge + 1);
    assert_eq!(screen, Err(NotDone::NotTheWindowManager));
}

/// Who holds a surface reads why it ended, but nothing of what waited, and
/// nobody waits for a holder that doesn't read.
#[test]
fn the_last_event_is_the_end() {
    let (mut w, s, mut r) = window();
    w.types("abc");
    w.desk.close(DM.badge, s).unwrap();
    assert_eq!(w.desk.remains(), []);
    assert_eq!(w.desk.next_ended(), None, "its holder hasn't read it");
    assert_eq!(r.read(&mut w.desk), [Told::Closed(1)]);
    assert_eq!(w.desk.next_ended(), Some(s));
    // Without a stream it ends at once.
    let s = w.window(1);
    w.desk.close(DM.badge, s).unwrap();
    assert_eq!(w.desk.next_ended(), Some(s));
    // And when the stream ends, or nobody has a session.
    for by_stream in [true, false] {
        let s = w.window(1);
        let r = w.reads(s);
        w.desk.close(DM.badge, s).unwrap();
        assert_eq!(w.desk.next_ended(), None);
        if by_stream {
            w.desk.ended(r.cookie);
        } else {
            w.desk.settle(|_| true, |_| false);
        }
        assert_eq!(w.desk.next_ended(), Some(s));
    }
    w.rest();
    // And when the place is needed.
    let all: Vec<_> = (0..31).map(|_| w.window(1)).collect();
    let mut readers: Vec<_> = all.iter().map(|s| w.reads(*s)).collect();
    for s in &all {
        w.desk.close(DM.badge, *s).unwrap();
    }
    w.rest();
    assert_eq!(w.make(1, Kind::Window), Err(NotDone::Later));
    w.rest();
    assert!(w.make(1, Kind::Window).is_ok());
    assert_eq!(readers[3].read(&mut w.desk), [End(5)]);
    // When the window manager is gone, that is why.
    let s = w.window(1);
    let mut r = w.reads(s);
    w.desk.settle(|_| false, |_| true);
    assert_eq!(r.read(&mut w.desk), [Told::Closed(2)]);
}

#[test]
fn the_window_manager_hears_of_surfaces() {
    let mut w = World::new();
    let (a, b) = (w.window(1), w.window(2));
    w.change(a, &[common::Op::Create(1, rect(5, 5_000))])
        .unwrap();
    w.root(&[a]);
    w.rest();
    w.desk.set_screen(common::SMALL);
    w.desk.set_screen(common::SMALL);
    // Its budget is 2,000 a round, and it reads after each.
    let two = [Told::Overrun(a, 1), Told::Overrun(a, 2)];
    assert_eq!(w.heard(), [&two[..], &[Told::Screen(100, 50)]].concat());
    // Not of an end that it asked for.
    w.desk.close(DM.badge, a).unwrap();
    w.desk.settle(|_| true, |s| s != b);
    assert_eq!(w.desk.close(DM.badge, a), Err(NotDone::NoSuchSurface));
    assert_eq!(w.heard(), [Told::Ended(b)]);
    assert_eq!(w.desk.close(DM.badge, b), Err(NotDone::NoSuchSurface));
}

/// An end that nobody reads costs its place, and nothing else. The window
/// manager can always close what it was told of, or not told of yet.
#[test]
fn an_end_waits_to_be_read() {
    let mut w = World::locked();
    let all: Vec<_> = (0..31).map(|_| w.window(1)).collect();
    let deaf = |w: &mut World| {
        while w.desk.next_ended().is_some() {}
        while let Some(m) = w.desk.next_message() {
            w.studio.take(m, &mut w.pictures);
        }
        while let Some(m) = w.studio.next_message() {
            w.desk.take(m);
        }
    };
    w.desk.settle(|_| true, |_| false);
    deaf(&mut w);
    assert_eq!(w.make(1, Kind::Window), Err(NotDone::Later));
    // It may close one instead of reading.
    w.desk.close(DM.badge, all[4]).unwrap();
    let new = w.make(1, Kind::Window).unwrap();
    assert_eq!(w.make(1, Kind::Window), Err(NotDone::Later));
    let told = w.heard();
    assert_eq!(told.len(), 30);
    assert!(!told.contains(&Told::Ended(all[4])));
    for _ in 0..30 {
        w.window(2);
    }
    assert!(w.desk.describe(new).is_ok());
}

/// Each place has a bell, and one is rung for all that is new.
#[test]
fn bells() {
    let (mut w, s, _) = window();
    while w.desk.next_bell().is_some() {}
    w.types("abc");
    let mut rung = std::iter::from_fn(|| w.desk.next_bell()).collect::<Vec<_>>();
    assert_eq!(rung, [w.desk.bell(s).unwrap()]);
    w.down(common::F12, "");
    rung = std::iter::from_fn(|| w.desk.next_bell()).collect();
    assert_eq!(rung, [w.desk.bell(s).unwrap(), Bell::Manager]);
    let Some(Bell::Place(at)) = w.desk.bell(s) else {
        panic!();
    };
    assert!(at < SURFACES);
}

/// A key that nobody reads is in no text that a program might log.
#[test]
fn keys_are_not_shown() {
    let (mut w, ..) = window();
    // Its text as it is, escaped, and in octets.
    w.down(0x7_1234, "\u{2603}");
    let key = common::key(0x7_1234, aspis_display_svg::Action::Down, "\u{2603}");
    let all = format!("{:?} {key:?}", w.desk);
    let usage = 0x7_1234.to_string();
    for sign in ["\u{2603}", "2603", "226", "e2", &usage, "71234"] {
        assert!(!all.contains(sign), "{sign}: {all}");
    }
    assert!(!w.desk.remains().is_empty());
    let pad = w.make(MANAGER, Kind::Pad).unwrap();
    assert!(w.desk.bell(pad).is_some());
    let _ = shows(pad, 0, 0);
}
