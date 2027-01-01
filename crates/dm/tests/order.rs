// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Keys come on several streams, and dm does them in the order in which they were
//! typed, however late it is.

mod common;
#[path = "common/stage.rs"]
mod stage;
#[path = "common/world.rs"]
mod world;

use std::{cell::RefCell, rc::Rc};

use aspis_display_svg::{Action, Key as Pressed};
use aspis_dm::{
    order::{Before, Next, Order},
    typed,
    windows::Holds,
};
use aspis_interfaces::aspis::surface::v1::types::Modifiers;
use common::{Reached, Rng, runs};
use stage::{DM, Heard, Stage};
use world::{ENTER, ESCAPE, World, f};

const A: u32 = 0x7_0004;
const SHIFT: u8 = 1;

/// Somebody is logged in, with one pad that has a shell.
fn new() -> World {
    World::logged_in(Stage::small(1024, 768))
}

/// Types it without a turn of dm's between.
fn quickly(w: &mut World, text: &str) {
    for letter in text.chars() {
        w.down(A, 0, letter.encode_utf8(&mut [0; 4]));
        w.up(A);
    }
}

fn press(w: &mut World, key: u32, modifiers: u8) {
    w.down(key, modifiers, "");
    w.up(key);
}

/// What stands on dm's line.
fn line(w: &World) -> String {
    let line = w.dm.line().unwrap().pad().input().unwrap();
    line.edit().text().to_string()
}

#[test]
fn a_letter_right_behind_f1_is_on_dms_line() {
    let mut w = new();
    quickly(&mut w, "pad");
    press(&mut w, f(1), 0);
    quickly(&mut w, "line");
    w.rest();
    assert_eq!(line(&w), "line");
    // The pad has what was typed before, and no more.
    w.tap(ESCAPE, 0);
    assert_eq!(w.input(), "pad");
    // And it gets its keys again.
    w.types("!");
    assert_eq!(w.input(), "pad!");
}

/// A command, all typed before dm has a turn, and what follows it.
#[test]
fn a_whole_command_can_be_typed_ahead() {
    let mut w = new();
    quickly(&mut w, "one");
    press(&mut w, f(1), 0);
    quickly(&mut w, "cp");
    press(&mut w, ENTER, 0);
    quickly(&mut w, "two");
    press(&mut w, f(1), SHIFT);
    quickly(&mut w, "three");
    w.rest();
    assert_eq!((w.pad(), w.input()), (3, "three".into()));
    for (pad, has) in [(2, "two"), (1, "one")] {
        let pad = w.pads.get(pad).unwrap();
        assert_eq!(pad.text().input().unwrap().edit().text(), has);
    }
    // The same from dm's line, which has the focus then.
    w.tap(f(1), 0);
    quickly(&mut w, "cp");
    press(&mut w, ENTER, 0);
    quickly(&mut w, "four");
    w.rest();
    assert_eq!((w.pad(), w.input()), (4, "four".into()));
    w.check();
}

/// Two of dm's keys in a row, of which the second is pressed once dm has heard of the
/// first and hasn't moved the focus yet. So the focus goes to the window between the
/// two for a moment, and what is typed then is for the last one.
#[test]
fn nothing_gets_lost_in_a_window_between() {
    // So many of the letters are typed before dm moves the focus.
    for early in 0..=3 {
        let mut w = new();
        w.tap(f(1), SHIFT);
        w.tap(f(1), SHIFT);
        for heard in w.stage.events() {
            w.hear(heard);
        }
        press(&mut w, f(2), 0);
        for heard in w.stage.events() {
            w.hear(heard);
        }
        press(&mut w, f(2), 0);
        quickly(&mut w, &"abc"[..early]);
        w.with(|dm, cx| dm.turn(cx));
        quickly(&mut w, &"abc"[early..]);
        w.rest();
        assert_eq!(w.input(), "abc", "{early} early, in {}", w.pad());
        w.check();
    }
}

/// Nobody has read a question yet that a key right before has raised.
#[test]
fn nothing_typed_ahead_answers_a_question() {
    let mut w = new();
    press(&mut w, f(10), 0);
    press(&mut w, ENTER, 0);
    w.rest();
    assert!(w.dm.asks(), "{}", w.said());
    let windows = w.dm.windows().iter().len();
    w.tap(ENTER, 0);
    assert!(!w.dm.asks());
    assert_eq!(w.dm.windows().iter().len(), windows - 1);
}

/// A click has no order against keys, but what is typed after it into the window
/// goes there.
#[test]
fn a_click_ends_what_a_key_led_to() {
    let mut w = new();
    w.tap(f(1), SHIFT);
    press(&mut w, f(1), 0);
    w.rest();
    w.click(world::middle(&w.area(1)));
    w.types("first");
    assert_eq!((w.pad(), w.input()), (1, "first".into()));
}

// ---- Alone ------------------------------------------------------------------

const S: u64 = 7;
const T: u64 = 8;

fn before(surface: u64, after: u64) -> Option<Before> {
    let surface = Some(surface);
    Some(Before { surface, after })
}

fn all(order: &mut Order<&'static str>) -> Vec<&'static str> {
    let mut all = vec![];
    while let Next::Event(e) = order.step() {
        all.push(e);
    }
    all
}

#[test]
fn a_key_waits_for_one_more_pull_and_no_longer() {
    let mut o = Order::new();
    o.listens(S, 0);
    o.surface(S, 1, Some("a"), false);
    o.screen("F1", before(S, 3));
    o.screen("F2", before(S, 5));
    assert_eq!(o.step(), Next::Pull(S));
    o.surface(S, 2, Some("b"), false);
    // As long as each pull brings something.
    assert_eq!(o.step(), Next::Pull(S));
    o.surface(S, 3, Some("c"), false);
    o.surface(S, 4, Some("d"), false);
    for want in ["a", "b", "c", "F1"] {
        assert_eq!(o.step(), Next::Event(want));
    }
    // The last one was wiped, so it never comes.
    assert_eq!(o.step(), Next::Pull(S));
    o.surface(S, 6, Some("e"), false);
    assert_eq!(all(&mut o), ["d", "F2"]);
    // Another key of dm's may have come before this one, and has.
    o.surface(S, 7, Some("f"), false);
    o.screen("F3", before(S, 5));
    assert_eq!(all(&mut o), ["F3", "e", "f"]);
    assert_eq!(o.step(), Next::Nothing);
    // What was pulled long ago counts.
    o.screen("F4", before(S, 4));
    assert_eq!(all(&mut o), ["F4"]);
}

#[test]
fn what_is_gone_holds_up_nobody() {
    let mut o = Order::new();
    o.listens(S, 0);
    o.surface(S, 1, Some("a"), false);
    o.forget(S);
    o.screen("F1", before(S, 9));
    o.screen("F2", before(99, 9));
    let nobody = Before {
        surface: None,
        after: 0,
    };
    o.screen("F3", Some(nobody));
    // And nobody hears of what comes for it.
    o.surface(S, 2, Some("b"), false);
    assert_eq!(all(&mut o), ["F1", "F2", "F3"]);
    // Something that needs nothing of dm still counts as pulled.
    o.listens(S, 4);
    o.surface(S, 6, None, false);
    o.screen("F4", before(S, 6));
    assert_eq!(all(&mut o), ["F4"]);
}

/// dm has moved the focus from one to the other since its last pass.
#[test]
fn whoever_lost_the_focus_had_the_older_keys() {
    let begin = || {
        let mut o = Order::new();
        o.listens(T, 0);
        o.listens(S, 0);
        o.surface(T, 1, Some("focus"), false);
        o.surface(T, 2, Some("to T"), false);
        o.surface(S, 1, Some("to S"), false);
        o.surface(S, 2, Some("gone"), true);
        o
    };
    let mut o = begin();
    o.screen("F1", before(T, 1));
    assert_eq!(all(&mut o), ["to S", "gone", "focus", "F1", "to T"]);
    let mut o = begin();
    o.screen("F1", before(S, 0));
    assert_eq!(all(&mut o), ["F1", "to S", "gone", "focus", "to T"]);
    // What isn't a key comes after all that was pulled before it.
    let mut o = begin();
    o.screen("F12", None);
    assert_eq!(all(&mut o), ["to S", "gone", "focus", "to T", "F12"]);
}

// ---- Seeded runs --------------------------------------------------------------

/// A person at the keyboard: each key has the next number.
struct Person {
    rng: Rng,
    pressed: u64,
}

impl Person {
    fn types(&mut self, desk: &mut aspis_display_svg::Desk<u8>) {
        for _ in 0..self.rng.below(4) {
            let n = self.pressed;
            self.pressed += 1;
            // One of dm's says its number with the key and its modifiers.
            let (usage, held, text) = match self.rng.one_in(3) {
                true => (f(1 + (n % 11) as u32), (n / 11) as u8, String::new()),
                false => (A, 0, n.to_string()),
            };
            for action in [Action::Down, Action::Up] {
                let text = if action == Action::Down { &text } else { "" };
                desk.key(&Pressed::new(usage, action, Modifiers(held), text).unwrap());
            }
        }
    }
}

/// The number of a key that went down.
fn number(heard: &Heard, last: u64) -> Option<u64> {
    match heard {
        Heard::Key(_, key) if key.action == typed::Action::Down => {
            let n = key.text().parse().unwrap();
            Some(n)
        }
        Heard::Reserved {
            key,
            modifiers,
            down: true,
            ..
        } => {
            let n = u64::from(key - f(1)) + u64::from(*modifiers) * 11;
            // They go round.
            Some(last + (n + 2816 - last % 2816) % 2816)
        }
        _ => None,
    }
}

/// Keys come before each pull, and dm moves the focus between two passes. What
/// comes out is what was typed, one after the other.
#[test]
fn the_order_is_that_in_which_the_keys_were_typed() {
    let mut reached = Reached::default();
    for seed in 0..runs(200) {
        let mut w = new();
        for _ in 0..2 {
            w.tap(f(1), SHIFT);
        }
        let views =
            w.dm.windows()
                .iter()
                .filter_map(|window| match window.holds {
                    Holds::Pad(pad) => w.dm.canvas(pad).unwrap().surface(),
                    Holds::Console => None,
                });
        let surfaces: Vec<u64> = views.chain(w.dm.root().surface()).collect();
        assert_eq!(surfaces.len(), 4);
        let person = Rc::new(RefCell::new(Person {
            rng: Rng(seed),
            pressed: 0,
        }));
        let types = person.clone();
        w.stage.meanwhile = Some(Box::new(move |desk| types.borrow_mut().types(desk)));
        let mut rng = Rng(seed ^ 0xaa);
        let (mut next, mut moves) = (0, 0);
        let mut hears = |all: Vec<Heard>| {
            for heard in &all {
                if let Some(n) = number(heard, next) {
                    assert_eq!(n, next, "seed {seed}");
                    next += 1;
                    reached.add(match heard {
                        Heard::Key(..) => "a letter",
                        _ => "one of dm's",
                    });
                }
            }
        };
        for _ in 0..60 {
            hears(w.stage.events());
            person.borrow_mut().types(&mut w.stage.desk);
            match rng.below(4) {
                0 | 1 => {
                    let to = *rng.pick(&surfaces);
                    w.stage.desk.focus(DM, Some(to)).unwrap();
                    person.borrow_mut().types(&mut w.stage.desk);
                    moves += 1;
                }
                // The letters before it are still there.
                2 => w.stage.desk.lost(),
                _ => {}
            }
        }
        w.stage.meanwhile = None;
        hears(w.stage.events());
        assert_eq!(next, person.borrow().pressed, "seed {seed}");
        (0..moves).for_each(|_| reached.add("another focus"));
    }
    reached.all(1_000, &["a letter", "one of dm's", "another focus"]);
}

/// All that stands anywhere.
fn stands(w: &World) -> Vec<String> {
    let windows = w.dm.windows();
    let focus = windows.focus().map(|w| w.holds);
    let pads = w.pads.iter().map(|p| {
        let input = p.text().input().map(|i| i.edit().text().to_string());
        format!("{}: {input:?} {:?}", p.number(), common::lines(p))
    });
    let state = [
        format!("{focus:?} of {}", windows.iter().len()),
        format!("{} {:?}", w.dm.is_in_line(), line(w)),
    ];
    state.into_iter().chain(pads).collect()
}

/// Whether dm has a turn after each key or only after many, or hears of some keys
/// before its turn and of some after it, what a person has typed ends up in the same
/// places.
#[test]
fn a_slow_dm_does_the_same_as_a_quick_one() {
    let mut reached = Reached::default();
    for seed in 0..runs(150) {
        let mut rng = Rng(seed);
        let [mut quick, mut slow, mut mixed] = [(); 3].map(|()| {
            let mut w = new();
            // Then dm asks nothing. What is typed ahead of a question is dropped
            // by a slow one alone (`nothing_typed_ahead_answers_a_question`).
            w.pads.ended(0, 1);
            w.rest();
            w
        });
        for _ in 0..12 {
            for _ in 0..1 + rng.below(12) {
                let (key, held, text) = match rng.below(12) {
                    0 | 1 => (f(1), 0, ""),
                    2 => (f(1), SHIFT, ""),
                    3 => (f(3), 0, ""),
                    4 => (f(2), 0, ""),
                    5 => (ESCAPE, 0, ""),
                    6 | 7 => (ENTER, 0, ""),
                    _ => (A, 0, *rng.pick(&["c", "p", "t", "n", "w"])),
                };
                for w in [&mut quick, &mut slow, &mut mixed] {
                    w.down(key, held, text);
                    w.up(key);
                }
                quick.rest();
                for _ in 0..rng.below(4) {
                    if rng.below(2) == 0 {
                        for heard in mixed.stage.events() {
                            mixed.hear(heard);
                        }
                    } else {
                        mixed.with(|dm, cx| dm.turn(cx));
                    }
                }
                reached.add(format!("{key:x} {held}"));
            }
            slow.rest();
            mixed.rest();
            assert_eq!(stands(&quick), stands(&slow), "seed {seed}");
            assert_eq!(stands(&quick), stands(&mixed), "seed {seed}, mixed");
        }
        reached.add(format!("{} windows", quick.dm.windows().iter().len()));
        slow.check();
        mixed.check();
    }
    reached.all(10, &["7003a 0", "7003a 1", "70028 0", "6 windows"]);
}
