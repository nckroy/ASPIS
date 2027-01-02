// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Windows, keys, commands, the pointer and the alarm, as a person has them:
//! what is pressed, and what is on the screen then. The half of Display SVG
//! that takes keys is the real one, and the one that draws is the model.

mod common;
#[path = "common/stage.rs"]
mod stage;
#[path = "common/world.rs"]
mod world;

use aspis_display_svg::Action;
use aspis_dm::{
    limits::{PADS, WINDOWS},
    look::{BLUE, BROWN, GREEN, RED},
    pads::Mode,
    person::Up,
    windows::{Area, Holds},
};
use aspis_interfaces::aspis::surface::v1::types::PointerAction;
use common::{last, lines};
use stage::Stage;
use world::{DOWN, ENTER, ESCAPE, LEFT, NAME, RIGHT, TAB, UP, World, f, middle};

const SHIFT: u8 = 1;
const CONTROL: u8 = 2;
const A: u32 = 0x7_0004;

/// Somebody is logged in, with one pad.
fn new() -> World {
    let world = World::logged_in(Stage::small(1024, 768));
    world.check();
    world
}

/// The same with so many pads, of which the last one has the focus. The first
/// one has a shell.
fn with(pads: u32) -> World {
    let mut world = new();
    for _ in 1..pads {
        world.tap(f(1), SHIFT);
    }
    world.check();
    assert_eq!(world.pad(), pads);
    world
}

#[test]
fn the_four_pairs_come_in_their_order() {
    let w = with(5);
    let pairs: Vec<_> = (1..=5)
        .map(|pad| w.dm.windows().of(Holds::Pad(pad)).unwrap().pair)
        .collect();
    assert_eq!(pairs, [BROWN, GREEN, RED, BLUE, BROWN]);
    // And so the grounds of their documents.
    for (pad, pair) in (1..=4).zip([BROWN, GREEN, RED, BLUE]) {
        let surface = w.dm.canvas(pad).unwrap().surface().unwrap();
        let ground = world::drawn(w.document(surface)).remove(0);
        assert!(ground.contains(&format!("{:?}", pair.pale)), "{ground}");
    }
}

/// The first click gives a window the focus and does nothing else.
#[test]
fn a_window_is_clicked_before_it_gets_keys() {
    let mut w = with(2);
    w.types("second");
    w.click(middle(&w.area(1)));
    w.check();
    assert_eq!(w.pad(), 1);
    w.types("first");
    assert_eq!(w.input(), "first");
    // On the letters of the other one's line: its cursor stays at the end.
    w.click(w.place(2, "second", 2));
    w.types("!");
    assert_eq!(w.input(), "second!");
    // And the next click moves it.
    w.click(w.place(2, "second", 2));
    w.types("-");
    assert_eq!(w.input(), "se-cond!");
    // Moving the pointer over a window changes nothing.
    w.stage.point(PointerAction::MOVED, middle(&w.area(1)), 0);
    w.rest();
    assert_eq!(w.pad(), 2);
    // A frame does as well as what is in it.
    let frame = w.area(1);
    w.click((frame.x + 40, frame.y + 10));
    assert_eq!(w.pad(), 1);
    w.check();
}

/// Nobody begins to type in a line that they can't see, and else the windows
/// stay in their order.
#[test]
fn the_focus_uncovers_the_input_line() {
    let order = |w: &World| -> Vec<u32> {
        let pads = w.dm.windows().shown().map(|w| match w.holds {
            Holds::Pad(pad) => pad,
            Holds::Console => 0,
        });
        pads.collect()
    };
    // The third lies in the first one's column, down to its lower side.
    let mut w = with(3);
    assert_eq!(order(&w), [1, 2, 3]);
    // Nothing covers the second one.
    w.click(middle(&w.area(2)));
    assert_eq!((w.pad(), order(&w)), (2, vec![1, 2, 3]));
    let title = w.area(1);
    w.click((title.x + 40, title.y + 10));
    assert_eq!((w.pad(), order(&w)), (1, vec![2, 3, 1]));
    w.types("seen");
    assert_eq!(w.input(), "seen");
    // The same with the key.
    w.tap(f(2), 0);
    w.tap(f(2), 0);
    assert_eq!((w.pad(), order(&w)), (3, vec![2, 1, 3]));

    // A window over the upper part alone leaves the line free, and one more
    // step down covers the end of it.
    for (covered, wanted) in [(false, vec![1, 2]), (true, vec![2, 1])] {
        let mut w = with(2);
        let (one, two) = (w.area(1), w.area(2));
        w.command("wme");
        for _ in 0..(two.x - one.right() + 40) / 10 + 1 {
            w.tap(LEFT, 0);
        }
        w.tap(ENTER, 0);
        w.command("wge");
        // As high as the first one, or two rows less.
        for _ in 0..if covered { 0 } else { 6 } {
            w.tap(UP, 0);
        }
        w.tap(ENTER, 0);
        let (one, two) = (w.area(1), w.area(2));
        assert!(one.meets(&two), "{one:?} {two:?}");
        w.click((one.x + 40, one.y + 10));
        assert_eq!((w.pad(), order(&w)), (1, wanted), "{one:?} {two:?}");
        w.check();
    }

    // A pad has the line as well while its program takes each key.
    let mut w = with(3);
    let by = w.run_in(1);
    w.pads.set_mode(by, Mode::Keys).unwrap();
    w.rest();
    w.click((title.x + 40, title.y + 10));
    assert_eq!((w.pad(), order(&w)), (1, vec![2, 3, 1]));
    w.check();
}

/// However much a program writes, the alarm is lit once.
#[test]
fn the_alarm_is_lit_once_for_much_writing() {
    let mut w = with(2);
    let by = w.run_in(1);
    assert!(w.dm.alarm().is_none(), "dm's own words call nobody");
    w.write(by, "seen by all");
    w.rest();
    let root = w.dm.root().surface().unwrap();
    // Under another window now.
    w.command("wfull");
    let sent = w.stage.sent[&root].0;
    for nth in 0..500 {
        w.write(by, &format!("line {nth}"));
        if nth % 10 == 0 {
            w.rest();
        }
    }
    w.rest();
    assert_eq!(w.stage.sent[&root].0, sent + 1, "the root is drawn once");
    let called = w.dm.windows().get(w.dm.alarm().unwrap()).unwrap();
    assert_eq!(called.holds, Holds::Pad(1));
    w.check();
    // Accepted, and still covered: the next word lights it again.
    w.command("aa");
    assert!(w.dm.alarm().is_none());
    w.write(by, "more");
    w.rest();
    assert!(w.dm.alarm().is_some());
    w.command("ap");
    assert!(w.dm.alarm().is_none());
    assert_eq!(w.pad(), 1);
    // Now everybody sees it, so it needs no alarm.
    w.write(by, "more");
    w.rest();
    assert!(w.dm.alarm().is_none());
    // Hidden.
    w.command("wi");
    w.write(by, "more");
    w.rest();
    assert!(w.dm.alarm().is_some());
    w.command("ap");
    assert_eq!(w.pad(), 1);
    w.check();
}

#[test]
fn a_held_f10_closes_one_window() {
    let mut w = with(4);
    for left in [3, 2] {
        w.down(f(10), 0, "");
        for _ in 0..50 {
            w.stage.key(f(10), Action::Repeat, 0, "");
            w.rest();
        }
        assert_eq!(w.dm.windows().iter().len(), left);
        w.up(f(10));
        w.rest();
        w.check();
    }
}

/// Display SVG says that a key went up. If dm never hears that, F12 and a stream
/// that lost something make up for it.
#[test]
fn no_key_is_held_for_ever() {
    let mut w = new();
    let down = |w: &mut World| {
        w.hear(stage::Heard::Reserved {
            key: f(1),
            modifiers: SHIFT,
            down: true,
            from: None,
        });
        w.rest();
        w.dm.windows().iter().len()
    };
    assert_eq!((down(&mut w), down(&mut w)), (2, 2));
    w.hear(stage::Heard::Lost(None));
    assert_eq!((down(&mut w), down(&mut w)), (3, 3));
    w.f12();
    w.tap(ESCAPE, 0);
    assert_eq!((down(&mut w), down(&mut w)), (4, 4));
}

/// A program that runs isn't closed without a question, and nothing that was
/// typed into its pad answers it.
#[test]
fn closing_asks_if_a_program_runs() {
    let mut w = new();
    let by = w.shell(1);
    w.types("rm");
    // Enter right behind F10, before dm has had a turn: nobody has read the
    // question yet, and it isn't for the pad either.
    w.down(f(10), 0, "");
    w.stage.key(ENTER, Action::Down, 0, "");
    w.rest();
    assert!(w.dm.asks());
    assert_eq!(w.pads.read(by, 0).unwrap().1, None);
    assert!(w.said().contains("A program runs in pad0000."));
    w.up(f(10));
    // Neither do letters, and none of them arrives anywhere.
    w.types("yes");
    w.tap(TAB, 0);
    w.check();
    assert!(w.dm.asks());
    w.tap(ESCAPE, 0);
    assert!(!w.dm.asks());
    // What was typed before F10 still stands there.
    assert_eq!((w.pad(), &*w.input()), (1, "rm"));
    // Another key of dm's is a no as well.
    w.tap(f(10), 0);
    w.tap(f(2), 0);
    assert!(!w.dm.asks());
    w.tap(ENTER, 0);
    assert_eq!(w.dm.windows().iter().len(), 1);
    // And now yes.
    w.tap(f(10), 0);
    w.tap(ENTER, 0);
    assert_eq!(w.dm.windows().iter().len(), 0);
    let state = w.pads.state(by).unwrap().unwrap();
    assert!(state.closed && state.stops == 0);
    w.check();
    // With -q it hears "stop" before.
    let mut w = new();
    let by = w.shell(1);
    w.tap(f(10), SHIFT);
    w.tap(ENTER, 0);
    let state = w.pads.state(by).unwrap().unwrap();
    assert!(state.closed && state.stops == 1);
    // What was begun and never ended is said elsewhere.
    let mut w = with(2);
    let by = w.run_in(1);
    w.pads.changing(by, b"dlt a").unwrap();
    w.command("tn");
    w.command("wc");
    w.tap(ENTER, 0);
    assert!(w.said().contains("dlt a"), "{}", w.said());
    assert!(w.said().contains("may or may not have happened"));
}

/// Who types on dm's line already has the same surface before and after the
/// question. An Enter too many isn't the answer all the same.
#[test]
fn a_question_takes_no_key_before_it_is_on_the_screen() {
    type Asks = fn(&mut World);
    let ways: [(&str, Asks); 4] = [
        ("wc and Enter", |w| {
            for letter in ["w", "c"] {
                w.down(A, 0, letter);
                w.up(A);
            }
            w.down(ENTER, 0, "");
            w.up(ENTER);
        }),
        ("F10", |w| w.down(f(10), 0, "")),
        ("Shift and F10", |w| w.down(f(10), SHIFT, "")),
        // dm has asked, and Display SVG hasn't got the words yet.
        ("F10 and a turn", |w| {
            w.down(f(10), 0, "");
            w.turn();
            assert!(w.dm.asks());
        }),
    ];
    for (what, asks) in ways {
        let mut w = new();
        let by = w.shell(1);
        w.tap(f(1), 0);
        assert!(w.dm.is_in_line());
        asks(&mut w);
        for key in [ENTER, ESCAPE, ENTER] {
            w.down(key, 0, "");
            w.up(key);
        }
        w.rest();
        w.check();
        assert!(w.dm.asks(), "{what}");
        assert_eq!(w.dm.windows().iter().len(), 1, "{what}");
        let state = w.pads.state(by).unwrap().unwrap();
        assert!(!state.closed && state.stops == 0, "{what}");
        // Now it can be read.
        w.tap(ENTER, 0);
        assert_eq!(w.dm.windows().iter().len(), 0, "{what}");
    }
}

/// Display SVG has all of the question's words, and nobody can read them, since
/// its picture doesn't get to the glass: the display's driver is gone, or slow.
/// Enter and Escape answer nothing then. Once it is there, they do.
#[test]
fn a_question_that_nobody_can_read_takes_no_key() {
    let halves: [fn() -> Stage; 2] = [|| Stage::small(1024, 768), || Stage::real(1024, 768)];
    for (half, modifiers) in halves.into_iter().flat_map(|h| [(h, 0), (h, SHIFT)]) {
        let mut w = World::logged_in(half());
        let by = w.shell(1);
        w.stage.is_dark = true;
        w.tap(f(10), modifiers);
        assert!(w.dm.asks() && w.dm.root().is_settled(), "it has the words");
        for key in [ENTER, ESCAPE, ENTER] {
            w.tap(key, 0);
        }
        // What is drawn meanwhile, and isn't shown either, changes nothing.
        w.write(by, "more");
        w.rest();
        w.tap(ENTER, 0);
        assert!(w.dm.asks());
        assert_eq!(w.dm.windows().iter().len(), 1);
        let state = w.pads.state(by).unwrap().unwrap();
        assert!(!state.closed && state.stops == 0);

        w.stage.is_dark = false;
        w.rest();
        w.check();
        assert!(w.dm.asks());
        w.tap(ENTER, 0);
        assert!(!w.dm.asks());
        assert_eq!(w.dm.windows().iter().len(), 0);
    }
}

/// Display SVG ends while the question isn't on the screen. Its next run counts
/// the changes from 1 again, and an old question isn't taken for shown there.
#[test]
fn a_new_root_document_counts_anew() {
    let mut w = with(1);
    w.shell(1);
    for _ in 0..20 {
        w.tap(f(1), 0);
        w.tap(ESCAPE, 0);
    }
    w.stage.is_dark = true;
    w.tap(f(10), 0);
    // The root's surface is made anew, and all of it is drawn again.
    let before = w.dm.root().surface();
    w.stage.refuse = 1;
    w.dm.set_time("another time");
    w.rest();
    assert_ne!(w.dm.root().surface(), before);
    w.tap(ENTER, 0);
    assert!(w.dm.asks());
    w.stage.is_dark = false;
    w.rest();
    assert!(w.dm.asks());
    w.tap(ENTER, 0);
    assert!(!w.dm.asks());
}

/// F1 and Escape at once lead back to the pad, and the focus never moves. What
/// is typed there later is the pad's, also if a click on dm's line comes first.
#[test]
fn a_short_way_to_dms_line_and_back_leaves_nothing_behind() {
    const LINE: (i32, i32) = (100, 755);
    let line = |w: &World| {
        let line = w.dm.line().unwrap().pad().input().unwrap();
        line.edit().text().to_owned()
    };
    let types_and_clicks = |w: &mut World| {
        for letter in ["s", "e", "c"] {
            w.down(A, 0, letter);
            w.up(A);
        }
        w.stage.point(PointerAction::DOWN, LINE, 0);
        w.stage.point(PointerAction::UP, LINE, 0);
        // Display SVG knows what was hit before dm has a turn.
        w.stage.work();
        w.rest();
    };
    let mut w = new();
    w.down(f(1), 0, "");
    w.up(f(1));
    w.down(ESCAPE, 0, "");
    w.up(ESCAPE);
    w.rest();
    assert!(!w.dm.is_in_line());
    w.check();
    types_and_clicks(&mut w);
    assert!(w.dm.is_in_line());
    assert_eq!((&*line(&w), &*w.input()), ("", "sec"));
    w.check();
    // dm has turns before it hears that the focus has moved. What comes from the
    // pad until then is still for the line.
    let mut w = new();
    let pad = w.dm.canvas(1).unwrap().surface().unwrap();
    w.down(f(1), 0, "");
    w.turn();
    w.with(|dm, cx| dm.turn(cx));
    let s = aspis_dm::typed::Key::new(A, aspis_dm::typed::Action::Down, 0, "s");
    w.hear(stage::Heard::Key(pad, s.unwrap()));
    w.up(f(1));
    w.rest();
    assert_eq!((&*line(&w), &*w.input()), ("s", ""));
    // Who is on the way to the line already stays on it with a click there.
    let mut w = new();
    w.down(f(1), 0, "");
    w.up(f(1));
    types_and_clicks(&mut w);
    assert_eq!((&*line(&w), &*w.input()), ("sec", ""));
    // The same way without a turn of dm's before the click.
    let mut w = new();
    let pad = w.dm.canvas(1).unwrap().surface();
    let root = w.dm.root().surface().unwrap();
    let key = |usage, text: &str| {
        let key = aspis_dm::typed::Key::new(usage, aspis_dm::typed::Action::Down, 0, text);
        stage::Heard::Key(pad.unwrap(), key.unwrap())
    };
    let f1 = |down| stage::Heard::Reserved {
        key: f(1),
        modifiers: 0,
        down,
        from: pad,
    };
    let click = stage::Heard::Pointer(root, aspis_dm::dm::Press::Down, LINE);
    for heard in [f1(true), f1(false), key(ESCAPE, ""), click, key(A, "s")] {
        w.hear(heard);
    }
    assert!(w.dm.is_in_line());
    assert_eq!((&*line(&w), &*w.input()), ("", "s"));
}

/// Whatever is held beside them.
#[test]
fn no_program_ever_gets_f12_or_a_function_key() {
    let mut w = new();
    let by = w.shell(1);
    w.pads.set_mode(by, Mode::Keys).unwrap();
    let mut after = 0;
    for modifiers in 0..=u8::MAX {
        for key in (1..=11).chain([12, 13, 24]) {
            // From F13 on the numbers go on elsewhere.
            let usage = if key > 12 { 0x7_005b + key } else { f(key) };
            w.down(usage, modifiers, "");
            w.up(usage);
        }
        w.rest();
        let (last, keys) = w.pads.keys(by, after).unwrap();
        assert_eq!(keys.count(), 0, "with {modifiers:#x}");
        after = last;
        assert_eq!(w.dm.person().up(), Up::Choices);
        w.tap(ESCAPE, 0);
        // Whatever they did: the pad with the program gets the keys again.
        w.command("wc");
        w.tap(ESCAPE, 0);
        let others = w.dm.windows().iter().len() - 1;
        for _ in 0..others {
            if w.pad() == 1 {
                w.command("tn");
            }
            w.command("wc");
        }
        assert_eq!(w.dm.windows().iter().len(), 1);
        if w.dm.windows().focus().is_none() {
            w.command("wi -w 0");
        }
        assert_eq!(w.pad(), 1);
    }
    // The program does get other keys.
    w.tap(A, 0);
    assert_eq!(w.pads.keys(by, after).unwrap().1.count(), 2);
}

#[test]
fn kd_changes_keys_until_the_logout_but_never_f12() {
    let mut w = with(2);
    for key in ["f12", "F12", "f12s"] {
        w.command(&format!("kd {key} wc"));
        assert_eq!(
            w.said(),
            "F12 is the attention key, and nothing changes it."
        );
    }
    w.f12();
    assert_eq!(w.dm.person().up(), Up::Choices);
    w.tap(ESCAPE, 0);
    w.command("kd f1 wc");
    assert!(w.said().contains("f1 stays tdm"));
    w.command("kd f5s wfull");
    w.tap(f(5), SHIFT);
    assert!(w.dm.windows().focus().unwrap().is_full());
    w.command("kd f5s");
    assert_eq!(w.said(), "f5s is wfull");
    w.command("kd f5s nonsense");
    w.command("kd f5s");
    assert_eq!(w.said(), "f5s is wfull");
    w.log_out();
    w.log_in();
    w.command("kd f5s");
    assert_eq!(w.said(), "f5s is free.");
}

#[test]
fn dms_line_takes_commands() {
    let mut w = new();
    w.types("in the pad");
    w.command("cp");
    assert_eq!(w.dm.windows().iter().len(), 2);
    // Whoever is done there types into a pad again.
    w.types("next");
    assert_eq!(w.input(), "next");
    w.command("nonsense");
    assert!(!w.said().is_empty());
    assert!(!w.dm.is_in_line());
    // Escape leaves, and so does a click into a window.
    w.tap(f(1), 0);
    w.types("half");
    w.tap(ESCAPE, 0);
    assert!(!w.dm.is_in_line());
    w.click((20, 768 - 10));
    assert!(w.dm.is_in_line());
    w.types("ha");
    w.click(middle(&w.area(1)));
    assert!(!w.dm.is_in_line());
    assert_eq!(w.input(), "in the pad");
    // F6 and F7 are for wherever the person types.
    w.tap(f(5), 0);
    w.tap(A, CONTROL);
    w.tap(f(6), 0);
    assert_eq!(w.dm.copied().text(), "in the pad");
    w.tap(f(1), 0);
    w.tap(f(7), 0);
    let line = w.dm.line().unwrap().pad().input().unwrap();
    assert_eq!(line.edit().text(), "in the pad");
    w.tap(ESCAPE, 0);
    assert_eq!(w.input(), "in the pad");
    w.check();
}

/// Help comes in one window of dm's own, which is only read.
#[test]
fn help_has_one_window() {
    let mut w = new();
    w.tap(f(9), SHIFT);
    assert_eq!(w.dm.windows().iter().len(), 2);
    let page = w.pad();
    assert!(w.seen().contains("Help"));
    w.types("x");
    assert!(w.pads.get(page).unwrap().text().input().is_none());
    // No shell gets it for a pad.
    let by = w.shell(9);
    assert!(w.pads.state(by).unwrap().is_none());
    assert!(!w.pads.get(page).unwrap().has_program());
    w.command("help keys");
    assert_eq!((w.pad(), w.dm.windows().iter().len()), (page, 2));
    assert!(w.seen().contains("The function keys"));
    let shown = lines(w.pads.get(page).unwrap());
    assert!(shown.iter().any(|(_, line)| line.contains("wfull")));
    // Without a function key, and on a keyboard that hides them.
    let says = |w: &World, words: &str| {
        let all = lines(w.pads.get(page).unwrap());
        assert!(all.iter().any(|(_, l)| l.contains(words)), "{all:?}");
    };
    says(&w, "The mouse moves a window by its title");
    says(&w, "On a Mac laptop hold fn");
    for (command, mouse) in [("help wme", "pull its title"), ("help wge", "pull one of")] {
        w.command(command);
        says(&w, mouse);
        says(&w, "On a Mac laptop hold fn");
    }
    w.command("wi");
    w.command("help wi");
    assert_eq!((w.pad(), w.dm.windows().iter().len()), (page, 2));
    w.check();
    // Closed without a question, and the next one opens a new one.
    w.command("wc");
    assert_eq!(w.dm.windows().iter().len(), 1);
    w.command("help");
    assert_ne!(w.pad(), page);
    // Each command has one row.
    let shown = lines(w.pads.get(w.pad()).unwrap());
    assert!(shown.iter().all(|(_, line)| line.chars().count() < 80));
}

#[test]
fn hidden_windows_come_back_by_name() {
    let mut w = with(4);
    let by = w.run_in(2);
    w.pads.set_title(by, b"Letters to a friend").unwrap();
    w.rest();
    let focus = |w: &World| w.dm.windows().focus().map(|w| w.holds);
    for _ in 0..4 {
        w.command("wi");
        w.check();
    }
    assert_eq!(focus(&w), None);
    // The keys go to nobody but dm's line.
    w.types("lost");
    // Its own name stands in the bar, and no program's word.
    assert!(!w.seen().contains("Letters"));
    w.command("wi -w letters");
    assert_eq!(w.pad(), 2);
    w.command("wi -w PAD0003");
    assert_eq!(w.pad(), 4);
    w.command("wi -w pad");
    assert_eq!(
        w.said(),
        "Several are called so: pad0000, pad0002.",
        "{}",
        w.said()
    );
    // By the number in its name, which begins at 0.
    w.command("wi -w 2");
    assert_eq!(w.pad(), 3);
    w.command("wi -w nobody");
    assert_eq!(w.said(), "No hidden window is called so.");
    w.command("wi -w");
    assert_eq!(w.pad(), 1);
    assert_eq!(w.input(), "");
    w.command("wi -w");
    assert_eq!(w.said(), "No window is hidden.");
    w.check();
}

#[test]
fn a_window_moves_and_grows_with_the_arrows() {
    let mut w = with(2);
    w.types("text");
    let before = w.area(2);
    w.tap(f(4), SHIFT);
    for _ in 0..3 {
        w.tap(LEFT, 0);
        w.tap(UP, 0);
        w.check();
    }
    w.tap(DOWN, 0);
    // It is still where it was, and only the hollow one moves.
    assert_eq!(w.area(2), before);
    assert!(w.said().starts_with("The arrows move it. Enter keeps"));
    assert_ne!(w.dm.windows().hollow().unwrap().area, before);
    w.types("nobody gets this");
    w.tap(ENTER, 0);
    let moved = w.area(2);
    assert!(moved.x < before.x && moved.wide == before.wide);
    // Enter keeps nothing any more, so dm says it no longer.
    assert_eq!((w.said(), w.output().as_str()), ("", ""));
    w.tap(f(4), 0);
    assert!(w.said().starts_with("The arrows change its size. "));
    w.tap(LEFT, 0);
    w.tap(LEFT, SHIFT);
    w.tap(RIGHT, SHIFT);
    w.tap(ENTER, 0);
    assert!(w.area(2).wide < moved.wide);
    w.check();
    let kept = w.area(2);
    w.tap(f(4), SHIFT);
    w.tap(LEFT, 0);
    w.tap(ESCAPE, 0);
    assert_eq!(w.area(2), kept);
    assert_eq!(w.said(), "");
    assert_eq!(w.input(), "text");
}

#[test]
fn the_screen_gets_another_size() {
    let mut w = with(3);
    for (wide, high) in [(640, 400), (1920, 1080), (1024, 768)] {
        w.stage.desk.set_screen(aspis_display_svg::Size {
            width: wide as u32,
            height: high as u32,
        });
        w.rest();
        assert_eq!(w.dm.screen(), (wide, high));
        w.check();
        w.command("wfull");
        let room = w.dm.windows().room();
        assert_eq!(w.dm.windows().focus().unwrap().area, room);
        w.check();
        w.command("wfull");
        w.check();
    }
}

#[test]
fn the_consoles_window_is_never_closed() {
    let mut w = World::new(Stage::small(1024, 768));
    w.logs = true;
    w.log_in();
    let console = w.stage.desk.console().unwrap();
    w.command("tn");
    assert_eq!(w.dm.windows().focus().unwrap().holds, Holds::Console);
    w.check();
    for command in ["xc", "dr", "pp 1", "/text/"] {
        w.command(command);
        assert!(w.said().contains("console"), "{command}: {}", w.said());
    }
    w.command("wc");
    assert!(w.said().contains("The console is only hidden."));
    assert_eq!(w.dm.windows().iter().len(), 2);
    assert!(!w.stage.is_shown(console));
    w.command("wi -w console");
    assert!(w.stage.is_shown(console));
    w.check();
}

#[test]
fn a_search_goes_on_in_steps() {
    let mut w = new();
    let by = w.shell(1);
    for nth in 0..2_000 {
        w.write(by, &format!("line {nth}"));
        w.stage.now += 1_000_000;
    }
    w.rest();
    w.command("\\line 777\\");
    assert!(w.seen().contains("line 777\n"), "{}", w.seen());
    w.check();
    w.command("/line 1500/");
    assert!(w.seen().contains("line 1500\n"));
    w.command("/not there/");
    assert_eq!(w.said(), "It isn't there.");
    w.command("pt");
    assert!(w.seen().contains("line 0\n"));
    w.command("pb");
    assert!(w.seen().contains("line 1999\n"));
    w.check();
}

#[test]
fn the_pointer_marks_scrolls_and_chooses() {
    let mut w = new();
    let by = w.shell(1);
    for nth in 100..200 {
        w.write(by, &format!("word{nth} and more"));
        w.stage.now += 10_000_000;
    }
    w.rest();
    // Dragged over letters, and copied.
    let from = w.place(1, "word199", 0);
    let to = w.place(1, "word199", 7);
    w.stage.point(PointerAction::DOWN, from, 0);
    w.stage.point(PointerAction::MOVED, to, 0);
    w.rest();
    w.stage.point(PointerAction::UP, to, 0);
    w.rest();
    w.check();
    w.tap(f(6), 0);
    assert_eq!(w.dm.copied().text(), "word199");
    w.command("pb");
    // The wheel.
    let at = middle(&w.area(1));
    assert!(!w.seen().contains("word150"));
    for _ in 0..20 {
        w.stage.point(PointerAction::WHEEL, at, 1);
        w.rest();
    }
    assert!(!w.seen().contains("word199"));
    w.check();
    for _ in 0..40 {
        w.stage.point(PointerAction::WHEEL, at, -1);
        w.rest();
    }
    assert!(w.seen().contains("word199"));
    // With the cursor up there the view stays. A click into the input line goes
    // back to the end.
    let area = w.area(1);
    w.click((area.x + 50, area.y + area.high - 10));
    // A name that is clicked goes into the input line.
    let span = aspis_pad::transcript::Span {
        text: b"notes",
        kind: aspis_pad::transcript::Kind::Path,
        names: Some(b"/home/notes"),
    };
    w.pads.write(w.stage.now, by, &[&[span]]).unwrap();
    w.rest();
    w.click(w.place(1, "notes", 2));
    assert!(w.input().contains("/home/notes"), "{}", w.input());
    w.check();
}

/// Sixteen windows, and no more. Every one of them can be used.
#[test]
fn there_are_sixteen_windows_at_most() {
    let mut w = with(PADS as u32);
    assert_eq!(w.dm.windows().iter().len(), WINDOWS);
    w.command("cp");
    assert_eq!(w.said(), "There are 16 windows, and no room for more.");
    w.command("help");
    assert_eq!(w.said(), "There are 16 windows, and no room for more.");
    for _ in 0..WINDOWS {
        w.command("tn");
        w.types("x");
        assert_eq!(w.input(), "x");
        w.command("wfull");
        w.check();
        w.command("wfull");
    }
    w.check();
}

/// A surface that ends by itself comes again, with all that was in it.
#[test]
fn a_surface_that_ends_comes_again() {
    let mut w = with(2);
    w.types("still here");
    let surfaces = [w.dm.canvas(2).unwrap().surface(), w.dm.root().surface()];
    for surface in surfaces.map(Option::unwrap) {
        w.stage.desk.close(stage::DM, surface).unwrap();
        w.hear(stage::Heard::Ended(surface));
        w.rest();
        // Without the root the screen was locked, or its pad was gone.
        if w.dm.person().up() != Up::Windows {
            w.f12();
        }
    }
    w.types("!");
    assert_eq!(w.input(), "still here!");
    assert!(w.seen().contains("still here!"));
}

/// What dm says is cut only while somebody works on.
#[test]
fn a_long_answer_is_whole_until_the_next_key() {
    let mut w = new();
    w.shell(1);
    w.tap(f(10), 0);
    // It takes more than one row, wherever that breaks.
    let output = |w: &World| w.output().split_whitespace().collect::<String>();
    assert!(output(&w).ends_with("Escapekeepsit."), "{}", w.seen());
    w.tap(ESCAPE, 0);
    let area: Area = w.area(1);
    assert!(w.dm.windows().room().holds(&area));
    assert!(!output(&w).contains("keepsit"));
    assert!(w.seen().contains(NAME));
    assert_eq!(last(w.pads.get(1).unwrap(), 1).len(), 1);
}

/// A shell whose transcript is so long that a search of it takes several turns,
/// and a search that has begun.
fn searching(text: &str) -> World {
    let mut w = new();
    let by = w.shell(1);
    for nth in 0..4_000 {
        w.write(by, &format!("{nth:<100}"));
        w.stage.now += 1_000_000;
    }
    w.write(by, "the needle");
    w.rest();
    w.tap(f(1), 0);
    w.types(text);
    w.down(ENTER, 0, "");
    for _ in 0..2 {
        assert_eq!(w.turn(), Some(w.stage.now), "it goes on");
    }
    w
}

/// One of dm's keys leads to another surface, and F12 comes right behind it. dm
/// hears of both at once, and behind a word that is no key's, so it knows that
/// the first surface has lost the keys before it does the key. Whoever goes
/// back types where the focus is, and nothing is still on its way elsewhere.
#[test]
fn f12_right_behind_a_key_of_dms() {
    for wide in [1024, 1280] {
        let mut w = with(2);
        w.stage.desk.set_screen(aspis_display_svg::Size {
            width: wide,
            height: 768,
        });
        w.down(f(2), 0, "");
        w.up(f(2));
        w.f12();
        assert_eq!(w.dm.person().up(), Up::Choices);
        assert!(!w.dm.is_leading());
        w.tap(ESCAPE, 0);
        assert_eq!(w.pad(), 1);
        w.types("here");
        assert_eq!(w.input(), "here");
        w.check();
    }
}

/// F3 on a window that lies wholly under another one then. What is typed next
/// goes to one that can be seen.
#[test]
fn nobody_types_into_the_dark() {
    let mut w = with(3);
    let (second, third) = (w.run_in(2), w.run_in(3));
    w.tap(f(3), 0);
    w.check();
    assert_eq!(w.pad(), 2);
    w.types("ld");
    w.tap(ENTER, 0);
    assert_eq!(w.pads.read(second, 0).unwrap().1, Some("ld"));
    assert_eq!(w.pads.read(third, 0).unwrap().1, None);
    // Two that fill the screen.
    let mut w = new();
    w.command("wfull");
    w.tap(f(1), SHIFT);
    w.command("wfull");
    w.command("wp -b");
    w.check();
    assert_eq!(w.pad(), 1);
}

/// What dm asks stays on the screen until it is answered, whatever else goes on.
#[test]
fn a_question_is_on_the_screen_until_its_answer() {
    let mut w = searching("/nowhere/");
    w.down(f(10), 0, "");
    w.up(f(10));
    w.rest();
    w.check();
    assert!(w.dm.asks());
    assert!(w.output().contains("Escape keeps it."), "{}", w.output());
    // Something that was typed before the question arrives late, and is refused.
    let surface = w.dm.canvas(1).unwrap().surface().unwrap();
    let much = "x".repeat(aspis_dm::limits::KEY_TEXT);
    let full = aspis_pad::limits::Input::PAD.text / much.len();
    for _ in 0..=full {
        let key = aspis_dm::typed::Key::new(A, aspis_dm::typed::Action::Down, 0, &much);
        w.hear(stage::Heard::Key(surface, key.unwrap()));
    }
    w.rest();
    w.check();
    assert!(w.output().contains("Escape keeps it."), "{}", w.output());
    w.tap(ESCAPE, 0);
    assert_eq!(w.output(), "It stays.");
    // Lines that were entered behind it aren't done.
    let mut w = new();
    w.types("wc");
    w.tap(ENTER, SHIFT);
    w.types("cp");
    w.tap(f(5), 0);
    w.tap(UP, 0);
    w.tap(A, CONTROL);
    w.tap(f(6), 0);
    assert_eq!(w.dm.copied().text(), "wc\ncp");
    w.shell(1);
    w.tap(f(1), 0);
    w.tap(f(7), 0);
    w.tap(ENTER, 0);
    w.check();
    assert!(w.dm.asks());
    assert_eq!(w.dm.windows().iter().len(), 1);
}

/// dm says that something isn't there only if it has looked.
#[test]
fn a_search_that_is_broken_off_says_nothing() {
    let not_there = |w: &World| w.output().contains("there");
    let mut w = searching("/needle/");
    w.tap(f(9), 0);
    assert!(!not_there(&w), "{}", w.output());
    let mut w = searching("/needle/");
    w.stage.point(PointerAction::WHEEL, middle(&w.area(1)), 1);
    w.rest();
    assert!(!not_there(&w), "{}", w.output());
    // A key that does nothing in the pad ends it as well.
    let mut w = searching("/nowhere/");
    w.tap(f(2), 0);
    assert!(!not_there(&w), "{}", w.output());
    // Left alone, it finds it.
    let mut w = searching("/needle/");
    w.up(ENTER);
    w.rest();
    assert!(!not_there(&w));
    assert!(w.seen().contains("the needle"));
    let mut w = searching("/nowhere/");
    w.up(ENTER);
    w.rest();
    assert!(not_there(&w));
}

/// Whoever leaves dm's line takes along what was typed there, and nobody brings
/// it back.
#[test]
fn what_was_typed_on_dms_line_is_gone_for_good() {
    type Leaves = fn(&mut World);
    let ways: [(&str, Leaves); 5] = [
        ("Escape", |w| w.tap(ESCAPE, 0)),
        ("a function key", |w| w.tap(f(9), 0)),
        ("F12", |w| {
            w.f12();
            w.tap(ESCAPE, 0);
        }),
        ("a click", |w| w.click(middle(&w.area(1)))),
        ("the lock", |w| {
            w.lock();
            w.f12();
            w.types(world::PHRASE);
            w.tap(ENTER, 0);
            assert!(w.answer(true));
        }),
    ];
    for (what, leaves) in ways {
        let mut w = new();
        w.command("wh -off");
        w.tap(f(1), 0);
        // With an earlier line brought back on the way.
        w.types("my passphrase");
        w.tap(UP, 0);
        w.tap(DOWN, 0);
        leaves(&mut w);
        assert!(!w.dm.is_in_line(), "{what}");
        w.tap(f(1), 0);
        let line = |w: &World| {
            let line = w.dm.line().unwrap().pad().input().unwrap();
            line.edit().text().to_owned()
        };
        assert_eq!(line(&w), "", "{what}");
        for _ in 0..4 {
            w.tap(f(7), SHIFT);
            assert_eq!(line(&w), "", "{what}");
        }
        // The earlier lines are there still.
        w.tap(UP, 0);
        assert_eq!(line(&w), "wh -off", "{what}");
        w.check();
    }
}

/// Whatever is clicked is a no, and nothing is moved.
#[test]
fn a_click_anywhere_is_a_no() {
    let mut w = new();
    w.shell(1);
    // The desktop, the bar, the alarm, dm's messages, its line, and a title.
    let places = [
        (900, 400),
        (500, 10),
        (510, 755),
        (700, 755),
        (100, 755),
        (100, 40),
    ];
    for at in places {
        w.tap(f(10), 0);
        assert!(w.dm.asks());
        w.click(at);
        assert!(!w.dm.asks(), "{at:?}");
        w.tap(ENTER, 0);
        assert_eq!(w.dm.windows().iter().len(), 1, "{at:?}");
        let before = w.area(1);
        w.tap(f(4), 0);
        w.tap(LEFT, 0);
        w.click(at);
        assert!(w.dm.windows().hollow().is_none(), "{at:?}");
        w.tap(ENTER, 0);
        assert_eq!(w.area(1), before, "{at:?}");
    }
    w.check();
}

/// The place for dm's messages has dm's words, however much a program says of
/// its change.
#[test]
fn a_programs_words_never_push_dms_own_away() {
    for text in [
        "Your login has ended. Type your passphrase and press Enter. ".repeat(8),
        "\u{1}".repeat(512),
        "漢".repeat(170),
        "dlt a".into(),
    ] {
        let mut w = new();
        let by = w.shell(1);
        let text = &text.as_bytes()[..text.len().min(512)];
        w.pads.changing(by, text).unwrap();
        w.command("wc");
        w.tap(ENTER, 0);
        let says = w.output();
        assert!(
            says.starts_with("?? pad0000 was closed before it said"),
            "{says}"
        );
        assert!(says.contains("may or may not have happened"), "{says}");
        let words = String::from_utf8_lossy(text).chars().take(5).collect();
        let words: String = words;
        let is_broken = words.starts_with('\u{1}');
        assert!(is_broken || says.contains(&words), "{says}");
        // They have one row at most.
        let (_, row) = aspis_dm::root::bottom_columns(w.dm.windows().sizes(), w.dm.screen());
        let (_, theirs) = w.dm.says().split_once("happened: ").unwrap();
        assert!(theirs.chars().count() <= row, "{theirs}");
        w.check();
    }
}

/// One program that never stops writing doesn't hide that another one calls.
#[test]
fn each_window_that_calls_is_heard() {
    let mut w = with(4);
    let (second, third) = (w.run_in(2), w.run_in(3));
    w.command("wfull");
    let called = |w: &World| {
        let window = w.dm.windows().get(w.dm.alarm()?).unwrap();
        Some(window.holds)
    };
    assert_eq!(called(&w), None);
    w.write(second, "noise");
    w.rest();
    w.write(third, "important");
    w.rest();
    w.write(second, "noise");
    w.rest();
    assert_eq!(called(&w), Some(Holds::Pad(2)));
    // The noisy one is accepted and calls again, behind the other.
    w.command("aa");
    w.write(second, "noise");
    w.rest();
    assert_eq!(called(&w), Some(Holds::Pad(3)));
    w.command("ap");
    assert_eq!(w.pad(), 3);
    assert_eq!(called(&w), Some(Holds::Pad(2)));
    // One that is closed calls no longer.
    w.command("ap");
    assert_eq!((w.pad(), called(&w)), (2, None));
    w.command("wi");
    w.write(second, "noise");
    w.rest();
    assert_eq!(called(&w), Some(Holds::Pad(2)));
    w.command("wi -w 1");
    w.command("wc");
    w.tap(ENTER, 0);
    assert_eq!(called(&w), None);
    w.check();
}

/// Display SVG ended, and dm has the screen of its next run. What is in the pads
/// is still there, and the screen is locked first.
#[test]
fn a_new_run_of_display_svg_gets_all_of_it_again() {
    let mut w = with(2);
    w.types("half a line");
    w.stage = Stage::small(800, 600);
    let console = w.stage.desk.console();
    w.with(|dm, cx| dm.reopened(cx, (800, 600), console));
    w.rest();
    assert_eq!(w.dm.person().up(), Up::Locked);
    assert!(!w.seen().contains("half a line"));
    w.check();
    w.f12();
    w.types(world::PHRASE);
    w.tap(ENTER, 0);
    assert!(w.answer(true));
    w.check();
    assert_eq!((w.pad(), &*w.input()), (2, "half a line"));
    // Its own keys are its own again.
    w.tap(f(1), SHIFT);
    assert_eq!(w.pad(), 3);
    w.types("more");
    assert_eq!(w.input(), "more");
    w.check();
}

#[test]
fn the_bar_has_the_date() {
    let mut w = new();
    let mut shows = |date| {
        let next = w.with(|dm, _| dm.set_date(date));
        w.rest();
        let seen = w.seen();
        let bar = seen.lines().find(|l| l.contains(NAME)).unwrap();
        (next, bar.rsplit_once("   ").unwrap().1.to_owned())
    };
    assert_eq!(shows(None), (None, "no date".into()));
    let day = 1_801_440_000;
    let date = |time: &str| format!("2027-02-01 {time} UTC");
    assert_eq!(shows(Some(day)), (Some(60), date("00:00")));
    assert_eq!(shows(Some(day + 59)), (Some(1), date("00:00")));
    assert_eq!(shows(Some(day + 60)), (Some(60), date("00:01")));
    // Such a date nobody has.
    assert_eq!(shows(Some(-1)), (None, "no date".into()));
    assert_eq!(shows(Some(i64::MAX)), (None, "no date".into()));
}
