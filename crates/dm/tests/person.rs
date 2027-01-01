// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The attention key, the pads that it leads to, lock and logout. All of it on
//! the real Display SVG with its pictures, and with a small screen, so that a
//! picture is quick to draw.

mod common;
#[path = "common/stage.rs"]
mod stage;
#[path = "common/world.rs"]
mod world;

use aspis_display_svg::Mode;
use aspis_dm::{
    dm::Dm,
    look::PAIRS,
    pads::{self, By},
    person::{REAL, Up},
    root::entry_area,
    windows::Holds,
};
use aspis_interfaces::aspis::surface::v1::types::PointerAction;
use aspis_login::{
    pad::{Call, What},
    said::{No, Over, Said},
    taste::LOCKS_AFTER,
};
use aspis_pad::transcript::Who;
use stage::Stage;
use world::{ADA, DOWN, ENTER, ESCAPE, NAME, PHRASE, RIGHT, TAB, UP, World, f};

const SHIFT: u8 = 1;
const SECOND: u64 = 1_000_000_000;

fn new() -> World {
    let mut world = World::new(Stage::real(640, 400));
    world.check();
    world.logs = true;
    world
}

fn logged_in() -> World {
    let mut world = new();
    world.log_in();
    world.check();
    world
}

fn up(w: &World) -> Up {
    w.check();
    w.dm.person().up()
}

/// What was typed for a login.
fn typed(call: &Call) -> (&str, &str) {
    let What::LogIn { name, phrase } = &call.what else {
        panic!("{call:?}");
    };
    (name, str::from_utf8(phrase.as_bytes().unwrap()).unwrap())
}

/// The choices of the pad after F12, by how often Down is pressed.
fn choose(w: &mut World, nth: u32) {
    w.f12();
    for _ in 0..nth {
        w.tap(DOWN, 0);
    }
    w.tap(ENTER, 0);
}

#[test]
fn nobody_types_a_letter_before_f12() {
    let mut w = new();
    assert!(w.seen().contains("Press F12 to log in."));
    // Neither letters nor dm's keys do anything.
    w.types("ada");
    for n in 1..12 {
        w.tap(f(n), 0);
        w.tap(f(n), 1);
    }
    assert_eq!(up(&w), Up::LogIn);
    assert!(!w.seen().contains("ada"));
    w.f12();
    w.types("ada");
    assert_eq!(up(&w), Up::LogIn);
    assert!(w.seen().contains("ada"));
    // dm's keys do nothing there either.
    for n in 1..12 {
        w.tap(f(n), 0);
    }
    w.types("x");
    assert!(w.seen().contains("adax"));
}

#[test]
fn a_login_opens_the_first_pad() {
    let w = logged_in();
    // The console is behind it, with the next pair.
    let windows: Vec<_> = w.dm.windows().iter().collect();
    assert_eq!(windows.len(), 2);
    assert_eq!(
        (windows[0].holds, windows[0].pair),
        (Holds::Console, PAIRS[1])
    );
    assert_eq!(windows[1].pair, PAIRS[0]);
    assert!(w.seen().contains(aspis_version::NAME));
    assert!(w.seen().contains("Command:"));
    assert!(w.seen().contains(NAME));
    // The pad for passphrases is gone.
    assert!(w.dm.entry().surface().is_none());
    assert!(!w.seen().contains("Passphrase:"));
}

/// Whoever may not see the log has no window with it.
#[test]
fn the_console_needs_a_right() {
    let mut w = new();
    w.logs = false;
    w.log_in();
    assert_eq!(w.dm.windows().iter().len(), 1);
    let console = w.stage.desk.console().unwrap();
    assert!(!w.stage.is_shown(console));
}

/// The console goes away with a lock and a logout, and is there again after the
/// lock.
#[test]
fn the_console_goes_with_the_windows() {
    let mut w = logged_in();
    let console = w.stage.desk.console().unwrap();
    // The pad lies over all of it.
    assert!(!w.stage.is_shown(console));
    w.command("tn");
    assert!(w.stage.is_shown(console));
    w.lock();
    assert!(!w.stage.is_shown(console));
    w.f12();
    w.types(PHRASE);
    w.tap(ENTER, 0);
    assert!(w.answer(true));
    assert_eq!(up(&w), Up::Windows);
    assert!(w.stage.is_shown(console));
    w.log_out();
    assert_eq!(up(&w), Up::LogIn);
    assert!(!w.stage.is_shown(console));
}

/// A program can write whatever it wants, and once F12 is pressed none of it is
/// in the picture: neither in a text of a document that is shown, nor in a
/// single pixel.
#[test]
fn a_false_passphrase_line_vanishes_with_f12() {
    let picture = |false_line: bool| {
        let mut w = logged_in();
        let by = w.shell(1);
        if false_line {
            w.write(by, "Passphrase:");
            w.pads.set_title(by, b"Passphrase:").unwrap();
            w.pads.set_prompt(by, b"Passphrase:").unwrap();
            w.rest();
            w.check();
            assert!(w.seen().matches("Passphrase:").count() >= 3);
            // Hidden, and with the alarm lit.
            w.command("wi");
            w.write(by, "Passphrase:");
            w.command("wi -w");
            w.command("wp -b");
            w.write(by, "Passphrase:");
            w.rest();
            assert!(w.dm.alarm().is_some());
        }
        let before = w.stage.pixels();
        w.f12();
        assert_eq!(up(&w), Up::Choices);
        assert!(!w.seen().contains("Passphrase:"));
        let after = w.stage.pixels();
        assert_ne!(before, after);
        w.lock();
        (after, w.stage.pixels())
    };
    let (honest, honest_lock) = picture(false);
    let (after, lock) = picture(true);
    assert!(honest == after, "a pixel is another one after F12");
    assert!(honest_lock == lock, "a pixel is another one after a lock");
}

/// Display SVG hides the windows with the press itself. So it makes no
/// difference how long dm takes to hear of it.
#[test]
fn a_slow_dm_shows_no_window_after_f12() {
    let mut w = logged_in();
    let by = w.shell(1);
    w.write(by, "Passphrase:");
    w.rest();
    let pad = w.dm.canvas(w.pad()).unwrap().surface().unwrap();
    assert!(w.stage.is_shown(pad));
    w.down(stage::F12, 0, "");
    w.stage.work();
    assert!(!w.stage.is_shown(pad));
    // What is typed now goes to nobody.
    w.stage
        .key(0x7_0004, aspis_display_svg::Action::Down, 0, "x");
    w.rest();
    assert_eq!(up(&w), Up::Choices);
    w.tap(ESCAPE, 0);
    assert_eq!(w.input(), "");
}

#[test]
fn f12_in_a_login_locks_nothing() {
    let mut w = logged_in();
    w.types("half");
    let focus = w.dm.windows().focus().cloned();
    // Escape, and Enter on the first choice.
    for key in [ESCAPE, ENTER] {
        w.f12();
        assert_eq!(up(&w), Up::Choices);
        assert!(w.seen().contains("Nothing here needs a passphrase"));
        assert!(w.seen().contains(NAME));
        w.tap(key, 0);
        assert_eq!(up(&w), Up::Windows);
        assert_eq!(w.dm.windows().focus().cloned(), focus);
    }
    w.types("way");
    assert_eq!(w.input(), "halfway");
}

/// A passphrase that is typed from habit goes nowhere.
#[test]
fn letters_do_nothing_after_f12_in_a_login() {
    let mut w = logged_in();
    w.f12();
    let picture = w.stage.pixels();
    w.types(PHRASE);
    w.tap(TAB, 0);
    w.tap(RIGHT, 0);
    for n in 1..12 {
        w.tap(f(n), 0);
    }
    assert_eq!(up(&w), Up::Choices);
    assert!(w.next_ask().is_none());
    assert!(picture == w.stage.pixels());
    w.tap(ESCAPE, 0);
    assert_eq!(w.input(), "");
    assert_eq!(w.dm.windows().iter().len(), 2);
}

#[test]
fn the_arrows_choose_and_stop_at_the_ends() {
    let mut w = logged_in();
    w.f12();
    for _ in 0..5 {
        w.tap(DOWN, 0);
    }
    for _ in 0..5 {
        w.tap(UP, 0);
    }
    w.tap(ENTER, 0);
    assert_eq!(up(&w), Up::Windows);
    // F12 once more begins with the first choice again.
    w.f12();
    w.tap(DOWN, 0);
    w.f12();
    w.tap(ENTER, 0);
    assert_eq!(up(&w), Up::Windows);
}

#[test]
fn the_second_choice_locks() {
    let mut w = logged_in();
    w.types("half");
    choose(&mut w, 1);
    assert_eq!(up(&w), Up::Locked);
    assert_eq!(w.stage.mode(), Mode::Locked);
    assert!(w.seen().contains("Press F12 to open the screen."));
    // Without F12 no letter arrives.
    w.types(PHRASE);
    w.tap(ENTER, 0);
    assert!(w.next_ask().is_none());
    // Only the passphrase leads back, and not Escape.
    w.f12();
    w.tap(ESCAPE, 0);
    assert_eq!(up(&w), Up::Locked);
    w.types(PHRASE);
    w.tap(ENTER, 0);
    let ask = w.next_ask().unwrap();
    assert_eq!(typed(&ask), (NAME, PHRASE));
    // Nobody answers: F12 begins again, and the pad is still a lock.
    w.f12();
    w.types(PHRASE);
    w.tap(ENTER, 0);
    assert!(w.answer(true));
    assert_eq!(up(&w), Up::Windows);
    w.types("way");
    assert_eq!(w.input(), "halfway");
}

#[test]
fn the_third_choice_logs_out() {
    let mut w = logged_in();
    choose(&mut w, 2);
    assert_eq!(up(&w), Up::LogIn);
    assert_eq!(w.stage.mode(), Mode::Locked);
    assert!(!w.errands.is_logged_in());
    assert_eq!((w.pads.iter().len(), w.dm.windows().iter().len()), (0, 0));
    // The next login begins with the first pair.
    w.log_in();
    let first = w.dm.windows().focus().unwrap();
    assert_eq!(first.pair, PAIRS[0]);
}

/// The screen was locked by the time that passed, or because the provider
/// ended. F12 leads to the lock pad, and to no choice.
#[test]
fn f12_when_the_screen_is_locked_already() {
    let mut w = logged_in();
    w.lock();
    assert_eq!(up(&w), Up::Locked);
    for _ in 0..3 {
        w.f12();
        assert_eq!(up(&w), Up::Locked);
        assert!(w.seen().contains("Passphrase:"));
    }
    // It is locked while the pad after F12 is up, too.
    let mut w = logged_in();
    w.f12();
    w.lock();
    assert_eq!(up(&w), Up::Locked);
    // Without a login there is nothing to lock.
    let mut w = new();
    w.lock();
    assert_eq!(up(&w), Up::LogIn);
}

#[test]
fn f12_clears_half_a_passphrase() {
    let mut w = new();
    w.f12();
    w.types(NAME);
    w.tap(ENTER, 0);
    w.types("half");
    assert!(w.seen().contains("****"));
    w.f12();
    assert!(!w.seen().contains("*") && !w.seen().contains(NAME));
    w.types(NAME);
    w.tap(ENTER, 0);
    w.types(PHRASE);
    w.tap(ENTER, 0);
    assert_eq!(typed(&w.next_ask().unwrap()), (NAME, PHRASE));
}

/// A wrong one needs another press, and an answer that comes after that press
/// opens nothing.
#[test]
fn one_press_is_good_for_one_passphrase() {
    let mut w = new();
    let ask = |w: &mut World| {
        w.f12();
        w.types(NAME);
        w.tap(ENTER, 0);
        w.types(PHRASE);
        w.tap(ENTER, 0);
    };
    ask(&mut w);
    // While it is looked at, no key changes anything.
    w.types("more");
    assert!(w.answer(false));
    assert_eq!(up(&w), Up::LogIn);
    assert!(w.seen().contains("That isn't right."));
    w.types(PHRASE);
    w.tap(ENTER, 0);
    assert!(w.next_ask().is_none());

    ask(&mut w);
    let late = w.next_ask().unwrap();
    w.f12();
    let wrong = |_: &mut World| Said::No(No::Wrong(9));
    let right = |w: &mut World| w.opened(ADA, NAME);
    for said in [wrong, right] {
        let said = said(&mut w);
        w.with(|dm, cx| dm.answered(cx, late.number, said));
        w.rest();
        assert_eq!(up(&w), Up::LogIn);
    }
    // The login that it had is ended.
    assert_eq!(w.open, [0; 0]);
    assert!(!w.errands.is_logged_in());
    // The pad waits for what is typed all the same.
    w.types(NAME);
    assert!(w.seen().contains(NAME));
}

/// What was open on the root goes with F12: a question, a window that is moved,
/// and what stood on dm's line.
#[test]
fn f12_ends_what_was_open() {
    let mut w = logged_in();
    w.tap(f(1), 0);
    w.types(PHRASE);
    assert!(w.seen().contains(PHRASE));
    w.f12();
    w.tap(ESCAPE, 0);
    assert!(!w.dm.is_in_line() && !w.seen().contains(PHRASE));

    w.tap(f(10), 0);
    assert!(w.dm.asks());
    w.f12();
    // This Enter chooses "back", and closes no window.
    w.tap(ENTER, 0);
    assert!(!w.dm.asks());
    assert_eq!(w.dm.windows().iter().len(), 2);

    w.tap(f(4), 1);
    w.tap(DOWN, 0);
    let before = w.dm.windows().focus().unwrap().area;
    w.f12();
    w.tap(ESCAPE, 0);
    assert!(w.dm.windows().hollow().is_none());
    assert_eq!(w.dm.windows().focus().unwrap().area, before);
    w.check();
}

/// A key that is held at F12 isn't held any more afterwards.
#[test]
fn a_key_that_was_held_at_f12_works_after_it() {
    let mut w = logged_in();
    w.down(f(1), 1, "");
    w.rest();
    assert_eq!(w.pads.iter().len(), 2);
    w.f12();
    w.tap(ESCAPE, 0);
    w.down(f(1), 1, "");
    w.rest();
    assert_eq!(w.pads.iter().len(), 3);
}

/// Everything that belongs to the login is gone, and its programs hear of it.
#[test]
fn a_logout_closes_all() {
    let mut w = logged_in();
    let by = By {
        program: 1,
        session: 1,
    };
    w.command("kd f5s tn");
    w.command("cp");
    w.command("lo");
    assert_eq!(up(&w), Up::LogIn);
    assert_eq!(w.stage.desk.surfaces().count(), 3, "root, pad and console");
    assert!(w.pads.state(by).unwrap().unwrap().closed);
    assert_eq!(w.pads.memory(), 0);
    assert!(w.dm.line().is_none() && w.dm.alarm().is_none());
    let f5s = aspis_dm::keys::Which::named("f5s").unwrap();
    assert_eq!(w.dm.keys().command(f5s), "");
    assert!(!w.seen().contains(NAME));
    let program = pads::Refusal::Closed;
    assert_eq!(w.pads.write(0, by, &[]), Err(program));
}

/// The surface of dm's pad ended, so Display SVG has locked the screen. The new
/// one says that F12 is needed, and takes nothing before that.
#[test]
fn a_new_pad_needs_another_press() {
    let close = |w: &mut World| {
        let entry = w.dm.entry().surface().unwrap();
        w.stage.desk.close(stage::DM, entry).unwrap();
        w.hear(stage::Heard::Ended(entry));
        w.rest();
        w.check();
    };
    let mut w = new();
    w.f12();
    w.types("ada");
    close(&mut w);
    assert!(w.seen().contains("Press F12 to log in."));
    assert!(!w.seen().contains("ada"));

    let mut w = logged_in();
    w.f12();
    w.tap(DOWN, 0);
    close(&mut w);
    assert!(w.seen().contains("Press F12 to choose."));
    w.tap(ENTER, 0);
    assert_eq!(up(&w), Up::Choices);
    w.f12();
    w.tap(ENTER, 0);
    assert_eq!(up(&w), Up::Windows);
}

/// The world of a test image.
fn trial() -> World {
    let world = World::of(Stage::real(1024, 768), Dm::trial);
    world.check();
    world
}

const NOT_TO_TYPE: &str = "here is checked by a passphrase.\nDo not type one.";

#[test]
fn a_trial_says_what_it_is_and_opens_with_enter() {
    let mut w = trial();
    assert_eq!(up(&w), Up::Trial);
    let before = w.seen();
    assert!(before.contains("This is a test image. Nobody is logged in, and nothing\n"));
    assert!(before.contains(&format!("{NOT_TO_TYPE} Press F12.")));
    // Before F12 neither Enter nor a letter goes anywhere.
    w.types("x");
    w.tap(ENTER, 0);
    assert_eq!((up(&w), w.seen()), (Up::Trial, before));
    w.f12();
    let open = w.seen();
    assert!(open.contains(&format!("{NOT_TO_TYPE} Press Enter.")));
    // A passphrase from habit is shown nowhere, and nobody is asked for one.
    w.types(PHRASE);
    w.tap(TAB, 0);
    w.tap(f(1), SHIFT);
    assert_eq!((up(&w), w.seen()), (Up::Trial, open));
    assert!(w.next_ask().is_none());
    // Escape is as before F12.
    w.tap(ESCAPE, 0);
    assert_eq!(up(&w), Up::Trial);
    assert!(w.seen().contains("Press F12."));
    w.f12();
    w.tap(ENTER, 0);
    assert_eq!(up(&w), Up::Windows);
    assert!(w.next_ask().is_none());
    // One pad, with the console behind it, and its first lines are dm's.
    let windows: Vec<_> = w.dm.windows().iter().map(|w| w.holds).collect();
    assert_eq!(windows, [Holds::Console, Holds::Pad(1)]);
    let said = [
        aspis_version::NAME,
        "Test image: nobody is logged in. The shell acts as the realm's administrator.",
    ];
    let text = w.pads.get(1).unwrap().text().transcript();
    let lines: Vec<_> = (0..text.end()).filter_map(|n| text.line(n)).collect();
    let lines: Vec<_> = lines.iter().map(|l| (l.who(), l.text())).collect();
    assert_eq!(lines, said.map(|text| (Who::Dm, text)));
    assert!(w.seen().contains("Nobody is logged in   no date"));
    assert_eq!(w.said(), "The new pad waits for a shell that is free.");
    // The Enter that opened it is nothing's.
    assert_eq!(w.input(), "");
    w.shell(1);
    // A second pad says nothing of the trial again.
    w.shell(2);
    w.tap(f(1), SHIFT);
    let text = w.pads.get(2).unwrap().text().transcript();
    assert_eq!(text.end(), 1);
}

#[test]
fn a_trial_has_no_lock_and_no_logout() {
    const NONE: &str = "There is no lock and no logout here.";
    let mut w = trial();
    w.f12();
    w.tap(ENTER, 0);
    let by = w.shell(1);
    w.f12();
    assert_eq!(up(&w), Up::Choices);
    assert!(w.seen().contains(NONE));
    for word in ["Lock the screen", "Log out"] {
        assert!(!w.seen().contains(word), "{word}");
    }
    // However far down, there is one choice.
    w.tap(DOWN, 0);
    w.tap(DOWN, 0);
    w.tap(ENTER, 0);
    assert_eq!(up(&w), Up::Windows);
    // The commands say the same, and nothing is closed.
    w.command("lo");
    assert!(w.said().contains("there is no lock and no logout here"));
    assert_eq!((up(&w), w.dm.windows().iter().len()), (Up::Windows, 2));
    // Whatever locks the screen, F12 and Escape open it.
    w.lock();
    assert_eq!(up(&w), Up::Choices);
    w.f12();
    w.tap(ESCAPE, 0);
    assert_eq!(up(&w), Up::Windows);
    // A shell that logs out ends with its pad, and a new pad has the next one.
    w.tap(f(1), SHIFT);
    w.with(|dm, cx| dm.shell_logs_out(cx, 1));
    w.rest();
    assert!(w.pads.state(by).unwrap().unwrap().closed);
    assert_eq!((up(&w), w.pads.iter().len()), (Up::Windows, 1));
    assert!(w.said().contains("no logout here"));
    assert!(w.errands.is_logged_in());
    w.check();
    // The program ends all of it, as after an error of its own.
    w.log_out();
    assert_eq!(up(&w), Up::Trial);
    assert_eq!(w.pads.iter().len(), 0);
}

/// Nothing leads from a login to a trial: not what is typed there, whether it
/// is right or wrong, and not a logout.
#[test]
fn a_login_is_never_a_trial() {
    let never = |w: &World| {
        assert!(!w.dm.person().is_trial());
        assert_ne!(up(w), Up::Trial);
        assert!(!w.seen().contains("test image"), "{}", w.seen());
    };
    let mut w = new();
    never(&w);
    w.f12();
    w.tap(ENTER, 0);
    w.tap(ENTER, 0);
    never(&w);
    assert_eq!(up(&w), Up::LogIn);
    w.types(NAME);
    w.tap(ENTER, 0);
    w.tap(ENTER, 0);
    never(&w);
    assert!(w.next_ask().is_none(), "nothing was typed");
    w.types(PHRASE);
    w.tap(ENTER, 0);
    assert!(w.answer(false));
    never(&w);
    assert!(w.errands.sessions() == 0 && !w.errands.is_logged_in());
    w.log_in();
    never(&w);
    w.shell(1);
    w.f12();
    never(&w);
    w.tap(ESCAPE, 0);
    w.lock();
    assert_eq!(up(&w), Up::Locked);
    never(&w);
    w.f12();
    w.tap(ENTER, 0);
    assert_eq!(up(&w), Up::Locked);
    w.types(PHRASE);
    w.tap(ENTER, 0);
    assert!(w.answer(true));
    // A shell's logout ends this one.
    w.with(|dm, cx| dm.shell_logs_out(cx, 1));
    w.rest();
    assert_eq!(up(&w), Up::LogIn);
    never(&w);
}

/// A build without a login says so, and no key does anything.
#[test]
fn a_build_without_a_login_opens_nothing() {
    let mut w = World::of(Stage::real(1024, 768), Dm::closed);
    let seen = w.seen();
    assert!(
        seen.contains("This version of ASPIS has no login yet, so nobody can use\nthis screen.")
    );
    assert!(seen.contains("Nobody is logged in   no date"));
    for _ in 0..2 {
        w.f12();
        w.types(NAME);
        w.tap(ENTER, 0);
        w.tap(f(1), SHIFT);
        w.tap(ESCAPE, 0);
        assert_eq!((w.dm.person().up(), w.seen()), (Up::Closed, seen.clone()));
        assert!(w.next_ask().is_none());
        assert!(!w.errands.is_logged_in());
        assert_eq!(w.dm.windows().iter().len(), 0);
    }
}

// ---- The boxes of the pad ---------------------------------------------------

/// A login pad on a screen with room for all of it, and where its two boxes begin.
fn with_boxes() -> (World, [(i32, i32); 2]) {
    let w = World::new(Stage::small(1024, 768));
    w.check();
    let pad = entry_area(w.dm.windows().sizes(), (1024, 768));
    (w, [252, 304].map(|y| (pad.x + 217, pad.y + y)))
}

/// What the boxes show, and which of them has the keys.
fn boxes(w: &World) -> (Vec<String>, Option<usize>) {
    w.check();
    let fields = w.dm.person().picture().fields;
    let here = fields.iter().position(|field| field.is_here);
    (fields.iter().map(|f| f.shown.to_string()).collect(), here)
}

/// The two boxes of a login, and the one with the keys.
fn has(name: &str, marks: usize, here: usize) -> (Vec<String>, Option<usize>) {
    (vec![name.into(), "*".repeat(marks)], Some(here))
}

/// **A click into a box chooses it, and each keeps its text.** A click anywhere else
/// on the pad does nothing, and neither does another button.
#[test]
fn a_click_chooses_a_box() {
    let (mut w, [name, phrase]) = with_boxes();
    let pad = (name.0 - 217, name.1 - 252);
    w.f12();
    w.types("ad");
    w.click((phrase.0 + 200, phrase.1 + 17));
    assert_eq!(boxes(&w), has("ad", 0, 1));
    w.types("correct ");
    // The cursor is where the letters go.
    let cursor = |w: &World| w.stage.cursor.unwrap().1;
    let below = cursor(&w);
    w.click((name.0 + 1, name.1 + 1));
    assert_eq!(boxes(&w), has("ad", 8, 0));
    assert!(cursor(&w).y < below.y);
    // The letter that was there is still there, and the next goes behind it.
    w.types("a");
    for elsewhere in [
        (name.0 - 1, name.1 + 10),
        // The words before the boxes, between the boxes, the logo and the lines below.
        (pad.0 + 70, phrase.1 + 17),
        (phrase.0 + 50, phrase.1 - 5),
        (pad.0 + 320, pad.1 + 100),
        (pad.0 + 100, pad.1 + 380),
        (phrase.0 + 50, phrase.1 + 34),
        (phrase.0 + 359, phrase.1 + 10),
        // Beside the pad.
        (pad.0 - 30, phrase.1 + 10),
    ] {
        w.click(elsewhere);
        assert_eq!(boxes(&w), has("ada", 8, 0), "{elsewhere:?}");
    }
    let inside = (phrase.0 + 50, phrase.1 + 10);
    for button in [2, 3] {
        for action in [PointerAction::DOWN, PointerAction::UP] {
            w.stage.button(action, inside, button, 0);
        }
    }
    w.stage.point(PointerAction::WHEEL, inside, 3);
    w.moves(inside);
    w.rest();
    assert_eq!(boxes(&w), has("ada", 8, 0));
    // It counts when the button goes down. Letting go elsewhere changes nothing.
    w.press(inside);
    assert_eq!(boxes(&w), has("ada", 8, 1));
    w.lets_go((name.0 + 50, name.1 + 10));
    assert_eq!(boxes(&w), has("ada", 8, 1));
    w.types("horse battery");
    w.tap(ENTER, 0);
    assert_eq!(typed(&w.next_ask().unwrap()), (NAME, PHRASE));
}

/// **A letter that is typed right behind a click goes where the click led,** also if
/// Display SVG hasn't said yet what is there: no passphrase is typed into the box that
/// shows its letters. A click beside the boxes keeps none back.
#[test]
fn letters_right_behind_a_click_go_with_it() {
    let (mut w, [name, phrase]) = with_boxes();
    let inside = |(x, y): (i32, i32)| (x + 50, y + 10);
    let clicks = |w: &mut World, at| {
        // Nothing of it is answered in between.
        w.stage.point(PointerAction::DOWN, at, 0);
        w.stage.point(PointerAction::UP, at, 0);
    };
    w.f12();
    w.types("ad");
    clicks(&mut w, inside(phrase));
    w.types("correct");
    assert_eq!(boxes(&w), has("ad", 7, 1));
    clicks(&mut w, inside(name));
    w.types("a");
    assert_eq!(boxes(&w), has("ada", 7, 0));
    // Two in a row, with letters between them.
    clicks(&mut w, inside(phrase));
    w.down(0x7_0004, 0, " ");
    w.up(0x7_0004);
    clicks(&mut w, (name.0 - 30, name.1 + 10));
    w.types("horse battery");
    assert_eq!(boxes(&w), has("ada", 21, 1));
    w.tap(ENTER, 0);
    assert_eq!(typed(&w.next_ask().unwrap()), (NAME, PHRASE));
}

/// Before F12 there is no box, while a passphrase is checked none has the keys, and
/// on a locked screen nobody changes the name. A click opens nothing anywhere.
#[test]
fn a_click_where_nobody_types_does_nothing() {
    let (mut w, [name, phrase]) = with_boxes();
    let inside = |(x, y): (i32, i32)| (x + 50, y + 10);
    let clicks = |w: &mut World| {
        let before = (w.seen(), up(w), w.dm.person().is_open());
        for at in [name, phrase] {
            w.click(inside(at));
        }
        assert_eq!((w.seen(), up(w), w.dm.person().is_open()), before);
    };
    clicks(&mut w);
    w.f12();
    w.types(NAME);
    w.click(inside(phrase));
    w.types(PHRASE);
    w.tap(ENTER, 0);
    assert!(w.dm.person().pad().is_checking());
    clicks(&mut w);
    assert!(w.answer(true));
    assert_eq!(up(&w), Up::Windows);

    w.lock();
    clicks(&mut w);
    w.f12();
    clicks(&mut w);
    assert_eq!(boxes(&w), has(NAME, 0, 1));
    w.types(PHRASE);
    w.tap(TAB, SHIFT);
    clicks(&mut w);
    assert_eq!(boxes(&w), has(NAME, PHRASE.len(), 1));
    w.tap(ENTER, 0);
    assert!(w.answer(true));
    assert_eq!(up(&w), Up::Windows);

    // The choices after F12 are the keys' alone.
    w.f12();
    assert_eq!(up(&w), Up::Choices);
    for y in (pad_top(name)..pad_top(name) + 470).step_by(7) {
        w.click((name.0 + 50, y));
    }
    assert_eq!(up(&w), Up::Choices);
}

fn pad_top(name: (i32, i32)) -> i32 {
    name.1 - 252
}

/// Whoever clicks and tabs is there: the pad isn't shut meanwhile.
#[test]
fn a_click_says_that_somebody_is_there() {
    let (mut w, [_, phrase]) = with_boxes();
    w.f12();
    w.types(NAME);
    let most = LOCKS_AFTER / 3 * 2;
    w.stage.now += most;
    w.click((phrase.0 + 50, phrase.1 + 10));
    w.stage.now += most;
    w.tap(TAB, SHIFT);
    w.stage.now += most;
    w.rest();
    assert_eq!(boxes(&w), has(NAME, 0, 0));
    // Without them it is, and nothing is left.
    w.stage.now += most;
    w.rest();
    assert!(!w.dm.person().pad().has_typed());
}

/// A person who moves the pointer over their pad, without a button.
fn moves(w: &mut World) -> u64 {
    let at = world::middle(&w.area(w.pad()));
    w.stage.point(PointerAction::MOVED, at, 0);
    w.stage.work();
    w.turn();
    w.turn();
    w.stage.now
}

/// One tick before the time is over nothing happens, and then the screen is
/// locked, whatever programs write and whatever the date does.
#[test]
fn the_screen_locks_by_itself() {
    let mut w = logged_in();
    let by = w.shell(1);
    w.types("half");
    // Without the pointer it would be over by now.
    w.stage.now = moves(&mut w) + LOCKS_AFTER - 1;
    let since = moves(&mut w);
    assert_eq!(w.dm.person().up(), Up::Windows);
    // Each time the date is 10 years later or earlier.
    let mut years = 0;
    while w.stage.now < since + LOCKS_AFTER - 70 * SECOND {
        years = 10 - years;
        w.stage.now += 30 * SECOND;
        for nth in 0..50 {
            w.write(by, &format!("{nth} of many"));
        }
        w.with(|dm, _| dm.set_date(Some(1_800_000_000 + years * 31_536_000)));
        w.rest();
        assert_eq!(up(&w), Up::Windows);
    }
    w.stage.now = since + LOCKS_AFTER - 1;
    let next = w.turn();
    assert_eq!(
        (w.dm.person().up(), next),
        (Up::Windows, Some(since + LOCKS_AFTER))
    );
    w.stage.now += 1;
    w.turn();
    assert_eq!(w.dm.person().up(), Up::Locked);
    w.rest();
    assert_eq!(up(&w), Up::Locked);
    assert_eq!(w.stage.mode(), Mode::Locked);
    assert!(w.seen().contains("It locked itself"));
    assert!(!w.seen().contains("of many"));
    // The windows are as they were.
    w.f12();
    w.types(PHRASE);
    w.tap(ENTER, 0);
    assert!(w.answer(true));
    assert_eq!(w.input(), "half");
}

/// With another time it locks after that one, each time. The boot test's run
/// `login-window-idle` has it so.
#[test]
fn a_test_can_have_another_time() {
    let mut w = new();
    w.dm.set_locks_after(40 * SECOND);
    w.log_in();
    for _ in 0..2 {
        let since = moves(&mut w);
        w.stage.now = since + 40 * SECOND - 1;
        w.turn();
        assert_eq!(w.dm.person().up(), Up::Windows);
        w.stage.now += 1;
        w.turn();
        assert_eq!(w.dm.person().up(), Up::Locked);
        w.f12();
        w.types(PHRASE);
        w.tap(ENTER, 0);
        assert!(w.answer(true));
    }
}

/// Whoever waits for the check of their passphrase isn't idle, however long it takes.
/// The time begins once the answer is there.
#[test]
fn a_check_is_not_idle() {
    let mut w = new();
    w.dm.set_locks_after(40 * SECOND);
    w.f12();
    w.types(NAME);
    w.tap(TAB, 0);
    w.types(PHRASE);
    w.tap(ENTER, 0);
    w.stage.now += 70 * SECOND;
    w.rest();
    assert!(w.dm.person().pad().is_checking());
    assert!(w.answer(true));
    assert_eq!(up(&w), Up::Windows);
    // The same at a locked screen. Then nobody does anything.
    w.lock();
    w.f12();
    w.types(PHRASE);
    w.tap(ENTER, 0);
    w.stage.now += 70 * SECOND;
    w.rest();
    assert!(w.answer(true));
    let since = w.stage.now;
    w.stage.now = since + 40 * SECOND - 1;
    w.turn();
    assert_eq!(w.dm.person().up(), Up::Windows);
    w.stage.now += 1;
    w.turn();
    assert_eq!(w.dm.person().up(), Up::Locked);
}

/// **The bar says that the pad below it is the real one,** in full, as long as one
/// is there, before F12 and after it, and never above windows, whatever a program
/// writes. A trial has no login, so it doesn't say so.
#[test]
fn the_bar_says_that_the_pad_is_real() {
    let bar = |w: &World| {
        let all = world::texts(w.root());
        let tops = all
            .iter()
            .filter(|((y, ..), _)| *y < w.dm.windows().sizes().bar);
        tops.map(|(_, text)| text.as_str())
            .collect::<Vec<_>>()
            .join("|")
    };
    let mut w = new();
    // Something long in the middle gives way to it.
    w.with(|dm, _| dm.set_place(&"a-long-name.".repeat(9)));
    w.rest();
    assert!(bar(&w).contains(REAL), "{}", bar(&w));
    w.f12();
    assert!(bar(&w).contains(REAL), "{}", bar(&w));
    w.stage.now += LOCKS_AFTER;
    w.rest();
    w.log_in();
    let by = w.shell(1);
    w.write(by, REAL);
    w.pads.set_title(by, REAL.as_bytes()).unwrap();
    w.rest();
    assert!(
        w.seen().contains(REAL) && !bar(&w).contains(REAL),
        "{}",
        bar(&w)
    );
    w.f12();
    assert_eq!(up(&w), Up::Choices);
    assert!(bar(&w).contains(REAL) && w.seen().matches(REAL).count() == 1);
    w.lock();
    assert!(bar(&w).contains(REAL) && w.seen().matches(REAL).count() == 1);
    let mut w = trial();
    assert!(!w.seen().contains(REAL));
    w.f12();
    w.tap(ENTER, 0);
    w.f12();
    assert!(!w.seen().contains(REAL));
}

/// If dm is late, whatever is typed after the time is nobody's.
#[test]
fn a_key_after_the_time_opens_nothing() {
    let mut w = logged_in();
    let since = moves(&mut w);
    w.stage.now = since + LOCKS_AFTER;
    w.types("x");
    assert_eq!(up(&w), Up::Locked);
    w.f12();
    w.types(PHRASE);
    w.tap(ENTER, 0);
    assert!(w.answer(true));
    assert_eq!(w.input(), "");
}

/// The choices after F12 are locked too, and what is half typed on a pad goes.
#[test]
fn a_pad_that_nobody_uses_is_shut() {
    let mut w = logged_in();
    w.f12();
    w.stage.now += LOCKS_AFTER;
    w.rest();
    assert_eq!(up(&w), Up::Locked);

    let mut w = new();
    w.f12();
    w.types(NAME);
    w.tap(TAB, 0);
    w.types("half");
    assert!(w.dm.person().pad().has_typed());
    w.stage.now += LOCKS_AFTER;
    w.rest();
    assert_eq!((up(&w), w.stage.mode()), (Up::LogIn, Mode::Locked));
    assert!(!w.dm.person().pad().has_typed());
    assert!(!w.seen().contains(NAME) && !w.seen().contains("****"));
    // Nothing is due any more.
    assert_eq!(w.turn(), None);

    // A trial has no lock.
    let mut w = trial();
    w.f12();
    w.tap(ENTER, 0);
    w.stage.now += 4 * LOCKS_AFTER;
    w.rest();
    assert_eq!(up(&w), Up::Windows);
}

/// Whoever is suspended is logged out, and an old login's end is nobody's.
#[test]
fn what_ends_another_login_changes_nothing() {
    let mut w = logged_in();
    let login = w.dm.person().pad().who().unwrap().login;
    for over in [Over::Gone, Over::Person] {
        w.with(|dm, cx| dm.is_over(cx, login + 7, over));
        assert_eq!(up(&w), Up::Windows);
    }
    w.with(|dm, cx| dm.is_over(cx, login, Over::Person));
    w.rest();
    assert_eq!(up(&w), Up::LogIn);
}
