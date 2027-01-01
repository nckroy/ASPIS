// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A question is answered only by a line that was entered after it was shown.

mod common;

use std::{cell::Cell, rc::Rc};

use aspis_interfaces::aspis::node::v1::types::Kind;
use aspis_pad::taste::Action;
use common::desk::Desk;

const ASKS: &str = "This node starts again only when somebody types its passphrase. Shut down?";
const NOT_YES: [&str; 3] = [ASKS, "? (shut) - You didn't say yes.", "  nothing happened"];

fn is_shut(desk: &Desk) -> bool {
    desk.town.stand.borrow().shut.is_some()
}

#[test]
fn only_y_and_yes_are_yes() {
    for (answer, yes) in [
        ("y", true),
        ("yes", true),
        ("  y ", true),
        ("", false),
        ("Y", false),
        ("no", false),
        ("y y", false),
        ("ld", false),
    ] {
        let mut desk = Desk::new();
        let shown = desk.answered("shut", &[answer]);
        assert_eq!(is_shut(&desk), yes, "{answer:?}");
        let says: &[&str] = if yes { &[ASKS] } else { &NOT_YES };
        assert_eq!(shown, says, "{answer:?}");
    }
}

/// A `y` that was typed ahead isn't an answer. It is the next line, as it would be
/// after any other command, and the question waits for one of its own.
#[test]
fn a_y_that_was_typed_ahead_answers_nothing() {
    for (answer, yes) in [("y", true), ("n", false)] {
        let mut desk = Desk::new();
        desk.enter("shut");
        desk.enter("y");
        desk.enter("wd");
        desk.shared.answers(desk.pad, answer);
        desk.run();
        assert_eq!(is_shut(&desk), yes);
        let mut says = vec![ASKS];
        if !yes {
            says.extend(&NOT_YES[1..]);
        }
        let shown = desk.shown();
        assert_eq!(shown[..says.len()], says);
        // Then `y` runs, which is no command, and then `wd`.
        let rest = &shown[says.len()..];
        assert!(rest[0].starts_with("? (shell) - "), "{rest:?}");
        assert_eq!(rest.last().unwrap(), "/");
    }
}

/// The same wherever the `y` comes: at each step up to that at which the question
/// stands in the pad it answers nothing.
#[test]
fn a_y_before_the_question_answers_nothing_at_any_step() {
    let mut reached = [0; 2];
    for n in 0.. {
        let mut desk = Desk::new();
        let pad = desk.pad;
        // Whether the question stood in the pad when the `y` was entered.
        let is_below = Rc::new(Cell::new(None));
        let seen = is_below.clone();
        desk.at_step(n, move |of| {
            let pads = of.pads.borrow();
            let all = pads.pads.get(pad).unwrap().text().transcript();
            let mut lines = (0..all.end()).filter_map(|n| all.line(n));
            seen.set(Some(lines.any(|line| line.text() == ASKS)));
            drop(pads);
            of.enter(pad, "y");
            of.turns_now();
        });
        // The question's own answer comes long after.
        let (of, node) = (desk.shared.clone(), desk.shared.node.clone());
        node.at(node.now() + 9_000, move || of.enter(pad, "n"));
        desk.enter("shut");
        desk.run();
        assert!(desk.shown().iter().any(|line| line == ASKS), "a question");
        if is_shut(&desk) {
            assert_eq!(is_below.get(), Some(true), "step {n}");
            reached[1] += 1;
        } else {
            reached[0] += 1;
        }
        if n > 60 {
            break;
        }
    }
    assert!(reached.iter().all(|n| *n > 0), "{reached:?}");
}

#[test]
fn a_stop_and_a_closed_pad_are_no() {
    for closes in [false, true] {
        let mut desk = Desk::new();
        let (of, pad) = (desk.shared.clone(), desk.pad);
        let node = desk.shared.node.clone();
        node.at(node.now() + 5_000, move || match closes {
            true => _ = of.dm(|p| p.pads.close(pad)),
            false => of.acts(pad, Action::Stop),
        });
        desk.enter("shut");
        desk.run();
        assert!(!is_shut(&desk));
        assert_eq!(desk.is_running(), !closes);
    }
}

/// A person may think as long as they like, and the command's time begins anew.
#[test]
fn a_question_waits_for_as_long_as_it_takes() {
    let mut desk = Desk::new();
    let (of, pad) = (desk.shared.clone(), desk.pad);
    let node = desk.shared.node.clone();
    node.at(node.now() + 3_600_000, move || of.enter(pad, "yes"));
    let asked = desk.line("shut -r");
    assert!(
        asked.concat().ends_with("its passphrase.Shut down?"),
        "{asked:?}"
    );
    assert_eq!(desk.town.stand.borrow().shut, Some(Kind::Reset));
    assert!(desk.is_running());
}

/// As many questions as lines, with more typed ahead than the shell keeps.
#[test]
fn more_lines_than_the_shell_keeps_mean_no() {
    let mut desk = Desk::new();
    for _ in 0..5 {
        desk.enter("shut");
    }
    let (of, pad) = (desk.shared.clone(), desk.pad);
    // Whoever types goes on, and never looks.
    fn types(of: std::rc::Rc<common::desk::Shared>, pad: u32, left: usize) {
        let next = of.clone();
        of.node.at(of.node.now() + 1, move || {
            next.tries(pad, "wd");
            if left > 0 {
                types(next, pad, left - 1);
            }
        });
    }
    types(of, pad, 600);
    desk.run();
    assert!(!is_shut(&desk) && desk.is_running());
    let shown = desk.shown();
    let count = |text: &str| shown.iter().filter(|line| *line == text).count();
    assert_eq!(count(ASKS), 5);
}
