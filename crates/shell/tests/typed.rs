// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `typed.txt` of `aspis-commands` through the whole shell: what a person types
//! into a pad, and exactly what that pad shows.

mod common;

use aspis_interfaces::aspis::node::v1::types::State;
use aspis_pad::taste::Action;
use aspis_session::testing::Fault;
use common::{
    desk::Desk,
    script::{How, Script, Spoil, Step, Typed, is_shown},
    stand_in::Instead,
};

fn arrange(desk: &mut Desk, what: &str) {
    let mut stand = desk.town.stand.borrow_mut();
    match what {
        "clock unset" => (stand.state, stand.now) = (State::UNSET, None),
        "clock unsure" => stand.state = State::UNSYNCHRONIZED,
        "clock alone" => stand.state = State::HOLDOVER,
        "lost 3" => stand.lost = 3,
        "under-way" => stand.under_way = true,
        "forbids" => {
            stand.instead = Some(Instead::Forbids);
            desk.shared.may_no_names.set(true);
        }
        "fails" => stand.instead = Some(Instead::Fails),
        "circles" => stand.instead = Some(Instead::Circles),
        "no-answer" => stand.instead = Some(Instead::NoAnswer),
        "silent names" => desk.shared.silent[0].set(true),
        "silent node" => desk.shared.silent[1].set(true),
        "rounds 2" => {}
        _ if what.starts_with("fonts ") => {
            assert!(stand.fonts.arrange(&what["fonts ".len()..]), "{what}");
        }
        _ => {
            drop(stand);
            let path = what.strip_prefix("wd ").expect(what);
            assert_eq!(desk.line(&format!("wd {path}")), [""; 0]);
        }
    }
}

/// The next line's call goes wrong.
fn spoil(desk: &Desk, Spoil { after, how }: Spoil) {
    let pad = desk.pad;
    desk.at_call(after, move |of| {
        Some(match how {
            How::Unanswered => Fault::TimeOutAfter,
            How::Ends => Fault::Exit,
            How::Unreadable => Fault::Unreadable,
            How::Stop | How::StopBefore => {
                of.acts(pad, Action::Stop);
                of.turns_now();
                match how {
                    How::Stop => Fault::CancelAfter,
                    _ => Fault::CancelBefore,
                }
            }
        })
    });
}

/// Types it, and stops it where the file says that a person did.
fn types(desk: &mut Desk, typed: &Typed, stops: bool) -> Vec<String> {
    if !stops {
        return desk.answered(typed.text, &typed.answers);
    }
    let (of, pad) = (desk.shared.clone(), desk.pad);
    // Once all is there that comes before the stop.
    let ends = desk.seen() + 1 + typed.before_stop() as u64;
    fn looks(of: std::rc::Rc<common::desk::Shared>, pad: u32, ends: u64) {
        let next = of.clone();
        of.node.at(of.node.now() + 50, move || {
            let there = next
                .pads
                .borrow()
                .pads
                .get(pad)
                .unwrap()
                .text()
                .transcript()
                .end();
            match there >= ends {
                true => next.acts(pad, Action::Stop),
                false => looks(next, pad, ends),
            }
        });
    }
    looks(of, pad, ends);
    desk.line(typed.text)
}

#[test]
fn every_typed_line_shows_exactly_this_in_a_pad() {
    let mut desk = Desk::new();
    let mut rounds = false;
    let mut count = 0;
    for step in Script::new() {
        match step {
            Step::Node(_) => desk = Desk::new(),
            Step::Arrange(what) => {
                rounds = what.starts_with("rounds ");
                arrange(&mut desk, what);
            }
            Step::Spoil(it) => spoil(&desk, it),
            Step::Line(typed) => {
                let shown = types(&mut desk, &typed, std::mem::take(&mut rounds));
                let same = shown.len() == typed.shows.len()
                    && typed.shows.iter().zip(&shown).all(|(l, s)| is_shown(l, s));
                assert!(
                    same,
                    "line {}: {}\n{shown:#?}\n{:#?}",
                    typed.number, typed.text, typed.shows
                );
                assert!(desk.is_running(), "line {}", typed.number);
                assert_eq!(desk.holds(), 0, "line {}", typed.number);
                count += 1;
            }
        }
    }
    println!("{count} lines");
    assert!(count >= 200);
}
