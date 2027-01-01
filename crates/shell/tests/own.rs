// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `wd`, `help`, `stcode` and `lo`, and what the shell remembers.

mod common;

use aspis_interfaces::aspis::{
    node::v1::{self as node, types::State},
    pad::v1::{consts::MAX_ENTRIES, methods as pad},
};
use aspis_pad::{taste::Action, transcript::Who};
use aspis_session::testing::Fault;
use aspis_shell::watch::End;
use aspis_words::shell::SHELL;
use common::{desk::Desk, stand_in::Instead};

/// A line of which nothing is left is no command, and `test-dm` types one to see
/// that the line before it has ended.
#[test]
fn an_empty_line_shows_nothing() {
    let mut desk = Desk::new();
    for line in ["", "  "] {
        assert_eq!(desk.line(line), [""; 0], "{line:?}");
    }
    assert!(desk.is_running());
}

#[test]
fn the_working_directory_is_where_the_path_leads() {
    let mut desk = Desk::new();
    assert_eq!(desk.line("wd"), ["/"]);
    assert_eq!(desk.line("crd lab lab/a 'lab/my notes'"), [""; 0]);
    assert_eq!(desk.line("crl in lab/a"), [""; 0]);
    assert_eq!(desk.line("wd lab"), [""; 0]);
    assert_eq!(desk.line("wd"), ["/lab"]);
    // Relative to it, up again, through a link, and with a blank.
    desk.line("wd a");
    assert_eq!(desk.line("wd"), ["/lab/a"]);
    desk.line("wd ..");
    assert_eq!(desk.line("wd"), ["/lab"]);
    desk.line("wd 'my notes'");
    assert_eq!(desk.line("wd"), ["\"/lab/my notes\""]);
    desk.line("wd /in");
    assert_eq!(desk.line("wd"), ["/lab/a"]);
    // What isn't there, or isn't a directory, changes nothing.
    for path in ["/nowhere", "/services/entropy"] {
        let shown = desk.line(&format!("wd {path}"));
        assert!(shown[0].starts_with("? (wd) "), "{shown:?}");
        assert_eq!(desk.line("wd"), ["/lab/a"]);
    }
    // Every other command starts there.
    desk.line("crd here");
    assert_eq!(desk.line("ld -tab -col name /lab/a"), ["here"]);
}

/// A page comes in one call, or in as few as it takes. With a call for each line
/// dm drew one line after the other, and `help` took five seconds in emulation.
#[test]
fn a_page_is_written_at_once() {
    let mut desk = Desk::new();
    let writes = |desk: &Desk| {
        let (pads, pad) = (desk.shared.pads.borrow(), desk.pad);
        pads.pads.get(pad).unwrap().writes()
    };
    let before = writes(&desk);
    let page = desk.line("help");
    let most = page.len().div_ceil(MAX_ENTRIES as usize) as u64;
    assert!(page.len() > 30, "{page:?}");
    assert_eq!(writes(&desk) - before, most);
}

#[test]
fn every_command_has_its_help_its_usage_and_its_version() {
    let mut desk = Desk::new();
    let all = desk.line("help");
    for command in SHELL.commands {
        let begins = |line: &String| line.trim_start().starts_with(command.name);
        assert!(all.iter().any(begins), "{}: {all:#?}", command.name);
        let help = desk.line(&format!("help {}", command.name));
        assert!(help.len() > 3, "{help:?}");
        let name = command.name;
        // A filter has it behind a `|`.
        let first = match command.place {
            aspis_words::table::Place::First => "",
            aspis_words::table::Place::Behind => "ld | ",
        };
        if first.is_empty() {
            assert_eq!(desk.line(&format!("{name} -help")), help);
            let version = desk.line(&format!("{name} -version"));
            assert!(version[0].contains("0.1.0-test"), "{version:?}");
            let usage = desk.line(&format!("{name} -usage"));
            assert!(usage[0].contains(name), "{usage:?}");
        }
    }
    assert!(desk.shared.given.borrow().is_empty(), "it asks nobody");
    let keys = desk.line("help keys");
    assert!(
        keys.iter().any(|l| l.contains("F1") && l.contains("tdm")),
        "{keys:?}"
    );
    assert!(desk.line("help pipes").len() > 10);
}

#[test]
fn stcode_explains_the_last_error() {
    let mut desk = Desk::new();
    assert_eq!(
        desk.line("stcode"),
        ["Nothing has failed since this shell began."]
    );
    assert_eq!(
        desk.line("stcode -u"),
        ["Every change since this shell began has an answer."]
    );
    desk.line("ld /nowhere");
    desk.shared.node.pass(61_000);
    // What went well doesn't count.
    desk.line("date");
    assert_eq!(
        desk.line("stcode")[..4],
        [
            "command   ld /nowhere",
            "ended     error",
            "error     aspis.directory/1.no_such_entry",
            "says      One of the path's names isn't there.",
        ]
    );
    // The stand-in's date stands still, and the node's own count doesn't.
    let last = desk.line("stcode").pop().unwrap();
    assert_eq!(last, "time      2026-12-24 14:01:10 UTC");
    // Without a date it says how long ago it was.
    desk.town.stand.borrow_mut().state = State::UNSET;
    desk.town.stand.borrow_mut().now = None;
    let last = desk.line("stcode").pop().unwrap();
    assert_eq!(last, "time      61 s ago");
}

#[test]
fn what_nobody_knows_is_listed() {
    let mut desk = Desk::new();
    desk.line("crd /x");
    for name in ["a", "b c"] {
        desk.at_call(1, |_| Some(Fault::Exit));
        let shown = desk.line(&format!("crd '/x/{name}'"));
        assert!(shown[0].starts_with("?? (crd)"), "{shown:?}");
    }
    let shown = desk.line("stcode -u");
    assert_eq!(shown.len(), 2);
    assert!(shown[0].ends_with(" UTC   crd /x/a"), "{shown:?}");
    assert!(shown[1].ends_with(" UTC   crd '/x/b c'"), "{shown:?}");
    let last = desk.line("stcode");
    assert!(last.contains(&"changed   nobody knows".into()), "{last:?}");
    let request = last.iter().find_map(|l| l.strip_prefix("request   "));
    let request = request.expect("the server may have it");
    assert!(request.len() == 32 && request.chars().all(|c| c.is_ascii_hexdigit()));
    // A long list keeps the newest.
    desk.town.stand.borrow_mut().instead = Some(Instead::Fails);
    for _ in 0..31 {
        desk.at_call(0, |_| Some(Fault::Exit));
        let shown = desk.line("shut -nq");
        assert!(shown[0].starts_with("?? (shut)"), "{shown:?}");
    }
    desk.town.stand.borrow_mut().instead = None;
    let shown = desk.line("stcode -u");
    assert_eq!(shown[0], "1 older ones are gone");
    assert_eq!(shown.len(), 33);
}

/// The node manager's own word for a change that it can't say more of
/// (`aspis.node/1.no_answer`).
#[test]
fn what_the_node_manager_cannot_say_is_unknown_too() {
    let mut desk = Desk::new();
    desk.town.stand.borrow_mut().instead = Some(Instead::NoAnswer);
    for line in ["calendar 2026-12-24 14:05", "shut -nq"] {
        let shown = desk.line(line);
        assert!(shown[0].starts_with("?? ("), "{shown:?}");
        let last = desk.line("stcode");
        assert!(last.contains(&"ended     unknown".into()), "{last:?}");
        assert!(last.contains(&"changed   nobody knows".into()), "{last:?}");
    }
    desk.town.stand.borrow_mut().instead = None;
    let shown = desk.line("stcode -u");
    assert_eq!(shown.len(), 2, "{shown:?}");
    assert!(shown[1].ends_with("   shut -nq"), "{shown:?}");
}

/// The spans of the pad's last line that a person can choose, with what each
/// puts into the input line.
fn chosen(desk: &Desk) -> Vec<String> {
    let pads = desk.shared.pads.borrow();
    let all = pads.pads.get(desk.pad).unwrap().text().transcript();
    let line = all.line(all.end() - 1).unwrap();
    let names = line.parts().filter_map(|part| part.names);
    names.map(String::from).collect()
}

/// Whoever chooses a command that `stcode` shows gets the one that ran, on the
/// object that it was about, or nothing.
#[test]
fn stcode_offers_the_command_that_ran_or_none() {
    let long = "x".repeat(200);
    let deep = format!("/{long}/{long}/{}", &long[..90]);
    let mut desk = Desk::new();
    desk.line("crd /lab /lab/x /x");
    desk.line("wd /lab");
    let lines = [
        // Where it was typed, and not where the person is later.
        ("dlt x", "dlt /lab/x", true),
        ("dlt -l x /x", "dlt -l /lab/x /x", true),
        ("chn x 'a b'", "chn /lab/x 'a b'", true),
        ("crl l ../x", "crl /lab/l ../x", true),
        ("shut -r -nq", "shut -nq -r", true),
        ("shut -nq", "shut -nq", true),
        // The time is over by then.
        ("calendar 2026-12-24 14:05", "calendar", false),
        ("logs -last 3", "logs", false),
    ];
    let lines = lines.map(|(line, text, whole)| (line.to_owned(), text.to_owned(), whole));
    let paths = [&long[..]; 2].join("/");
    let more = [
        (
            format!("dlt {paths}/no {paths}"),
            format!("dlt /lab/{paths}/no /lab/{paths}"),
            true,
        ),
        // dm takes no longer name than two such paths.
        (
            format!("dlt /x {deep} {deep} {deep} /lab"),
            format!("dlt /x {deep} {deep} (and 2 names too long to keep)"),
            false,
        ),
    ];
    for (line, text, is_whole) in lines.into_iter().chain(more) {
        // Every call of it is without an answer.
        desk.at_call(0, |_| Some(Fault::TimeOutAfter));
        let shown = desk.line(&line);
        assert!(shown[0].starts_with('?'), "{line}: {shown:?}");
        desk.line("wd /");
        let last = desk.line("stcode");
        assert_eq!(last[0], format!("command   {text}"), "{line}");
        if shown[0].starts_with("??") {
            let shown = desk.line("stcode -u");
            assert!(shown.last().unwrap().ends_with(&format!("   {text}")));
            let want = if is_whole { vec![text] } else { vec![] };
            assert_eq!(chosen(&desk), want, "{line}");
        }
        desk.line("wd /lab");
    }
}

/// dm has the news of a change, and its answer is lost. The change is sent all
/// the same, once, and nothing stays open that would keep the next one back.
#[test]
fn a_change_whose_announcement_got_no_answer_is_announced_again() {
    use Fault::{CancelAfter, CancelBefore, TimeOutAfter, TimeOutBefore};
    for faults in [
        &[TimeOutBefore][..],
        &[TimeOutAfter],
        &[CancelBefore],
        &[CancelAfter],
        &[TimeOutAfter, CancelAfter],
        &[CancelAfter, CancelBefore, TimeOutBefore],
    ] {
        let mut desk = Desk::new();
        desk.at_dm::<{ pad::changing::INFO.number }>(true, faults);
        let shown = desk.line("crd a");
        // Nothing was sent, or it was and nobody has to say anything.
        let is_there = desk.town.truth().contains(&"/a 2".to_owned());
        assert_eq!(shown.is_empty(), is_there, "{faults:?}: {shown:?}");
        let says = "? (crd) \"a\" - Nobody could be told of the change before it was sent, \
                    so it  wasn't.  nothing happened";
        assert!(is_there || shown.concat() == says, "{faults:?}: {shown:?}");
        assert_eq!(desk.line("crd b"), [""; 0], "{faults:?}");
        // A shell that dies now leaves nothing that nobody knows of.
        let pads = desk.shared.pads.borrow();
        assert!(!pads.pads.get(desk.pad).unwrap().is_changing());
        drop(pads);
        desk.shared.kill();
        desk.run();
        let all = desk.transcript();
        let is_open = |(_, text): &(Who, String)| text.starts_with("It may or may not");
        assert!(!all.iter().any(is_open), "{faults:?}: {all:?}");
        desk.start();
        desk.run();
        desk.enter("lo");
        desk.run();
        assert_eq!(desk.ends.last().unwrap().0, End::Closed);
        assert!(!desk.shared.pads.borrow().errands.is_logged_in());
    }
}

/// dm takes 512 octets for the news of a change, and a name can be longer once it
/// is written so that it can be typed.
#[test]
fn a_change_with_a_long_name_is_announced_in_short() {
    let name = "@:ff".repeat(200);
    let mut desk = Desk::new();
    assert_eq!(desk.line(&format!("crd \"/{name}\"")), [""; 0]);
    assert!(desk.is_running());
    let there = desk.town.entries(b"/");
    assert!(there.iter().any(|(name, _)| *name == [0xff; 200]));
}

/// `calendar`'s time is that of the moment at which its line was entered, however
/// long the line then waited for the one before it.
#[test]
fn a_calendar_that_was_typed_ahead_means_when_it_was_entered() {
    for asks in [false, true] {
        let mut desk = Desk::new();
        desk.enter(if asks { "shut" } else { "pst -r 3600" });
        let node = desk.shared.node.clone();
        let began = node.now();
        let (of, pad) = (desk.shared.clone(), desk.pad);
        node.at(began + 5_000, move || {
            of.enter(pad, "calendar 2026-12-24 15:00:00")
        });
        let (of, pad) = (desk.shared.clone(), desk.pad);
        node.at(began + 605_000, move || match asks {
            // The answer, which the other line isn't.
            true => of.enter(pad, "n"),
            false => of.acts(pad, Action::Stop),
        });
        if asks {
            // Then it is an answer, which means no.
            desk.run();
            assert_eq!(desk.town.stand.borrow().set, None);
            continue;
        }
        desk.run();
        let (_, at) = desk.town.stand.borrow().set.expect("it was set");
        assert!((5_000..5_010).contains(&(at - began)), "{}", at - began);
    }
    // Before a question: taken from dm early, and run once that is answered.
    let mut desk = Desk::new();
    let began = desk.shared.node.now();
    desk.enter("shut");
    desk.enter("calendar 2026-12-24 15:00:00");
    let (of, pad) = (desk.shared.clone(), desk.pad);
    let node = desk.shared.node.clone();
    node.at(began + 600_000, move || of.enter(pad, "n"));
    desk.run();
    let (_, at) = desk.town.stand.borrow().set.expect("it was set");
    assert!(at - began < 10, "{}", at - began);
}

/// If nobody saw when it was entered, `calendar` sets nothing: a shell that is new
/// in a pad with a line, and one whose calls to dm got no answer.
#[test]
fn a_calendar_that_nobody_saw_come_is_to_be_typed_again() {
    const LINE: &str = "calendar 2026-12-24 15:00:00";
    let says = |desk: &mut Desk| {
        desk.run();
        let shown = desk.shown();
        let at = shown.iter().position(|l| l.starts_with("? (calendar)"));
        let says = shown[at.unwrap()..].concat();
        let says = says.replace("  nothing happened", "");
        assert!(says.ends_with("Type it again."), "{shown:?}");
        assert_eq!(desk.town.stand.borrow().set, None);
        // And then it works.
        assert_eq!(desk.line(LINE), [""; 0]);
        assert!(desk.town.stand.borrow().set.is_some());
    };
    let mut desk = Desk::new();
    desk.shared.kill();
    desk.run();
    desk.enter(LINE);
    desk.start();
    says(&mut desk);
    // One look at dm gets no answer.
    let mut desk = Desk::new();
    desk.at_dm::<{ pad::state::INFO.number }>(false, &[Fault::TimeOutBefore]);
    desk.enter(LINE);
    says(&mut desk);
}

/// The answer to `read` is lost, and dm has given the line. It runs, once, and so
/// do those behind it.
#[test]
fn a_line_whose_answer_was_lost_runs_once() {
    for fault in [Fault::TimeOutBefore, Fault::TimeOutAfter] {
        for lines in [&["crd a"][..], &["crd a", "crd b"]] {
            let mut desk = Desk::new();
            desk.at_dm::<{ pad::read::INFO.number }>(false, &[fault]);
            for line in lines {
                desk.enter(line);
            }
            desk.run();
            assert_eq!(desk.shown(), [""; 0], "{fault:?}");
            let there = desk.town.entries(b"/").len();
            assert_eq!(there, 1 + lines.len(), "{fault:?}");
            assert_eq!(desk.line("wd"), ["/"]);
        }
    }
}

/// Beyond what a command's row names, the shell asks for the date alone: for a
/// table with times, and for `stcode`.
#[test]
fn the_shell_asks_for_the_date_where_it_shows_times() {
    for (line, asks) in [
        ("lusr", true),
        ("pst", true),
        ("logs", true),
        ("lusr -all", false),
        ("ld", false),
        ("crd a", false),
        ("wd", false),
        ("stcode", true),
    ] {
        let mut desk = Desk::new();
        desk.line("ld /nowhere");
        desk.shared.given.borrow_mut().clear();
        desk.line(line);
        let given = desk.shared.given.borrow();
        let is_date = |(id, groups): &&([u8; 32], Vec<String>)| {
            *id == node::ID && groups.iter().any(|g| g == "time")
        };
        let dates: Vec<_> = given.iter().filter(is_date).collect();
        assert_eq!(dates.len(), usize::from(asks), "{line}: {given:?}");
        assert!(dates.iter().all(|(_, groups)| groups.len() == 1), "{line}");
    }
}

/// Such a line may be a passphrase.
#[test]
fn stcode_says_nothing_of_a_line_that_could_not_be_read() {
    let mut desk = Desk::new();
    let shown = desk.line("correct horse battery");
    assert!(shown[0].starts_with("? (shell) - "));
    let shown = desk.line("stcode");
    assert_eq!(shown.len(), 2);
    assert!(shown[0].starts_with("A line couldn't be read"));
    assert!(!shown.concat().contains("horse"));
    // Of a text to look for it says nothing either.
    desk.town.stand.borrow_mut().instead = Some(Instead::Fails);
    desk.line("logs | fpat horse");
    let shown = desk.line("stcode");
    assert_eq!(shown[0], "command   logs");
    assert!(!shown.concat().contains("horse"));
}

#[test]
fn lo_ends_the_login_and_the_shell() {
    let mut desk = Desk::new();
    desk.line("date");
    desk.enter("lo");
    desk.enter("crd never");
    desk.run();
    assert_eq!(desk.ends[0].0, End::Closed);
    assert_eq!(desk.shared.pads.borrow().pads.iter().len(), 0);
    assert!(!desk.shared.pads.borrow().errands.is_logged_in());
    assert!(!desk.town.truth().iter().any(|l| l.contains("never")));
    // A new run waits for a pad, and the next login has nothing of this one.
    desk.start();
    desk.run();
    assert!(desk.is_running());
    desk.logs_in();
    assert_eq!(desk.line("wd"), ["/"]);
    assert_eq!(
        desk.line("stcode"),
        ["Nothing has failed since this shell began."]
    );
}

/// If dm's answer to `lo` is lost, the same call again says that it happened.
#[test]
fn an_lo_whose_answer_is_lost_has_happened() {
    let mut desk = Desk::new();
    desk.at_dm::<{ pad::log_out::INFO.number }>(true, &[Fault::Exit]);
    desk.enter("lo");
    desk.run();
    assert_eq!(desk.ends[0].0, End::Closed);
    assert!(!desk.shared.pads.borrow().errands.is_logged_in());
}

/// What dm binds before a shell asks is what the first commands of nearly
/// everybody ask, to the last group: else a person would wait for a signature.
#[test]
fn dm_binds_ahead_what_the_first_commands_need() {
    let ahead: Vec<_> = aspis_dm::ahead::all()
        .map(|w| {
            assert_eq!((w.object, w.minimum_minor), (None, 0));
            let groups: Vec<String> = w.groups.unwrap().iter().map(String::from).collect();
            (w.interface, groups)
        })
        .collect();
    let mut asked = Vec::new();
    for line in ["ld", "pst", "netstat"] {
        let mut desk = Desk::new();
        let shown = desk.line(line);
        assert!(!shown.is_empty() && !shown[0].starts_with('?'), "{shown:?}");
        asked.extend(desk.shared.given.borrow().iter().cloned());
    }
    assert_eq!(asked, ahead);
}

/// dm asks for the node's log as the command does. So whoever may type it sees
/// the console's window, and nobody else.
#[test]
fn dm_asks_for_the_log_as_the_command_does() {
    let mut desk = Desk::new();
    desk.line("logs");
    let log = aspis_dm::ahead::log();
    let groups: Vec<String> = log.groups.unwrap().iter().map(String::from).collect();
    // It also asks for the time.
    let given = desk.shared.given.borrow();
    assert_eq!(given.first(), Some(&(log.interface, groups)));
}
