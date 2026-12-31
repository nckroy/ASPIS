// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot monitor's input, and its commands: tables of good and bad lines.

use aspis_boot::command::{Bad, Command, Got, HELP, Input, MAX_LINE, MAX_LOG, Part, parse};
use aspis_boot::manifest::consts::MAX_NAME;

#[test]
fn good_lines() {
    for (line, command) in [
        ("help", Command::Help),
        ("entries", Command::Entries),
        ("jobs", Command::Jobs),
        ("reboot", Command::Reboot),
        ("reboot usb", Command::RebootFromComputer),
        ("poweroff", Command::PowerOff),
        ("panic", Command::Panic),
        ("hang boot", Command::Hang(Part::Boot)),
        ("hang kernel", Command::Hang(Part::Kernel)),
        ("hang shutdown", Command::Hang(Part::Shutdown)),
        ("press 0", Command::Press(0)),
        ("press 5000", Command::Press(5_000)),
        ("press 4294967295", Command::Press(u32::MAX)),
        ("press 4294967296", Command::Press(u32::MAX)),
        ("log 1", Command::Log(1)),
        ("log 9", Command::Log(9)),
        ("log 007", Command::Log(7)),
        ("log 16", Command::Log(16)),
        // More than it shows is what it shows.
        ("log 17", Command::Log(MAX_LOG)),
        ("log 161", Command::Log(MAX_LOG)),
        ("log 256", Command::Log(MAX_LOG)),
        ("log 65537", Command::Log(MAX_LOG)),
        ("log 99999999999999999999999999", Command::Log(MAX_LOG)),
        ("start driver", Command::Start("driver")),
        ("stop client-a", Command::Stop("client-a")),
        ("restart store", Command::Restart("store")),
        ("fault client-b2", Command::Fault("client-b2")),
        // Any number of spaces, anywhere.
        ("  help ", Command::Help),
        (" restart   store  ", Command::Restart("store")),
        // An entry may have a command's name.
        ("stop help", Command::Stop("help")),
    ] {
        assert_eq!(parse(line.as_bytes()), Ok(command), "{line:?}");
    }
    let longest = "n".repeat(MAX_NAME as usize);
    let line = format!("start {longest}");
    assert_eq!(parse(line.as_bytes()), Ok(Command::Start(&longest)));
}

#[test]
fn bad_lines() {
    let long = format!("start {}", "n".repeat(MAX_NAME as usize + 1));
    for (line, bad) in [
        ("", Bad::Empty),
        ("    ", Bad::Empty),
        ("halt", Bad::Unknown),
        ("Help", Bad::Unknown),
        ("helpme", Bad::Unknown),
        ("?", Bad::Unknown),
        ("log", Bad::Missing),
        ("start", Bad::Missing),
        ("stop  ", Bad::Missing),
        ("restart", Bad::Missing),
        ("fault", Bad::Missing),
        ("help me", Bad::TooMany),
        ("entries all", Bad::TooMany),
        ("jobs store", Bad::TooMany),
        ("reboot now", Bad::TooMany),
        ("reboot usb now", Bad::TooMany),
        ("poweroff now", Bad::TooMany),
        ("panic now", Bad::TooMany),
        ("hang", Bad::Missing),
        ("hang store", Bad::Part),
        ("hang boot now", Bad::TooMany),
        ("press", Bad::Missing),
        ("press 1 2", Bad::TooMany),
        ("press -1", Bad::Number),
        ("press now", Bad::Number),
        ("log 1 2", Bad::TooMany),
        ("start a b", Bad::TooMany),
        ("log 0", Bad::Number),
        ("log 000", Bad::Number),
        ("log -1", Bad::Number),
        ("log +1", Bad::Number),
        ("log 1.5", Bad::Number),
        ("log 0x10", Bad::Number),
        ("log ten", Bad::Number),
        ("start Store", Bad::Name),
        ("start 1st", Bad::Name),
        ("start -a", Bad::Name),
        ("start a.b", Bad::Name),
        ("start a_b", Bad::Name),
        ("start \"a\"", Bad::Name),
        (&long, Bad::Name),
        // Only a space parts words.
        ("start\tstore", Bad::Text),
        ("help\r", Bad::Text),
        ("help\n", Bad::Text),
        ("help\0", Bad::Text),
        ("help\u{7f}", Bad::Text),
        ("start caf\u{e9}", Bad::Text),
    ] {
        assert_eq!(parse(line.as_bytes()), Err(bad), "{line:?}");
        assert!(!bad.to_string().is_empty());
    }
    assert_eq!(parse(b"help\xff"), Err(Bad::Text));
}

#[test]
fn help_lists_every_command() {
    let mut names = Vec::new();
    for (usage, what) in HELP {
        let line = usage.replace("<n>", "3");
        let line = line
            .replace("<part>", "boot")
            .replace("<ms>", "0")
            .replace("<entry>", "store");
        assert!(parse(line.as_bytes()).is_ok(), "{usage:?}");
        assert!(!what.is_empty());
        names.push(usage.split(' ').next().unwrap());
    }
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), HELP.len());
}

/// Everything that `octets` end, with None for a line that is dropped.
fn all(input: &mut Input, octets: &[u8]) -> Vec<Option<Vec<u8>>> {
    let mut got = Vec::new();
    for &o in octets {
        match input.take(o) {
            Some(Got::Line(l)) => got.push(Some(l.to_vec())),
            Some(Got::Dropped) => got.push(None),
            None => {}
        }
    }
    got
}

fn line(text: &str) -> Option<Vec<u8>> {
    Some(text.as_bytes().to_vec())
}

#[test]
fn the_input_is_cut_into_lines() {
    let mut i = Input::new();
    assert_eq!(
        all(&mut i, b"help\nlog 5\rjobs\r\nent"),
        [line("help"), line("log 5"), line("jobs"), line("")]
    );
    assert_eq!(all(&mut i, b"ries\n"), [line("entries")]);
    assert_eq!(all(&mut i, b"\n"), [line("")]);
}

#[test]
fn a_line_that_is_too_long_is_dropped_whole() {
    let mut i = Input::new();
    let longest = "x".repeat(MAX_LINE);
    let input = format!("{longest}\n{longest}y\n{longest}{longest}{longest}\nhelp\n");
    assert_eq!(
        all(&mut i, input.as_bytes()),
        [line(&longest), None, None, line("help")]
    );
}

/// A part of a line could be another command, so what was lost takes the
/// whole line with it: `stop a`, then lost octets, then `restart b`.
#[test]
fn what_was_lost_takes_its_line_along() {
    let mut i = Input::new();
    assert_eq!(all(&mut i, b"help\nstop "), [line("help")]);
    i.lost();
    assert_eq!(all(&mut i, b"client\njobs\n"), [None, line("jobs")]);
    // The start of a line may be what was lost.
    i.lost();
    assert_eq!(all(&mut i, b"b\nhelp\n"), [None, line("help")]);
}
