// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot monitor's commands: tables of good and bad lines.

use aspis_boot::command::{Bad, Command, HELP, MAX_LOG, parse};
use aspis_boot::manifest::consts::MAX_NAME;

#[test]
fn good_lines() {
    for (line, command) in [
        ("help", Command::Help),
        ("entries", Command::Entries),
        ("jobs", Command::Jobs),
        ("reboot", Command::Reboot),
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
        let line = usage.replace("<n>", "3").replace("<entry>", "store");
        assert!(parse(line.as_bytes()).is_ok(), "{usage:?}");
        assert!(!what.is_empty());
        names.push(usage.split(' ').next().unwrap());
    }
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), HELP.len());
}
