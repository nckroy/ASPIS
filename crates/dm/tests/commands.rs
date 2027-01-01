// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! dm's commands and the function keys: the table of each, and what the two
//! agree with: the system's keys, the shell's table, the stand-in with which
//! `aspis-words` is tested, the guide, and ADR 0106.

mod common;

use std::collections::BTreeSet;

use aspis_dm::{
    commands::{Does, TABLE, read},
    keys::{self, Keys, Which, chords, is_attention, number},
    line::{Leads, Line, said_in_rows},
    typed::{Action as Pressed, Key},
    windows::{Change, Sides},
};
use aspis_input::{
    system::{Means, means},
    usage::{Usage, keys as usages},
};
use aspis_pad::{
    copied::Copied,
    search::Direction,
    taste::{self, Action},
};
use aspis_words::shell::SHELL;

/// The table that `aspis-words` has for its tests, in the manner of this one.
#[path = "../../words/tests/common/dm.rs"]
mod stand_in;

const GUIDE: &str = include_str!("../../../docs/guide/using-aspis.md");
const RECORD: &str = include_str!("../../../docs/decisions/0106-dm-pads-and-keys.md");

fn done(line: &str) -> Does {
    read(line).unwrap_or_else(|why| panic!("{line}: {why}"))
}

fn why(line: &str) -> String {
    match read(line) {
        Ok(does) => panic!("{line}: {does:?}"),
        Err(why) => why,
    }
}

fn names() -> BTreeSet<&'static str> {
    TABLE.commands.iter().map(|c| c.name).collect()
}

#[test]
fn every_command_does_something() {
    assert_eq!(names().len(), TABLE.commands.len(), "a name stands twice");
    for command in TABLE.commands {
        let line = match command.arguments.needed {
            0 => command.name.to_string(),
            _ => format!("{} 1", command.name),
        };
        assert!(!matches!(done(&line), Does::Nothing), "{line}");
        for option in command.options {
            done(&format!("{} -{}", command.name, option.name));
        }
        for example in command.examples {
            done(example);
        }
        // Every one explains itself, in lines that say something.
        for option in ["help", "usage", "version"] {
            let page = done(&format!("{} -{option}", command.name));
            assert!(matches!(page, Does::Read(_, lines) if !lines.is_empty()));
        }
        assert!(matches!(
            done(&format!("help {}", command.name)),
            Does::Read(..)
        ));
    }
}

#[test]
fn a_line_means_what_the_plan_says() {
    use Action::{Columns, Lines, Pages};
    let text = |line: &str| match done(line) {
        Does::Text(action) => action,
        other => panic!("{line}: {other:?}"),
    };
    assert_eq!(text("pp -1"), Pages(-1));
    assert_eq!(text("pv 5"), Lines(5));
    assert_eq!(text("ph -10"), Columns(-10));
    assert_eq!(text("dq"), Action::Stop);
    assert_eq!(text("ag"), Action::Again);
    assert!(matches!(done("wp"), Does::Order { front: None }));
    assert!(matches!(done("wp -t"), Does::Order { front: Some(true) }));
    assert!(matches!(done("wp -b"), Does::Order { front: Some(false) }));
    assert!(matches!(done("wi"), Does::HideOrShow));
    assert!(matches!(done("wi -i"), Does::Hide));
    assert!(matches!(done("wi -w"), Does::Show(None)));
    assert!(matches!(done("wi -w pad0001"), Does::Show(Some(t)) if &*t == "pad0001"));
    assert!(matches!(
        done("wge"),
        Does::Change(Change::Size(Sides::LOWER_RIGHT))
    ));
    assert!(matches!(done("wme"), Does::Change(Change::Move)));
    assert!(matches!(done("wh -on"), Does::Hold(Some(true))));
    assert!(matches!(done("wc -q"), Does::Close { stops: true }));
    assert!(matches!(done("ap"), Does::Accept { pops: true }));
    assert!(matches!(done("kd"), Does::ShowKeys));
    assert!(matches!(done("help keys"), Does::ShowKeys));
    assert!(matches!(done("kd f5s"), Does::ShowKey(key) if &*key == "f5s"));
    let change = done("kd f5s 'wp -b'");
    assert!(matches!(change, Does::ChangeKey(key, to) if &*key == "f5s" && &*to == "wp -b"));
    assert!(matches!(done("  "), Does::Nothing));
}

#[test]
fn what_is_wrong_is_said_and_does_nothing() {
    assert_eq!(why("pst"), "pst belongs in a pad.");
    assert!(why("wq").starts_with("There is no command wq."));
    assert!(why("tn | tn").contains("| does nothing here"));
    assert!(why("wp -t -b").contains("don't go together"));
    assert!(why("wi title").contains("-w"));
    assert!(why("pp").contains("wants a number"));
    assert!(why("pp 1.5").contains("whole number"));
    assert!(why("pp 99999").contains("from -10000 to 10000"));
    assert!(why("help nothing").contains("no help on"));
}

/// A search isn't a command's name with a path in it, as the shell would read
/// it.
#[test]
fn a_search_is_written_as_on_apollo() {
    let search = |line: &str| match done(line) {
        Does::Search(direction, text) => (direction, text.map(|t| t.to_string())),
        other => panic!("{line}: {other:?}"),
    };
    let text = |t: &str| Some(t.to_string());
    assert_eq!(search("/a b/"), (Direction::Forward, text("a b")));
    assert_eq!(search(" \\a/b\\ "), (Direction::Backward, text("a/b")));
    assert_eq!(
        search("/it's | here/"),
        (Direction::Forward, text("it's | here"))
    );
    assert_eq!(search("/50@% @@/"), (Direction::Forward, text("50% @")));
    assert_eq!(search("//"), (Direction::Forward, None));
    assert_eq!(search("\\\\"), (Direction::Backward, None));
    for open in ["/", "\\", "/text", "\\text/", "/text\\"] {
        assert!(
            why(open).starts_with("A search ends as it begins"),
            "{open}"
        );
    }
    assert!(why("/50%/").contains("kept for patterns"));
}

// The keys.

#[test]
fn the_table_has_just_the_keys_of_the_system_that_are_dms() {
    let all: BTreeSet<u32> = chords().collect();
    assert_eq!(all.len(), keys::COUNT);
    let table: BTreeSet<u32> = keys::TABLE.iter().map(|row| number(row.key)).collect();
    assert_eq!(all, table);
    for id in 0..=u8::MAX {
        let key = Usage::key(id);
        assert_eq!(means(key) == Some(Means::Dm), all.contains(&number(key)));
    }
    assert!(!all.contains(&number(usages::F12)));
    // None of them is a pad's own.
    for key in all {
        assert!(taste::KEYS.iter().all(|(own, ..)| *own != key));
    }
}

#[test]
fn every_keys_command_can_be_typed() {
    for row in keys::TABLE {
        for command in [row.alone, row.shifted] {
            let nothing = matches!(done(command), Does::Nothing);
            assert_eq!(nothing, command.is_empty(), "{}", row.name);
        }
    }
}

#[test]
fn only_shift_is_looked_at() {
    let f2 = number(usages::F2);
    for others in 0..64u8 {
        let mut keys = Keys::new();
        let with = others & !taste::SHIFT;
        assert_eq!(keys.down(f2, with), Some("tn"));
        keys.forget();
        assert_eq!(keys.down(f2, with | taste::SHIFT), Some("tlw"));
    }
}

#[test]
fn a_held_key_does_its_command_once() {
    let (f10, f2) = (number(usages::F10), number(usages::F2));
    let mut keys = Keys::new();
    assert_eq!(keys.down(f10, 0), Some("wc"));
    for _ in 0..5 {
        assert_eq!(keys.down(f10, 0), None);
    }
    // Another one beside it does its own, and Shift makes no new one of it.
    assert_eq!(keys.down(f2, 0), Some("tn"));
    assert_eq!(keys.down(f10, taste::SHIFT), None);
    keys.up(f10);
    assert_eq!(keys.down(f10, 0), Some("wc"));
    assert_eq!(keys.down(f2, 0), None);
    keys.forget();
    assert_eq!(keys.down(f2, 0), Some("tn"));
    // What isn't dm's is nothing.
    assert_eq!(keys.down(number(usages::F12), 0), None);
    assert_eq!(keys.down(0x7_0004, 0), None);
    assert_eq!(keys.down(0x1_003a, 0), None);
}

#[test]
fn kd_changes_a_key_until_the_logout() {
    let mut keys = Keys::new();
    let which = |name| Which::named(name).unwrap();
    assert_eq!(keys.command(which("f5s")), "");
    keys.change(which("F5S"), "wp -b").unwrap();
    keys.change(which("f13"), "tn").unwrap();
    keys.change(which("f5s"), "wfull").unwrap();
    assert_eq!(keys.command(which("f5s")), "wfull");
    assert_eq!(keys.command(which("f5")), "dr");
    assert_eq!(keys.down(number(usages::F13), 0), Some("tn"));
    let shown: Vec<_> = keys.rows().map(|row| row.name.to_string()).collect();
    assert_eq!(shown.len(), 12);
    assert_eq!(shown.last().unwrap(), "F13");
    keys.log_out();
    assert_eq!(keys.command(which("f5s")), "");
    assert_eq!(keys.rows().count(), 11);
}

#[test]
fn keys_have_the_names_that_apollo_gave_them() {
    for no in [
        "", "s", "f", "f0", "f12", "f12s", "f25", "f1ss", "1", "enter", "f1 ",
    ] {
        assert_eq!(Which::named(no), None, "{no}");
    }
    assert!(Which::named("f1").unwrap().is_to_line());
    assert!(!Which::named("f1s").unwrap().is_to_line());
    assert!(is_attention("f12") && is_attention("F12S") && !is_attention("f1"));
}

// Whom the tables agree with.

/// The commands that dm and the shell both have.
const OF_BOTH: [&str; 2] = ["help", "lo"];

#[test]
fn the_shell_and_dm_know_each_others_names() {
    let mut theirs: BTreeSet<_> = SHELL.commands.iter().map(|c| c.name).collect();
    let mut ours = names();
    for name in OF_BOTH {
        assert!(theirs.remove(name) && ours.remove(name), "{name}");
    }
    assert_eq!(
        SHELL.elsewhere.iter().copied().collect::<BTreeSet<_>>(),
        ours
    );
    assert_eq!(
        TABLE.elsewhere.iter().copied().collect::<BTreeSet<_>>(),
        theirs
    );
}

#[test]
fn the_stand_in_is_like_this_table() {
    let other = &stand_in::DM;
    assert_eq!((other.pipes, other.belongs), (TABLE.pipes, TABLE.belongs));
    assert_eq!(other.topics, TABLE.topics);
    assert!(
        other
            .elsewhere
            .iter()
            .all(|name| TABLE.elsewhere.contains(name))
    );
    for theirs in other.commands {
        let ours = TABLE
            .commands
            .iter()
            .find(|c| c.name == theirs.name)
            .unwrap();
        assert_eq!(ours.arguments.needed, theirs.arguments.needed);
        assert_eq!(ours.arguments.each.len(), theirs.arguments.each.len());
        let options = |c: &aspis_words::table::Command| -> BTreeSet<_> {
            c.options.iter().map(|o| o.name).collect()
        };
        assert_eq!(options(ours), options(theirs), "{}", ours.name);
    }
}

fn section(text: &'static str, from: &str, to: &str) -> &'static str {
    let (_, section) = text.split_once(from).unwrap();
    section.split_once(to).unwrap().0
}

/// The cells of the rows of the one table in a section.
fn rows(section: &str) -> Vec<Vec<String>> {
    let rows = section
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('|'));
    rows.skip(2)
        .map(|row| {
            let cells = row.trim_matches('|').split('|');
            cells.map(|cell| cell.trim().to_string()).collect()
        })
        .collect()
}

fn codes(cell: &str) -> Vec<String> {
    let codes = cell.split('`').skip(1).step_by(2);
    codes.map(str::to_string).collect()
}

/// The guide's table of commands has each of dm's with its key.
#[test]
fn the_guide_has_the_same_commands_and_keys() {
    let mut named = BTreeSet::new();
    let mut keyed = 0;
    for row in rows(section(GUIDE, "### dm's command line (first)", "\n### ")) {
        let commands = codes(&row[0]);
        for command in &commands {
            let name = command.split(' ').next().unwrap();
            named.insert(name.to_string());
        }
        // One key, or as many as commands.
        let keys: Vec<_> = match row[2].as_str() {
            "F5 to F7" => vec!["F5", "F6", "Shift-F6", "F7", "Shift-F7"],
            keys => keys.split(", ").filter(|k| k.contains('F')).collect(),
        };
        assert!(
            commands.len() == 1 || keys.is_empty() || keys.len() == commands.len(),
            "{row:?}"
        );
        for (nth, key) in keys.iter().enumerate() {
            let which = match key.strip_prefix("Shift-") {
                Some(key) => format!("{key}s"),
                None => key.to_string(),
            };
            let command = Keys::new();
            let command = command.command(Which::named(&which).unwrap());
            let theirs = match commands.len() {
                1 => &commands[0],
                _ => &commands[nth],
            };
            assert_eq!(command.split(' ').next().unwrap(), theirs, "{key}");
            keyed += 1;
        }
    }
    // Each key that has a command, alone or with Shift.
    let ours = keys::TABLE.iter().flat_map(|row| [row.alone, row.shifted]);
    assert_eq!(keyed, ours.filter(|command| !command.is_empty()).count());
    let ours: BTreeSet<_> = names().iter().map(|n| n.to_string()).collect();
    assert_eq!(named, ours);
}

/// What it shows as a line that somebody types does something. `n` stands for a
/// number.
#[test]
fn the_guides_examples_do_something() {
    let mut read_well = 0;
    for from in [
        "### Moving, sizing and hiding windows (first)",
        "### dm's command line (first)",
    ] {
        for line in codes(section(GUIDE, from, "\n### ")) {
            let Some((name, rest)) = line.split_once(' ') else {
                continue;
            };
            if names().contains(name) && rest != "n" {
                assert!(!matches!(done(&line), Does::Nothing), "{line}");
                read_well += 1;
            }
        }
    }
    assert!(read_well >= 8, "{read_well}");
}

/// How a search goes on, as both documents say it.
#[test]
fn a_search_goes_on_as_the_documents_say() {
    let guide = section(GUIDE, "\n### Search", "\n### ");
    let record = section(RECORD, "\n8. ", "\n9. ");
    for text in [guide, record] {
        let codes = codes(text);
        for (code, direction) in [("//", Direction::Forward), ("\\\\", Direction::Backward)] {
            assert!(codes.iter().any(|c| c == code), "{code}: {codes:?}");
            assert!(matches!(done(code), Does::Search(d, None) if d == direction));
        }
        // One sign alone is no search.
        assert!(!codes.iter().any(|c| c == "/" || c == "\\"), "{codes:?}");
    }
}

/// Its table of keys says of each whether it does something.
#[test]
fn the_guide_has_the_same_keys() {
    let rows = rows(section(GUIDE, "### The function keys (first)", "\n### "));
    assert_eq!(rows.len(), 12);
    for (row, name) in rows.iter().zip(1..) {
        assert_eq!(row[0], format!("**F{name}**"));
        let Some(ours) = keys::TABLE.iter().find(|k| k.name == format!("F{name}")) else {
            assert_eq!((name, row[1].as_str()), (12, "**Attention**"));
            continue;
        };
        assert_eq!(ours.shifted.is_empty(), row[4] == "Free", "F{name}");
        assert!(!ours.alone.is_empty() && !row[2].is_empty());
    }
}

/// Rules 7 and 8 of the record: each key with its two commands, and the names of
/// all commands.
#[test]
fn the_record_has_the_same_keys_and_commands() {
    let rows = rows(section(RECORD, "\n7. ", "\n8. "));
    assert_eq!(rows.len(), 11);
    for (row, ours) in rows.iter().zip(&keys::TABLE) {
        assert_eq!(row[0], ours.name);
        let command = |cell: &str| codes(cell).into_iter().next().unwrap_or_default();
        let theirs = (command(&row[1]), command(&row[2]));
        assert_eq!(theirs, (ours.alone.to_string(), ours.shifted.to_string()));
    }
    let free = keys::TABLE.iter().skip(rows.len());
    assert!(free.clone().count() > 0);
    assert!(
        free.into_iter()
            .all(|k| k.alone.is_empty() && k.shifted.is_empty())
    );
    let list = section(
        RECORD,
        "*Owner: short, as on Apollo.* They are ",
        " are ours.",
    );
    let list: BTreeSet<_> = codes(list).into_iter().collect();
    assert_eq!(list, names().iter().map(|n| n.to_string()).collect());
}

// dm's line.

fn press(line: &mut Line, usage: u32, modifiers: u8, text: &str) -> Leads {
    let key = Key::new(usage, Pressed::Down, modifiers, text).unwrap();
    line.key(&key, &mut Copied::new()).unwrap()
}

fn typed(line: &mut Line, text: &str) {
    for letter in text.chars() {
        let mut octets = [0; 4];
        assert_eq!(
            press(line, 0x7_0004, 0, letter.encode_utf8(&mut octets)),
            Leads::On
        );
    }
}

const ENTER: u32 = 0x7_0028;
const ESCAPE: u32 = 0x7_0029;
const TAB: u32 = 0x7_002b;
const UP: u32 = 0x7_0052;

fn text(line: &Line) -> &str {
    line.pad().input().unwrap().edit().text()
}

#[test]
fn a_line_is_entered_brought_back_and_left() {
    let mut line = Line::new(40).unwrap();
    typed(&mut line, "wp -b");
    assert_eq!(press(&mut line, ENTER, 0, ""), Leads::ToWork);
    assert_eq!(line.take().as_deref(), Some("wp -b"));
    assert!(line.take().is_none());
    assert_eq!(press(&mut line, UP, 0, ""), Leads::On);
    assert_eq!(text(&line), "wp -b");
    assert_eq!(press(&mut line, ESCAPE, 0, ""), Leads::Away);
    line.leave();
    assert_eq!(text(&line), "");
    // Alt-Up doesn't go to a transcript that nobody sees, and a letter with
    // Control is no letter.
    typed(&mut line, "x");
    press(&mut line, UP, taste::ALT, "");
    press(&mut line, 0x7_0006, taste::CONTROL, "c");
    typed(&mut line, "y");
    assert_eq!(text(&line), "xy");
}

/// What somebody copied is still there when they leave the line.
#[test]
fn leaving_the_line_copies_nothing() {
    let mut line = Line::new(40).unwrap();
    let mut copied = Copied::new();
    typed(&mut line, "one");
    let home = Key::new(0x7_0004, Pressed::Down, taste::CONTROL, "").unwrap();
    line.key(&home, &mut copied).unwrap();
    line.act(Action::Copy, &mut copied).unwrap();
    assert_eq!(copied.text(), "one");
    line.leave();
    assert_eq!(copied.text(), "one");
}

#[test]
fn tab_completes_a_command_and_shows_choices() {
    let mut line = Line::new(40).unwrap();
    typed(&mut line, "wfu");
    press(&mut line, TAB, 0, "");
    assert_eq!(text(&line), "wfull ");
    line.leave();
    typed(&mut line, "x");
    press(&mut line, TAB, 0, "");
    assert_eq!((text(&line), line.said()), ("x", "xc  xd  xp"));
}

#[test]
fn what_dm_says_is_cut_only_with_a_mark() {
    let said = "The first line has more words than fit in a row";
    let all = said_in_rows(said, 10, 9);
    let whole: String = all.iter().map(|row| row.as_str()).collect();
    assert_eq!(whole, said);
    assert!(all.iter().all(|row| row.chars().count() <= 10));
    let cut = said_in_rows(said, 10, 2);
    assert_eq!(cut.len(), 2);
    assert!(cut[1].ends_with('…') && cut[1].chars().count() <= 10);
    assert!(matches!(&said_in_rows("", 10, 2)[..], [row] if row.is_empty()));
}
