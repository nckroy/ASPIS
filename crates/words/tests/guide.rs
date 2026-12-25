// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the guide says of the commands, `docs/guide/using-aspis.md`, is true of
//! this crate: each line that it shows is read, each table is as the screen has
//! it, and each message is ours, to the letter. **The rows in it are made up,
//! and no command's work.**
//!
//! Exceptions: the lines of dm, whose table is dm's own (only the names of its
//! commands are compared), and a table's line with `...`, which stands for rows
//! that are left out.

mod common;

use std::collections::BTreeSet;

use aspis_words::{
    check::{Asked, Wants, check},
    ending::{Failure, Severity, Why, Work, fault},
    fault::Fault,
    filter::columns,
    help::{ERRORS, usage},
    letters::KEPT,
    limits,
    parse::parse,
    pipe::{End, Field, Record},
    screen::{Around, Line, Screen},
    shell::SHELL,
    table::{Column, Command, Holds, Place, Shown},
    taste,
    when::Moment,
    written::decoded,
};
use common::node::{moment, now, text};
use idl_rt::error::Outcome;

const GUIDE: &str = include_str!("../../../docs/guide/using-aspis.md");

/// The guide from one heading up to the next one that begins with `until`.
fn section(from: &str, until: &str) -> &'static str {
    let (_, after) = GUIDE.split_once(&format!("\n{from}")).expect(from);
    after
        .split_once(&format!("\n{until}"))
        .map_or(after, |(part, _)| part)
}

fn commands() -> &'static str {
    section("## 3. Commands", "## ")
}

/// The blocks between fences, without the blanks before a block in a list.
fn blocks(part: &str) -> Vec<Vec<String>> {
    let mut blocks = Vec::new();
    let mut open: Option<(usize, Vec<String>)> = None;
    for line in part.lines() {
        if line.trim_start().starts_with("```") {
            match open.take() {
                Some((_, block)) => blocks.push(block),
                None => open = Some((line.len() - line.trim_start().len(), Vec::new())),
            }
        } else if let Some((indent, block)) = &mut open {
            block.push(line.get(*indent..).unwrap_or("").to_string());
        }
    }
    assert!(open.is_none());
    blocks
}

/// All that stands between two backticks in the text outside of the blocks, as
/// it is without a table's `\|`.
fn codes(part: &str) -> Vec<String> {
    let text: Vec<&str> = part.split("```").step_by(2).collect();
    let lines = text.iter().flat_map(|text| text.lines());
    let codes = lines.flat_map(|line| line.split('`').skip(1).step_by(2));
    codes.map(|code| code.replace("\\|", "|")).collect()
}

fn read(line: &str) -> Result<Vec<Asked>, Fault> {
    check(&parse(line)?, &SHELL)
}

fn texts(lines: &[Line]) -> Vec<String> {
    lines.iter().map(text).collect()
}

fn command(name: &str) -> &'static Command {
    let mut commands = SHELL.commands.iter();
    commands.find(|c| c.name == name).expect(name)
}

/// The cells of a table's line. Two columns have [`taste::GAP`] blanks between
/// them at least, and a cell with so many in it stands in quotes.
fn cells(line: &str) -> Vec<String> {
    let gap = " ".repeat(taste::GAP);
    let mut cells = Vec::new();
    let mut rest = line;
    while !rest.is_empty() {
        let (quoted, cell, after) = match rest.strip_prefix('"') {
            Some(inside) => {
                let (cell, after) = inside.split_once('"').expect(line);
                (true, cell, after)
            }
            None => {
                let end = rest.find(&gap).unwrap_or(rest.len());
                (false, &rest[..end], &rest[end..])
            }
        };
        cells.push(if quoted {
            String::from_utf8(decoded(cell).unwrap()).unwrap()
        } else {
            cell.to_string()
        });
        rest = after.trim_start();
    }
    cells
}

/// What a row has, from what the guide shows of it.
fn field(column: &Column, cell: &'static str) -> Field<'static> {
    match column.holds {
        _ if cell == taste::LACKS && column.may_lack => Field::Lacks,
        Holds::Time => Field::Time(moment(&format!("{}T{cell}Z", now().date))),
        Holds::Number => Field::Number(cell.parse().unwrap()),
        Holds::Word => Field::Word(cell),
        _ => Field::Octets(cell.as_bytes()),
    }
}

/// The guide's table must be what the screen makes of the same rows.
fn is_as_on_the_screen(line: &str, asked: &[Asked], shown: &[String]) {
    let first = &asked[0];
    let alone = asked.len() == 1;
    let around = Around {
        now: Some(now()),
        directory: b"",
    };
    let (columns, mut screen) = if alone {
        let screen = Screen::table(first, around).unwrap();
        (first.columns.clone(), screen)
    } else {
        let columns = columns(asked).unwrap();
        (columns.clone(), Screen::lines(columns, around))
    };

    // The header and the total aren't rows.
    let rows = first.command.prints.iter();
    let mut rows = rows.filter(|rows| rows.with.is_none_or(|option| first.has(option)));
    let counts = rows.next().and_then(|rows| rows.counts);
    let from = usize::from(alone && !first.has("nhd"));
    let to = shown.len() - usize::from(alone && counts.is_some());
    let is_whole = !shown.iter().any(|line| line == "...");

    let mut made = Vec::new();
    for row in shown[from..to].iter().filter(|line| *line != "...") {
        let cells = cells(row);
        assert_eq!(cells.len(), columns.len(), "{line}: {row}");
        let of = |column: &'static Column| {
            let n = columns.iter().position(|c| c.name == column.name).unwrap();
            field(column, cells[n].clone().leak())
        };
        made.extend(screen.row(&Record::row(&columns, of).unwrap()).unwrap());
    }
    made.extend(screen.end(End::Complete).unwrap());

    let mut made = texts(&made);
    let mut shown: Vec<String> = shown
        .iter()
        .filter(|line| *line != "...")
        .cloned()
        .collect();
    if !is_whole && let Some((_, several)) = counts {
        // The number counts the rows that are left out too.
        assert!(made.pop().unwrap().ends_with(several));
        assert!(shown.pop().unwrap().ends_with(several), "{line}");
    }
    assert_eq!(shown, made, "{line}");
}

/// A call that had no answer, or that was refused.
fn failed(outcome: Outcome, name: &str) -> Why {
    let mut errors = ERRORS.iter();
    let key = errors.find(|error| error.name == name).unwrap().key;
    Why::Failed(Failure { outcome, key })
}

/// What the pad says of a command that ended as in the guide.
fn message(line: &str) -> Vec<String> {
    let lost = failed(Outcome::Indeterminate, "deadline_passed");
    let report = match line {
        "shut" => Work::new(command("shut"), &[]).ends(failed(Outcome::Refused, "bind_refused")),
        "crd lab/x" => {
            let mut work = Work::new(command("crd"), &[b"lab/x"]);
            work.sends();
            work.ends(lost)
        }
        "crd lab/a lab/b lab/c" => {
            let mut work = Work::new(command("crd"), &[b"lab/a", b"lab/b", b"lab/c"]);
            work.sends();
            work.did();
            work.sends();
            work.ends(lost)
        }
        other => panic!("no message is known for {other}"),
    };
    texts(&report.lines.unwrap())
}

/// Each line after `$ `, and what stands below it.
#[test]
fn every_line_after_a_dollar_gives_what_the_guide_shows() {
    let (mut lines, mut tables, mut messages, mut faults) = (0, 0, 0, 0);
    for block in blocks(commands()) {
        let mut rest = block.as_slice();
        while let Some((line, after)) = rest.split_first() {
            let Some(line) = line.strip_prefix("$ ") else {
                // A form or a recipe.
                assert_eq!(rest.len(), block.len(), "{line}");
                break;
            };
            let end = after.iter().position(|line| line.starts_with("$ "));
            let (shown, next) = after.split_at(end.unwrap_or(after.len()));
            rest = next;
            lines += 1;

            let asked = match read(line) {
                Ok(asked) => asked,
                Err(no) => {
                    assert_eq!(shown, texts(&fault("shell", &no).unwrap()), "{line}");
                    faults += 1;
                    continue;
                }
            };
            let last = asked.last().unwrap();
            if shown.is_empty() {
                continue;
            }
            if shown[0].starts_with('?') {
                assert_eq!(shown, message(line), "{line}");
                messages += 1;
            } else if last.wants == Wants::Usage {
                assert_eq!(shown, texts(&usage(last.command).unwrap()), "{line}");
            } else if !asked[0].command.prints.is_empty() {
                is_as_on_the_screen(line, &asked, shown);
                tables += 1;
            } else if last.command.name == "date" {
                // As the shell is to show it. No code of this crate makes it.
                let shown = shown[0].strip_suffix(" UTC").unwrap();
                let shown = format!("{}Z", shown.replace(' ', "T"));
                assert!(Moment::read(shown.as_bytes()).is_some(), "{line}");
            } else {
                // These show a path or a question. The shell makes both.
                assert!(["dlt", "shut", "wd"].contains(&last.command.name), "{line}");
                assert_eq!(shown.len(), 1, "{line}");
            }
        }
    }
    assert!(lines >= 30, "{lines}");
    assert!(tables >= 12, "{tables}");
    assert_eq!((messages, faults), (3, 2));
}

/// The recipes, and the lines within the text.
#[test]
fn every_other_line_is_read() {
    let mut recipes = 0;
    for line in blocks(section("### Recipes", "### ")).iter().flatten() {
        read(line).unwrap_or_else(|no| panic!("{line}: {no}"));
        recipes += 1;
    }
    assert!(recipes >= 12, "{recipes}");

    // Forms, and no lines: with words in the place of a date, and without a text.
    const FORMS: [&str; 2] = ["calendar date time", "fpat -c"];
    // The guide says that it is an error.
    const WRONG: [&str; 1] = ["pst -s | crd x"];
    let mut lines = 0;
    let mut wrong = 0;
    // Behind this heading other systems' commands stand beside ours.
    let (ours, _) = commands().split_once("\n### If you know Unix").unwrap();
    for code in codes(ours) {
        let Some((name, _)) = code.split_once(' ') else {
            continue;
        };
        let Some(command) = SHELL.commands.iter().find(|c| c.name == name) else {
            continue;
        };
        if code.contains("...") || code.contains(" [") || FORMS.contains(&code.as_str()) {
            continue;
        }
        let line = match command.place {
            Place::First => code.clone(),
            Place::Behind => format!("logs | {code}"),
        };
        let is_read = read(&line);
        if WRONG.contains(&code.as_str()) {
            assert!(is_read.is_err(), "{code}");
            wrong += 1;
        } else if let Err(no) = is_read {
            panic!("{code}: {no}");
        }
        lines += 1;
    }
    assert!(lines >= 20, "{lines}");
    assert_eq!(wrong, WRONG.len());
}

/// The first cell of each row of the tables in a part, and the others.
fn table_rows(part: &str) -> Vec<Vec<String>> {
    let rows = part.lines().filter(|line| line.starts_with("| "));
    let cells = rows.map(|row| {
        let row = row.replace("\\|", "\u{1}");
        let cells = row.trim_matches('|').split('|');
        cells
            .map(|cell| cell.trim().replace('\u{1}', "|"))
            .collect()
    });
    cells.collect()
}

#[test]
fn every_command_with_its_options_and_columns_is_there() {
    let headings: Vec<&str> = commands()
        .lines()
        .filter(|line| line.starts_with("#### "))
        .collect();
    let mut named = BTreeSet::new();
    for heading in &headings {
        let part = section(heading, "##");
        let part = part.split("\n### ").next().unwrap();
        // The names before the colon.
        let names = codes(heading.split(':').next().unwrap());
        for name in names {
            for option in command(&name).options {
                assert!(
                    part.contains(&format!("`-{}", option.name)),
                    "{name} -{}",
                    option.name
                );
            }
            assert!(named.insert(name));
        }
    }
    assert!(SHELL.commands.iter().all(|c| named.contains(c.name)));
    assert_eq!(named.len(), SHELL.commands.len());

    let part = section("### Columns and `-col`", "### ");
    let rows = table_rows(part);
    let mut tables = 0;
    for command in SHELL.commands {
        for rows_of in command.prints {
            let title = match rows_of.with {
                Some(option) => format!("`{} -{option}`", command.name),
                None => format!("`{}`", command.name),
            };
            let row = rows.iter().find(|row| row[0] == title).expect(&title);
            for (cell, shown) in [(&row[1], Shown::Always), (&row[2], Shown::WithAll)] {
                let columns = rows_of.columns.iter().filter(|c| c.shown == shown);
                let columns: Vec<&str> = columns.map(|c| c.name).collect();
                let said: Vec<String> = codes(cell);
                let said: Vec<&str> = said.iter().map(String::as_str).collect();
                if columns.is_empty() {
                    assert_eq!(said, ["-a"], "{title}");
                } else {
                    assert_eq!(said, columns, "{title}");
                }
            }
            for column in rows_of.columns.iter().filter(|c| c.shown == Shown::Asked) {
                assert!(part.contains(&format!("`{}`, which shows with", column.name)));
            }
            tables += 1;
        }
    }
    assert_eq!(rows.len(), tables + 1);
}

/// dm's commands, of which the shell has the names alone, and what Unix's
/// commands are here.
#[test]
fn the_names_of_others_are_those_of_the_table() {
    let rows = table_rows(section("### dm's command line", "### "));
    let theirs: BTreeSet<String> = rows
        .iter()
        .flat_map(|row| codes(&row[0]))
        .map(|code| code.split(' ').next().unwrap().to_string())
        .collect();
    let known = SHELL.elsewhere.iter().chain(&["lo"]);
    assert_eq!(theirs, known.map(|name| name.to_string()).collect());

    let mut ours = 0;
    for row in table_rows(section("### If you know Unix", "### ")) {
        if row[2].contains("(later)") {
            continue;
        }
        for code in codes(&row[1]) {
            let name = code.split(' ').next().unwrap();
            assert!(name == "-col" || command(name).name == name);
            ours += 1;
        }
    }
    assert!(ours >= 20, "{ours}");
}

/// A number as the guide writes it.
fn thousands(n: usize) -> String {
    match n {
        1000.. => format!("{},{:03}", thousands(n / 1000), n % 1000),
        _ => n.to_string(),
    }
}

#[test]
fn bounds_kept_characters_and_endings_are_ours() {
    const { assert!(limits::SORTED == 1 << 20) }
    let has = |text: String| assert!(commands().contains(&text), "{text}");
    has(format!(
        "at most {} characters, {} words and {} commands",
        thousands(limits::LINE),
        limits::WORDS,
        limits::COMMANDS
    ));
    has(format!("at most {} octets", thousands(limits::ROW)));
    has(format!("wider than {} columns", taste::WIDEST));
    has(format!("the choices, {} at most", limits::CHOICES));
    has(format!("from 1 to {}", thousands(limits::AGAIN as usize)));
    has(format!("**{} if you leave it out,**", taste::LAST));
    has(format!("At most {} |", thousands(limits::LAST as usize)));
    has(format!(
        "at most 1 MiB and {} lines",
        thousands(limits::SORTED_LINES)
    ));

    let rows = table_rows(section("### What is refused today", "### "));
    let kept: String = rows.iter().map(|row| row[0].as_str()).collect();
    for (signs, _) in KEPT {
        for sign in signs.chars().filter(|sign| *sign != '`') {
            assert!(kept.contains(sign), "{sign}");
        }
    }
    assert!(kept.contains("the backtick") && kept.contains("`...` in a path"));

    let endings = section("### How a command ends", "### ");
    for severity in [
        Severity::Ok,
        Severity::True,
        Severity::False,
        Severity::Warning,
        Severity::Error,
        Severity::OutputInvalid,
        Severity::Unknown,
        Severity::InternalFatal,
    ] {
        let word = format!("`{}`", severity.word());
        assert!(endings.contains(&word), "{word}");
    }
}
