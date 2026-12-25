// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What has to hold for any line that is typed, wherever its cursor is. The fuzz
//! target `words-line` holds it too.

use aspis_words::{
    check::{Asked, check},
    complete::{Choice, Put, Under, put},
    fault::{Fault, What},
    letters::is_seen,
    parse::{parse, parse_cut},
    table::Table,
};

pub fn read(line: &str, table: &'static Table) -> Result<Vec<Asked>, Fault> {
    check(&parse(line)?, table)
}

/// The line with something else at the fault's place.
pub fn mended(line: &str, fault: &Fault, with: &str) -> String {
    let (before, after) = (&line[..fault.at.start], &line[fault.at.end..]);
    format!("{before}{with}{after}")
}

/// What has to hold for any line and any table.
pub fn hold(line: &str, table: &'static Table) -> Result<Vec<Asked>, Fault> {
    let read = read(line, table);
    let fault = match read {
        Ok(all) => {
            for asked in &all {
                let names: Vec<&str> = asked.command.all_options().map(|o| o.name).collect();
                let place = |given: &str| names.iter().position(|name| *name == given).unwrap();
                let order: Vec<usize> =
                    asked.options.iter().map(|g| place(g.option.name)).collect();
                assert!(order.windows(2).all(|two| two[0] < two[1]), "{line}");
                assert_eq!(
                    asked.columns.is_empty(),
                    asked.command.prints.is_empty(),
                    "{line}"
                );
                assert!(!asked.command.changes || all.len() == 1, "{line}");
            }
            return Ok(all);
        }
        Err(fault) => fault,
    };
    assert!(line.get(fault.at.clone()).is_some(), "{line:?} {fault:?}");
    let told = fault.to_string();
    // Nothing of what was typed gets into a message as it is.
    assert!(told.chars().all(is_seen), "{told:?}");
    assert!(
        told.chars().count() < 400 && told.ends_with(['.', '…', ']'])
            || told.contains("Its form: "),
        "{told:?}"
    );
    Err(fault)
}

/// The text between two others, if both are there.
fn between<'a>(text: &'a str, before: &str, after: &str) -> Option<&'a str> {
    let (_, rest) = text.split_once(before)?;
    rest.rsplit_once(after).map(|(it, _)| it)
}

/// The line as a person makes it who does what the message says, if the message
/// says what to write. **It is read from the message's words alone,** and from
/// where the fault is.
pub fn followed(line: &str, fault: &Fault) -> Option<String> {
    let told = fault.to_string();
    let at = |with: &str| Some(mended(line, fault, with));
    let typed = &line[fault.at.clone()];
    if told.ends_with("put an @ before it.") {
        return at(&format!("@{typed}"));
    }
    if told.ends_with("a blank instead.") {
        return at(if told.contains("@ and") { "@ " } else { " " });
    }
    if let Some(with) = between(&told, "Write ", " instead.") {
        return at(with);
    }
    if told.ends_with("Write @^ for one.") {
        return at("@^");
    }
    if let Some(with) = between(&told, "write ", " for it and the @ before it.") {
        return at(with);
    }
    // Where the word begins and ends that the fault is in.
    let from = |sign: char| line[..fault.at.start].rfind(sign);
    if let Some(with) = between(&told, "write ", " for the word.") {
        let end = fault.at.end + line[fault.at.end..].find('\'')?;
        return Some(format!(
            "{}{with}{}",
            &line[..from('\'')?],
            &line[end + 1..]
        ));
    }
    if let Some(with) = between(&told, "with ", " for it, and an @ before each @, \" and ^.") {
        let start = from('\'')?;
        let end = line[start + 1..].find('\'')? + start + 1;
        let signs = |text: &str| -> String {
            let sign = |c: char| {
                if "@\"^".contains(c) {
                    format!("@{c}")
                } else {
                    c.into()
                }
            };
            text.chars().map(sign).collect()
        };
        let left = signs(&line[start + 1..fault.at.start]);
        let right = signs(&line[fault.at.end..end]);
        return Some(format!(
            "{}\"{left}{with}{right}\"{}",
            &line[..start],
            &line[end + 1..]
        ));
    }
    if let Some(with) = between(&told, "To look for just this text, write ", ".") {
        // The fault is a sign in the word, or the whole word.
        let blanks = [' ', '\t', '|'];
        if matches!(fault.what, What::Kept(_)) {
            let start = line[..fault.at.start].rfind(blanks)? + 1;
            let rest = &line[fault.at.end..];
            let end = fault.at.end + rest.find(blanks).unwrap_or(rest.len());
            return Some(format!("{}{with}{}", &line[..start], &line[end..]));
        }
        return at(with);
    }
    match fault.what {
        What::NoOption { .. } | What::NoNumber(..) => at(between(&told, ", write ", ".")?),
        What::Unseen(c) if !matches!(c, '\0' | char::REPLACEMENT_CHARACTER) => {
            at(between(&told, "write ", ".")?)
        }
        _ => None,
    }
}

/// Whoever writes what a message says has another fault then, or none.
pub fn check_help(line: &str, fault: &Fault, table: &'static Table) -> bool {
    let Some(mended) = followed(line, fault) else {
        return false;
    };
    if let Err(next) = read(&mended, table) {
        assert!(
            next.at.start > fault.at.start || next.what != fault.what,
            "{line:?} {fault} {mended:?}"
        );
    }
    true
}

/// The line after a change, with its cursor.
pub fn changed(line: &str, put: &Put) -> Option<String> {
    let change = put.change.as_ref()?;
    let (before, after) = (&line[..change.at.start], &line[change.at.end..]);
    let (left, right) = change.text.split_at(change.cursor);
    Some(format!("{before}{left}¦{right}{after}"))
}

/// The range is a word and touches the cursor, and what is before it stays as it
/// was read.
pub fn check_place(line: &str, cursor: usize, under: &Under) {
    let at = under.at.clone();
    assert!(
        at.start <= cursor && cursor <= at.end && at.end <= cursor + 1,
        "{line:?} {cursor}"
    );
    let before = line[..at.start].chars().next_back();
    let after = line[at.end..].chars().next();
    assert!(
        before.is_none_or(|c| " \t|".contains(c)),
        "{line:?} {cursor}"
    );
    assert!(
        after.is_none_or(|c| " \t|".contains(c)),
        "{line:?} {cursor}"
    );
    let words = |to: usize| {
        let line = parse_cut(&line[..to]).unwrap().line;
        let words = line.commands.into_iter().flat_map(|command| command.words);
        words
            .filter(|word| word.at.end < at.start)
            .collect::<Vec<_>>()
    };
    assert_eq!(words(cursor), words(at.start), "{line:?} {cursor}");
}

/// One name alone: the word at its place says it then.
pub fn check_choice(line: &str, under: &Under, name: &[u8]) -> bool {
    let choice = Choice {
        name,
        is_directory: false,
    };
    let put = put(line, under, &[choice]).unwrap();
    let Some(change) = &put.change else {
        assert!(!name.starts_with(under.begins()));
        return false;
    };
    let now = changed(line, &put).unwrap().replace('¦', "");
    let cut = parse_cut(&now[..change.at.start + change.text.trim_end().len()]).unwrap();
    let word = cut.line.commands.last().unwrap().words.last().unwrap();
    assert_eq!(word.text, [under.directory(), name].concat(), "{now:?}");
    assert!(!cut.open, "{now:?}");
    true
}
