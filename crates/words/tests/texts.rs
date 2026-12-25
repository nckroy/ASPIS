// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How the build finds the help's texts: a name that leads nowhere, or to
//! nothing, stops it (K9, K10), and it gives the same each time. The build
//! script's own part is taken as it is, and nothing in the tree is broken for
//! this.

mod common;

use std::{path::Path, slice::from_ref};

use aspis_words::{
    help::{CALLS, ERRORS, ITEMS},
    letters::is_seen,
    shell::SHELL,
    // The build script's part looks for these here.
    table,
    table::{Call, Column, Command, Holds, Means, Rows, Shown, Table},
};
use common::dm::{COMMAND, DM};

#[path = "../build/texts.rs"]
#[allow(dead_code)]
mod texts;

fn interfaces() -> texts::Interfaces {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../interfaces");
    texts::Interfaces::new(Path::new(root))
}

/// What the build says of a table with one command.
fn build(command: Command, says: &'static [(&str, &str)]) -> Result<texts::Texts, String> {
    let commands: &'static [Command] = Box::leak(Box::new([command]));
    let table = Table {
        commands,
        says,
        ..DM
    };
    texts::texts(&table, &mut interfaces())
}

fn with_item(name: &'static str) -> Result<texts::Texts, String> {
    let column = Column {
        name: "kind",
        shown: Shown::Always,
        may_lack: false,
        holds: Holds::Word,
        means: Means::Item(name),
    };
    let rows = Rows {
        with: None,
        columns: from_ref(Box::leak(Box::new(column))),
        counts: None,
    };
    let command = Command {
        prints: from_ref(Box::leak(Box::new(rows))),
        ..COMMAND
    };
    build(command, &[])
}

fn with_call(
    interface: &'static str,
    methods: &'static [&'static str],
) -> Result<texts::Texts, String> {
    let call = Call {
        interface,
        methods,
        through: None,
        is_there: true,
    };
    let command = Command {
        calls: from_ref(Box::leak(Box::new(call))),
        ..COMMAND
    };
    build(command, &[])
}

#[test]
fn a_wrong_name_stops_the_build() {
    let kind = with_item("aspis.collection/1.member_kind").unwrap();
    assert_eq!(
        kind.items["aspis.collection/1.member_kind"],
        "What a member is."
    );
    for (name, no) in [
        ("aspis.collection/1.member_kinds", "leads nowhere"),
        ("aspis.collection/1.row.sort", "leads nowhere"),
        // It is there, and nobody has written what it is.
        ("aspis.collection/1.row.kind", "has no comment"),
        ("aspis.collection/1", "is no item of an interface"),
        ("member_kind", "is no item of an interface"),
        ("aspis.collection/2.member_kind", "aspis.collection/2: "),
        ("aspis.collections/1.member_kind", "aspis.collections/1: "),
    ] {
        let said = with_item(name).unwrap_err();
        assert!(
            said.contains(no) && said.contains(name.split('.').next().unwrap()),
            "{said}"
        );
    }

    assert!(with_call("aspis.directory/1", &["walk"]).is_ok());
    let said = with_call("aspis.directory/1", &["walk", "run"]).unwrap_err();
    assert_eq!(said, "aspis.directory/1 has no method run");
    assert!(with_call("aspis.nothing/1", &[]).is_err());

    let says = |says| build(COMMAND, says).map(|_| ());
    assert_eq!(
        says(&[("aspis.directory/1.not_empty", "It is full.")]),
        Ok(())
    );
    for (own, no) in [
        (&[("aspis.directory/1.empty", "No.")][..], "is no error"),
        // It is there, and no error.
        (&[("aspis.directory/1.walk", "No.")], "is no error"),
        (
            &[
                ("aspis.rpc/1.internal", "A."),
                ("aspis.rpc/1.internal", "B."),
            ],
            "has two sentences",
        ),
    ] {
        assert!(says(own).unwrap_err().ends_with(no));
    }
}

/// An own sentence goes before the comment, and an error without one has the
/// comment's first paragraph alone.
#[test]
fn whose_words_an_error_has() {
    let of = |name: &str| ERRORS.iter().find(|error| error.name == name).unwrap();
    assert_eq!(
        of("no_such_entry").says,
        "One of the path's names isn't there."
    );
    assert_eq!(of("not_empty").says, "The directory still has entries.");
    assert_eq!(of("not_empty").interface, "aspis.directory/1");
}

#[test]
fn the_same_files_give_the_same_texts() {
    let all = |interfaces: &mut texts::Interfaces| texts::texts(&SHELL, interfaces).unwrap();
    let (mut one, mut two) = (interfaces(), interfaces());
    // Another order of reading.
    two.get("aspis.root/1").unwrap();
    let (first, second) = (all(&mut one), all(&mut two));
    let code = texts::rust(&first);
    assert_eq!(code, texts::rust(&second));
    assert_eq!(first, second);
    assert_eq!(one.files, two.files);
    // Nothing in them says where they were built.
    assert!(!code.contains(env!("CARGO_MANIFEST_DIR")) && !code.contains(".idl"));

    // It is data and no code, so the coverage report of the fuzz targets has
    // nothing to count in it (`WITHOUT_CODE` in `fuzz/gate`).
    for line in code.lines() {
        let is_data = ["///", "pub static ", "    ", "];"];
        assert!(
            is_data.iter().any(|begin| line.starts_with(begin)),
            "{line}"
        );
        let row = line.strip_prefix("    ").map(str::trim_start);
        let is_row =
            |row: &str| row.starts_with(['(', '"', '}', ')']) || row.starts_with("Error {");
        assert!(row.is_none_or(is_row), "{line}");
    }

    // What the crate has is that, and can be searched.
    assert!(ITEMS.is_sorted() && CALLS.is_sorted());
    assert_eq!(ITEMS.len(), first.items.len());
    assert_eq!(ERRORS.len(), first.errors.len());
    assert!(ERRORS.is_sorted_by(|a, b| a.key < b.key));
    for (has, made) in ERRORS.iter().zip(&first.errors) {
        assert_eq!((has.name, has.says), (&made.name[..], &made.says[..]));
        assert_eq!((has.key.interface, has.key.code), (made.id, made.code));
    }
}

/// Texts of more than one sentence are fine, and those of a programmer aren't.
#[test]
fn every_text_can_be_shown() {
    let errors = ERRORS.iter().map(|error| error.says);
    for text in ITEMS.iter().map(|(_, text)| *text).chain(errors) {
        assert!(text.chars().all(is_seen) && !text.contains("  "), "{text}");
        assert!(text.ends_with('.') && text.len() < 160, "{text}");
        assert!(!text.contains(['`', '_']), "{text}");
    }
}

/// Interfaces that others build. **Once one is there, its rows have to name it:**
/// `is_there` in its call, and `Means::Item` for its columns.
#[test]
fn what_isnt_there_yet() {
    let mut interfaces = interfaces();
    for command in SHELL.commands {
        for call in command.calls {
            let is_there = interfaces.get(call.interface).is_ok();
            assert_eq!(is_there, call.is_there, "{command:?}: {}", call.interface);
        }
        for column in command.prints.iter().flat_map(|rows| rows.columns) {
            if let Means::Until(interface, _) = column.means {
                assert!(
                    interfaces.get(interface).is_err(),
                    "{command:?}: {interface}"
                );
            }
        }
    }
}
