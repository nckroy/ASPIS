// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cargo xtask idl [--write]`: `idlc check` over every IDL file under the
//! interface roots (ADR 0067, rules 7 and 9). It checks each file at its
//! version, its lock (each published minor's hash, and the step from each
//! minor to the next), and that every generated grammar and vector file is
//! what idlc generates now. `--write` regenerates them, and creates a lock
//! with no entries for a file that has none.
//!
//! It also checks that `crates/idl-rt/src/rpc/v1.rs`, `aspis.rpc`'s
//! binding, is what `idlc rust --runtime` generates now; `--write`
//! regenerates it. idlc builds idl-rt without that binding, so a stale one
//! never stops the regeneration.
//!
//! The files come from git, tracked or new, so iCloud's conflict copies
//! never reach idlc. A minor is published with `cargo run -p idlc -- lock
//! FILE`, which appends its hash to the lock.
//!
//! It also keeps ADR 0070 and its library, `aspis-object-id`, together
//! (rule 11), on every change, documents included:
//!
//! - **the drift guard:** the class registry (rule 3) and the well-known
//!   table (rule 5), read from the record by their fixed layouts, equal
//!   `class::REGISTRY` and `well_known::TABLE`, row for row;
//! - **the table-name check:** each interface in `interfaces/` written
//!   `reserved(n)` takes a bound or held number, a bound number carries
//!   its name, and a name the table binds takes its number. A spare number
//!   is added to the table first (rule 5). The compiler's fixtures are
//!   exempt;
//! - **the one-to-one check,** in each interface root: every major of a
//!   name has one object ID, and no two names share one (ADR 0014, rule 2).

use std::{collections::BTreeMap, env, fs, process::Command};

use aspis_object_id::{
    Class,
    class::REGISTRY,
    well_known::{self, Authority, TABLE, Use},
};
use idl::ast::{self, AttrArg, IdLit};

use crate::{fail, grammars, root, run_cmd};

/// The committed binding of `aspis.rpc`, and its source.
const RPC_RS: &str = "crates/idl-rt/src/rpc/v1.rs";
const RPC_IDL: &str = "interfaces/aspis/rpc/v1.idl";

pub fn check(write: bool) {
    let files: Vec<String> = grammars::tracked(&grammars::INTERFACE_ROOTS)
        .into_iter()
        .filter(|p| {
            p.rsplit('/').next().is_some_and(|n| {
                n.strip_prefix('v')
                    .and_then(|r| r.strip_suffix(".idl"))
                    .is_some_and(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()))
            })
        })
        .collect();
    if files.is_empty() {
        fail("no IDL files under the interface roots");
    }
    let mut cmd = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.current_dir(root())
        .args(["run", "--locked", "-q", "-p", "idlc", "--", "check"]);
    if write {
        cmd.arg("--write");
    }
    for r in grammars::INTERFACE_ROOTS {
        cmd.args(["--root", r]);
    }
    cmd.args(["--grammars", "grammars"]).args(&files);
    run_cmd(&mut cmd);
    rpc_binding(write);
    let mut problems = adr_0070_tables();
    problems.extend(interface_ids(&files));
    if !problems.is_empty() {
        for p in &problems {
            println!("FAIL {p}");
        }
        fail("ADR 0070's tables, its library and the interfaces' IDs disagree");
    }
    eprintln!(
        "xtask: interfaces, locks, generated grammars, the rpc binding and ADR 0070's tables are current"
    );
}

// ---- ADR 0070's tables against aspis-object-id ---------------------------------

const ADR_0070: &str = "docs/decisions/0070-the-object-id-format.md";

/// The table rows of one rule of ADR 0070: the lines from the rule that
/// starts with `start` up to the one that starts with `end`, which are
/// table rows (`|`, after the rule's 3-space indent), less the header and
/// its separator. Each comes with its line number, from 1.
fn rows<'a>(text: &'a str, start: &str, end: &str) -> Vec<(usize, Vec<&'a str>)> {
    let mut inside = false;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.starts_with(start) {
            inside = true;
        } else if line.starts_with(end) {
            break;
        } else if inside && let Some(row) = line.trim_start().strip_prefix('|') {
            let cells: Vec<&str> = row
                .trim_end()
                .trim_end_matches('|')
                .split('|')
                .map(str::trim)
                .collect();
            out.push((i + 1, cells));
        }
    }
    // The header and the |---| line.
    out.into_iter().skip(2).collect()
}

/// A number in the tables: `0x` and four lowercase hex digits.
fn number(cell: &str) -> Option<u16> {
    let digits = cell.strip_prefix("0x")?;
    (digits.len() == 4
        && digits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    .then(|| u16::from_str_radix(digits, 16).ok())
    .flatten()
}

/// A backticked name, such as `` `aspis.rpc` ``, or `—` for none.
fn name_cell(cell: &str) -> Result<Option<&str>, ()> {
    if cell == "—" {
        return Ok(None);
    }
    cell.strip_prefix('`')
        .and_then(|c| c.strip_suffix('`'))
        .filter(|c| !c.is_empty() && !c.contains('`'))
        .map(Some)
        .ok_or(())
}

/// Rule 3's class table and rule 5's well-known table against the
/// library's constants (ADR 0070, rule 11).
fn adr_0070_tables() -> Vec<String> {
    let text = fs::read_to_string(root().join(ADR_0070))
        .unwrap_or_else(|e| fail(format!("{ADR_0070}: {e}")));
    tables_against_library(&text)
}

/// The drift guard over a text of ADR 0070.
fn tables_against_library(text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let at = |line: usize| format!("{ADR_0070}:{line}");

    // Rule 3: | Class | Name | Range | Source |.
    let mut classes = Vec::new();
    for (line, cells) in rows(text, "3. **The class registry**", "4. **") {
        let parsed = match cells.as_slice() {
            [class, name, range, _source] => number(class)
                .zip(name_cell(name).ok().flatten())
                .filter(|_| matches!(*range, "system" | "platform"))
                .map(|(c, n)| (Class(c), n, *range)),
            _ => None,
        };
        match parsed {
            Some(row) => classes.push(row),
            None => problems.push(format!(
                "{}: a class row is | 0x.... | `name` | system or platform | source |",
                at(line)
            )),
        }
    }
    let library: Vec<(Class, &str, &str)> = REGISTRY
        .iter()
        .map(|&(c, n)| (c, n, if c.is_system() { "system" } else { "platform" }))
        .collect();
    if let Some(d) = difference(&classes, &library) {
        problems.push(format!(
            "{ADR_0070}: rule 3's class table isn't aspis-object-id's class::REGISTRY ({d}); change both"
        ));
    }

    // Rule 5: | Numbers | Authority | Class | Use | Name | Notes |.
    let mut table = Vec::new();
    for (line, cells) in rows(text, "5. **The well-known table.**", "6. **") {
        match well_known_row(&cells) {
            Some(row) => table.push(row),
            None => problems.push(format!(
                "{}: a well-known row is | numbers | reserved, node or — | class or — | use | `name` or — | notes |",
                at(line)
            )),
        }
    }
    let library: Vec<Row<'_>> = TABLE
        .iter()
        .map(|a| (a.first, a.last, a.authority, a.class, a.usage, a.name))
        .collect();
    if let Some(d) = difference(&table, &library) {
        problems.push(format!(
            "{ADR_0070}: rule 5's well-known table isn't aspis-object-id's well_known::TABLE ({d}); change both"
        ));
    }
    problems
}

/// The first row where the record's table and the library's differ, or
/// None when they are equal.
fn difference<T: PartialEq + std::fmt::Debug>(record: &[T], library: &[T]) -> Option<String> {
    let at = record.iter().zip(library).position(|(r, l)| r != l);
    match at {
        Some(i) => Some(format!(
            "row {}: the record has {:?}, the library {:?}",
            i + 1,
            record[i],
            library[i]
        )),
        None if record.len() != library.len() => Some(format!(
            "the record has {} rows, the library {}",
            record.len(),
            library.len()
        )),
        None => None,
    }
}

/// A well-known row's numbers, authority, class, use and bound name, as
/// `well_known::Assignment` holds them.
type Row<'a> = (
    u16,
    u16,
    Option<Authority>,
    Option<Class>,
    Use,
    Option<&'a str>,
);

/// One row of rule 5's table.
fn well_known_row<'a>(cells: &[&'a str]) -> Option<Row<'a>> {
    let [numbers, authority, class, usage, name, _notes] = cells else {
        return None;
    };
    let (first, last) = match numbers.split_once('–') {
        Some((a, b)) => (number(a)?, number(b)?),
        None => (number(numbers)?, number(numbers)?),
    };
    let authority = match *authority {
        "reserved" => Some(Authority::Reserved),
        "node" => Some(Authority::Node),
        "—" => None,
        _ => return None,
    };
    let class = match *class {
        "—" => None,
        c => Some(Class::from_name(c)?),
    };
    let usage = [
        Use::Interface,
        Use::Held,
        Use::Type,
        Use::NodeService,
        Use::NodeObject,
        Use::Spare,
        Use::Unassigned,
        Use::Never,
    ]
    .into_iter()
    .find(|u| u.as_str() == *usage)?;
    let name = name_cell(name).ok()?;
    Some((first, last, authority, class, usage, name))
}

// ---- The interfaces' object IDs -------------------------------------------------

/// The table-name check over `interfaces/`, and the one-to-one check in
/// each interface root (ADR 0070, rule 5; ADR 0014, rule 2). idlc has
/// already checked every file, so each parses.
fn interface_ids(files: &[String]) -> Vec<String> {
    let sources: Vec<(String, Vec<u8>)> = files
        .iter()
        .map(|path| {
            let src = fs::read(root().join(path)).unwrap_or_else(|e| fail(format!("{path}: {e}")));
            (path.clone(), src)
        })
        .collect();
    ids_of(&sources)
}

/// The table-name and one-to-one checks over each file's path and text.
fn ids_of(sources: &[(String, Vec<u8>)]) -> Vec<String> {
    let mut problems = Vec::new();
    // Per root: each name's IDs, and each ID's names.
    let mut by_name: BTreeMap<(&str, String), BTreeMap<[u8; 32], String>> = BTreeMap::new();
    let mut by_id: BTreeMap<(&str, [u8; 32]), BTreeMap<String, String>> = BTreeMap::new();
    for (path, src) in sources {
        let Ok(file) = idl::parse::parse(src, &idl::Limits::default()) else {
            problems.push(format!("{path}: doesn't parse"));
            continue;
        };
        let attrs = &file.interface.attrs;
        let name = match ast::attr(attrs, "id").and_then(|a| a.args.as_deref()) {
            Some([AttrArg::Name(n, _)]) => n.clone(),
            _ => {
                problems.push(format!("{path}: no id(...)"));
                continue;
            }
        };
        let lit = match ast::attr(attrs, "object_id").and_then(|a| a.args.as_deref()) {
            Some([AttrArg::Id(lit, _)]) => lit,
            _ => {
                problems.push(format!("{path}: no object_id(...)"));
                continue;
            }
        };
        let Some(octets) = idl::ids::octets(lit) else {
            problems.push(format!("{path}: object_id(...) has no octets"));
            continue;
        };
        let Some(root_dir) = grammars::INTERFACE_ROOTS
            .iter()
            .copied()
            .find(|r| path.starts_with(&format!("{r}/")))
        else {
            continue;
        };
        if root_dir == "interfaces" {
            problems.extend(table_name(path, &name, lit));
        }
        by_name
            .entry((root_dir, name.clone()))
            .or_default()
            .insert(octets, path.clone());
        by_id
            .entry((root_dir, octets))
            .or_default()
            .insert(name, path.clone());
    }
    for ((_, name), ids) in by_name {
        if ids.len() > 1 {
            let paths: Vec<&str> = ids.values().map(String::as_str).collect();
            problems.push(format!(
                "{name}: its majors have different object IDs ({}); an interface is one object",
                paths.join(", ")
            ));
        }
    }
    for (_, names) in by_id {
        if names.len() > 1 {
            let paths: Vec<&str> = names.values().map(String::as_str).collect();
            problems.push(format!(
                "{}: two interfaces share one object ID",
                paths.join(" and ")
            ));
        }
    }
    problems
}

/// The table-name check for one file in `interfaces/` (ADR 0070, rule 5).
fn table_name(path: &str, name: &str, lit: &IdLit) -> Vec<String> {
    let mut problems = Vec::new();
    let bound = well_known::number_of(name);
    match lit {
        IdLit::Reserved(n) => {
            let Some(n) = n.value.and_then(|v| u16::try_from(v).ok()) else {
                return vec![format!("{path}: reserved(n) isn't below 2^16")];
            };
            let row = well_known::lookup(n);
            match (row.usage, row.name) {
                (Use::Interface, Some(table)) if table == name => {}
                (Use::Interface, Some(table)) => problems.push(format!(
                    "{path}: reserved({n:#06x}) is {table} in ADR 0070's well-known table, not {name}"
                )),
                (Use::Held, _) if row.class == Some(Class::INTERFACE) => {}
                _ => problems.push(format!(
                    "{path}: reserved({n:#06x}) isn't a bound or held interface number in ADR 0070's well-known table; add it to the table (rule 5) and to aspis-object-id's well_known::TABLE first"
                )),
            }
            if let Some(b) = bound
                && b != n
            {
                problems.push(format!(
                    "{path}: ADR 0070's well-known table binds {name} to reserved({b:#06x}), not reserved({n:#06x})"
                ));
            }
        }
        IdLit::Text(_) => {
            if let Some(b) = bound {
                problems.push(format!(
                    "{path}: ADR 0070's well-known table binds {name} to reserved({b:#06x}); write that"
                ));
            }
        }
    }
    problems
}

/// Compares (or, with `write`, rewrites) idl-rt's `aspis.rpc` binding.
fn rpc_binding(write: bool) {
    let out = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .current_dir(root())
        .args([
            "run",
            "--locked",
            "-q",
            "-p",
            "idlc",
            "--",
            "rust",
            "--runtime",
        ])
        .args(["--root", "interfaces", RPC_IDL])
        .output()
        .unwrap_or_else(|e| fail(format!("idlc: {e}")));
    if !out.status.success() {
        eprint!("{}", String::from_utf8_lossy(&out.stdout));
        eprint!("{}", String::from_utf8_lossy(&out.stderr));
        fail("idlc rust failed");
    }
    let path = root().join(RPC_RS);
    if write {
        fs::write(&path, &out.stdout).unwrap_or_else(|e| fail(format!("{RPC_RS}: {e}")));
        return;
    }
    if fs::read(&path).ok().as_deref() != Some(&out.stdout[..]) {
        fail(format!(
            "{RPC_RS} differs from what idlc generates; run cargo xtask idl --write"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> String {
        fs::read_to_string(root().join(ADR_0070)).unwrap()
    }

    /// The record with `old`, which must occur once, replaced by `new`.
    fn edited(old: &str, new: &str) -> String {
        let text = record();
        assert_eq!(text.matches(old).count(), 1, "{old}");
        text.replace(old, new)
    }

    #[test]
    fn the_record_matches_the_library() {
        assert_eq!(tables_against_library(&record()), Vec::<String>::new());
    }

    #[test]
    fn the_drift_guard_finds_a_drifted_row() {
        // A well-known row whose name differs from the library's.
        let p = tables_against_library(&edited(
            "| 0x0001 | reserved | interface | interface | `aspis.rpc` |",
            "| 0x0001 | reserved | interface | interface | `aspis.rpcx` |",
        ));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("rule 5's well-known table"), "{p:?}");
        // A row the library doesn't have.
        let p = tables_against_library(&edited(
            "| 0xf002–0xffff | node | — | spare |",
            "| 0xf002–0xfffe | node | — | spare | — | |\n   | 0xffff | node | — | spare |",
        ));
        assert!(p.iter().any(|p| p.contains("rule 5's")), "{p:?}");
        // A class row whose range differs from the library's.
        let p = tables_against_library(&edited(
            "| 0x0101 | `deploy` | platform |",
            "| 0x0101 | `deploy` | system |",
        ));
        assert!(
            p.iter().any(|p| p.contains("rule 3's class table")),
            "{p:?}"
        );
        // A row that doesn't keep the layout.
        let p = tables_against_library(&edited(
            "| 0x0000 | — | — | never |",
            "| 0x0 | — | — | never |",
        ));
        assert!(p.iter().any(|p| p.contains("a well-known row is")), "{p:?}");
    }

    /// An interface file at `path`, named `name`, with object ID `id`.
    fn file(path: &str, name: &str, id: &str) -> (String, Vec<u8>) {
        let src = format!(
            "edition 2026;\n[id({name}), object_id({id}), version(1.0)]\ninterface {} {{\n    @1 m();\n}}\n",
            name.rsplit('.').next().unwrap()
        );
        (path.to_owned(), src.into_bytes())
    }

    const TEXT_ID: &str =
        "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-0000000000010000-01-0006-0000000000";
    const OTHER_TEXT_ID: &str =
        "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-0000000000010001-01-0006-0000000000";

    #[test]
    fn the_table_name_check() {
        let one = |name: &str, id: &str| ids_of(&[file("interfaces/x/v1.idl", name, id)]);
        // A bound number with its name, and a held number, pass.
        assert_eq!(one("aspis.rpc", "reserved(0x0001)"), Vec::<String>::new());
        assert_eq!(one("aspis.base", "reserved(0x0002)"), Vec::<String>::new());
        // An interface with a text ID that the table doesn't bind passes.
        assert_eq!(one("org.example.y", TEXT_ID), Vec::<String>::new());
        // A bound number under another name.
        let p = one("aspis.other", "reserved(0x0001)");
        assert!(p.iter().any(|p| p.contains("is aspis.rpc")), "{p:?}");
        // A bound name at another number.
        let p = one("aspis.rpc", "reserved(0x0002)");
        assert!(
            p.iter()
                .any(|p| p.contains("binds aspis.rpc to reserved(0x0001)")),
            "{p:?}"
        );
        // A spare number.
        let p = one("aspis.other", "reserved(0x0300)");
        assert!(
            p.iter().any(|p| p.contains("isn't a bound or held")),
            "{p:?}"
        );
        // A bound name written with a text ID.
        let p = one("aspis.rpc", TEXT_ID);
        assert!(p.iter().any(|p| p.contains("write that")), "{p:?}");
        // The compiler's fixtures are exempt.
        let fixture = ids_of(&[file(
            "crates/idl/tests/data/interfaces/x/v1.idl",
            "aspis.other",
            "reserved(0x0300)",
        )]);
        assert_eq!(fixture, Vec::<String>::new());
    }

    #[test]
    fn the_one_to_one_check() {
        let root = "crates/idl/tests/data/interfaces";
        // One name, two IDs.
        let p = ids_of(&[
            file(&format!("{root}/y/v1.idl"), "org.example.y", TEXT_ID),
            file(&format!("{root}/y/v2.idl"), "org.example.y", OTHER_TEXT_ID),
        ]);
        assert!(
            p.iter().any(|p| p.contains("different object IDs")),
            "{p:?}"
        );
        // Two names, one ID.
        let p = ids_of(&[
            file(&format!("{root}/y/v1.idl"), "org.example.y", TEXT_ID),
            file(&format!("{root}/z/v1.idl"), "org.example.z", TEXT_ID),
        ]);
        assert!(p.iter().any(|p| p.contains("share one object ID")), "{p:?}");
        // The same ID in two roots is no clash.
        let p = ids_of(&[
            file(&format!("{root}/y/v1.idl"), "org.example.y", TEXT_ID),
            file("interfaces/z/v1.idl", "org.example.z", TEXT_ID),
        ]);
        assert_eq!(p, Vec::<String>::new());
    }
}
