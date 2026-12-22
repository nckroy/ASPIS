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
//! After that it runs `idlc schema` once for each interface root, which
//! checks, or with `--write` writes, the Cedar schema fragment of every
//! interface major, `v<M>.cedarschema` beside its IDL file (ADR 0085, rule
//! 1). The two roots are two sets: the compiler's fixtures serve none of
//! ASPIS's interfaces.
//!
//! The files `idlc check` reads come from git, tracked or new, so iCloud's
//! conflict copies never reach it; `idlc schema` walks a root, and skips
//! them by their names. A minor is published with `cargo run -p idlc --
//! lock FILE`, which appends its hash to the lock.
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
//!
//! And it keeps the `[kernel]` interfaces in `interfaces/` and the private
//! ABI together (ADR 0059; kernel specification, "The kernel interface
//! library"):
//!
//! - **the error catalog check:** every error a `[kernel]` interface
//!   declares has the code `kipc::msg::Status` gives its name, with
//!   `overflow` for `count_at_maximum` (11), and none declares 0, 1 or 2,
//!   which the library maps to `aspis.rpc`'s results;
//! - **the method-number check:** every method of every `[kernel]`
//!   interface is a row of `kabi::METHODS` with its name, and every row is
//!   a method; a system-call number is shared only by the methods that are
//!   one call on two kinds, and its block is its interface's low byte;
//! - **the kind-enum check:** `aspis.kernel.cnode`'s and
//!   `aspis.kernel.untyped`'s `kind` enums are `none = 0` and ADR 0070's
//!   bound kernel-object interfaces, by name and number.
//! - **the rights check:** every `[kernel]` method's `[requires(...)]` is
//!   the rights the kernel checks on its target, `kabi::NEEDS`, which an
//!   in-QEMU test checks against the kernel;
//! - **the declared-status table:** `crates/kabi/src/declared.rs`,
//!   `kabi::DECLARED`, is generated from the `[kernel]` methods'
//!   `error(...)` lists and `deadline` parameters, the source of the
//!   library's `ERRORS` masks, one row per call and interface, and must be
//!   current; `--write` regenerates it. A test kernel checks every status a
//!   system call returns against it (kernel specification K30).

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
    cedar_schemas(write);
    rpc_binding(write);
    let mut problems = adr_0070_tables();
    problems.extend(interface_ids(&files));
    problems.extend(kernel_interfaces(&files, write));
    if !problems.is_empty() {
        for p in &problems {
            println!("FAIL {p}");
        }
        fail("ADR 0070's tables, its library and the interfaces' IDs disagree");
    }
    eprintln!(
        "xtask: interfaces, locks, generated grammars, Cedar schema fragments, the rpc binding, ADR 0070's tables and the kernel ABI are current"
    );
}

/// `idlc schema` over each interface root, which resolves its `use` lines
/// in the other too.
fn cedar_schemas(write: bool) {
    let roots = grammars::INTERFACE_ROOTS;
    for first in roots {
        let mut cmd = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
        cmd.current_dir(root())
            .args(["run", "--locked", "-q", "-p", "idlc", "--", "schema"]);
        if write {
            cmd.arg("--write");
        }
        cmd.args(["--root", first]);
        for other in roots.into_iter().filter(|r| *r != first) {
            cmd.args(["--root", other]);
        }
        run_cmd(&mut cmd);
    }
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

// ---- The [kernel] interfaces against the private ABI -----------------------------

/// The private ABI's method numbers that two methods share, each on its
/// own interface: one call that serves two kinds (kernel specification, "The private ABI").
const SHARED_CALLS: [(u16, &[(&str, &str)]); 4] = [
    (
        kabi::call::MEMORY_MAP,
        &[("memory", "map"), ("device_memory", "map")],
    ),
    (
        kabi::call::MEMORY_INFO,
        &[("memory", "info"), ("pager_object", "info")],
    ),
    (
        kabi::call::JOB_LEND,
        &[
            ("job", "lend"),
            ("job", "lend_memory"),
            ("job_memory", "lend"),
            ("job_memory", "lend_memory"),
        ],
    ),
    (
        kabi::call::JOB_TAKE_BACK,
        &[("job", "take_back"), ("job_memory", "take_back")],
    ),
];

/// The job-memory methods that are the job's call of the same name.
const JOB_MEMORY_CALLS: [&str; 4] = ["list_pieces", "info", "answer", "give_root"];

/// One `[kernel]` interface file's errors, methods and `kind` enum.
struct KernelFile {
    path: String,
    /// The interface's last name component, as kabi's table spells it.
    object: String,
    number: u16,
    errors: Vec<(String, i128)>,
    methods: Vec<(u16, String)>,
    /// Each method's name and its `[requires(...)]` rights.
    requires: Vec<(String, u8)>,
    /// Each method's name, the errors its `error(...)` lists, and whether
    /// it takes a `deadline`, so may end canceled or timed out.
    declares: Vec<(String, Vec<String>, bool)>,
    kinds: Option<Vec<(String, i128)>>,
}

/// The error catalog, method-number, kind-enum and rights checks, and the
/// declared-status table (module docs), over the files in `interfaces/`.
/// With `write`, the table is rewritten instead of compared.
fn kernel_interfaces(files: &[String], write: bool) -> Vec<String> {
    let sources: Vec<(String, Vec<u8>)> = files
        .iter()
        .filter(|p| p.starts_with("interfaces/"))
        .map(|path| {
            let src = fs::read(root().join(path)).unwrap_or_else(|e| fail(format!("{path}: {e}")));
            (path.clone(), src)
        })
        .collect();
    let mut problems = kernel_of(&sources);
    let (kernel, _) = kernel_files(&sources);
    match declared_table(&kernel) {
        Err(p) => problems.extend(p),
        Ok(text) => {
            let path = root().join(DECLARED_RS);
            if write {
                fs::write(&path, &text).unwrap_or_else(|e| fail(format!("{DECLARED_RS}: {e}")));
            } else if fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
                problems.push(format!(
                    "{DECLARED_RS} differs from what the [kernel] interfaces declare; run cargo xtask idl --write"
                ));
            }
        }
    }
    problems
}

/// The four checks over each file's path and text.
fn kernel_of(sources: &[(String, Vec<u8>)]) -> Vec<String> {
    let (kernel, mut problems) = kernel_files(sources);
    problems.extend(error_catalog(&kernel));
    problems.extend(method_numbers(&kernel));
    problems.extend(kind_enums(&kernel));
    problems.extend(method_rights(&kernel));
    problems
}

/// Each `[kernel]` interface file's errors, methods and `kind` enum, and
/// the problems met reading them.
fn kernel_files(sources: &[(String, Vec<u8>)]) -> (Vec<KernelFile>, Vec<String>) {
    let mut problems = Vec::new();
    let mut kernel = Vec::new();
    for (path, src) in sources {
        let Ok(file) = idl::parse::parse(src, &idl::Limits::default()) else {
            problems.push(format!("{path}: doesn't parse"));
            continue;
        };
        if ast::attr(&file.interface.attrs, "kernel").is_none() {
            continue;
        }
        let Some(Some([AttrArg::Name(name, _)])) =
            ast::attr(&file.interface.attrs, "id").map(|a| a.args.as_deref())
        else {
            problems.push(format!("{path}: no id(...)"));
            continue;
        };
        let Some(number) = well_known::number_of(name) else {
            problems.push(format!("{path}: ADR 0070 binds no number to {name}"));
            continue;
        };
        let object = name.rsplit('.').next().unwrap_or_default().to_string();
        let mut k = KernelFile {
            path: path.clone(),
            object,
            number,
            errors: Vec::new(),
            methods: Vec::new(),
            requires: Vec::new(),
            declares: Vec::new(),
            kinds: None,
        };
        for m in &file.interface.members {
            match &m.kind {
                ast::MemberKind::Error { name, code, .. } => {
                    k.errors.push((name.name.clone(), code.value.unwrap_or(-1)));
                }
                ast::MemberKind::Method(x) => {
                    k.methods.push((x.ordinal, x.name.name.clone()));
                    k.requires
                        .push((x.name.name.clone(), idl::rust::requires_bits(&m.attrs)));
                    k.declares.push((
                        x.name.name.clone(),
                        x.errors.iter().map(|e| e.name.clone()).collect(),
                        x.params.iter().any(|p| p.name.name == "deadline"),
                    ));
                }
                ast::MemberKind::Enum {
                    flags: false,
                    name,
                    values,
                    ..
                } if name.name == "kind" => {
                    k.kinds = Some(
                        values
                            .iter()
                            .filter_map(|v| match v {
                                ast::Value::Value { name, value, .. } => {
                                    Some((name.name.clone(), value.value.unwrap_or(-1)))
                                }
                                ast::Value::Reserved { .. } => None,
                            })
                            .collect(),
                    );
                }
                _ => {}
            }
        }
        kernel.push(k);
    }
    (kernel, problems)
}

/// The rights check: each method's `[requires(...)]` against the rights
/// the kernel checks on its target, `kabi::NEEDS`, both ways, so that a
/// published lock never states rights the kernel doesn't check, or leaves
/// out ones it does.
fn method_rights(kernel: &[KernelFile]) -> Vec<String> {
    let mut problems = Vec::new();
    for k in kernel {
        for (name, declared) in &k.requires {
            let needed = kabi::needs(k.number, name);
            if *declared != needed {
                problems.push(format!(
                    "{}: method {name} requires rights {declared:#x}, but the kernel checks {needed:#x} (kabi::NEEDS)",
                    k.path
                ));
            }
        }
    }
    for (interface, name, _) in kabi::NEEDS {
        let known = kernel
            .iter()
            .any(|k| k.number == *interface && k.requires.iter().any(|(n, _)| n == name));
        if !known {
            problems.push(format!(
                "kabi::NEEDS: {interface:#06x} {name} isn't a method of a [kernel] interface file"
            ));
        }
    }
    problems
}

/// The generated table of each system call's declared statuses, in kabi.
const DECLARED_RS: &str = "crates/kabi/src/declared.rs";

/// The declared-status table (module docs): `kabi::DECLARED`'s source,
/// generated from the `[kernel]` interfaces' `error(...)` lists and
/// `deadline` parameters. One row per call and interface: a call that
/// serves methods on several interfaces (`SHARED_CALLS`,
/// `JOB_MEMORY_CALLS`) has a row for each, and two methods of one
/// interface that share a call (`job/lend` and `job/lend_memory`) declare
/// only what both declare. The rows of one call must agree: the kernel
/// can't tell which stub made the call, since any of them may name a
/// target of any kind the call takes (`device_memory/map` on a memory
/// object), so each stub must declare every status the call returns.
fn declared_table(kernel: &[KernelFile]) -> Result<String, Vec<String>> {
    let mut problems = Vec::new();
    // Each call and interface's mask, whether it waits, and its methods.
    let mut rows: BTreeMap<(u16, u16), (u64, bool, Vec<String>)> = BTreeMap::new();
    for row in kabi::METHODS {
        let kabi::Impl::Call(n) = row.implementation else {
            continue;
        };
        let Some(k) = kernel.iter().find(|k| k.number == row.interface) else {
            problems.push(format!(
                "kabi::METHODS: {:#06x}/{} has no [kernel] interface file",
                row.interface, row.name
            ));
            continue;
        };
        let Some((_, errors, waits)) = k.declares.iter().find(|(m, ..)| m == row.name) else {
            problems.push(format!("{}: no method {}", k.path, row.name));
            continue;
        };
        let mut mask = 0u64;
        for e in errors {
            match k.errors.iter().find(|(name, _)| name == e) {
                Some((_, code)) if (0..64).contains(code) => mask |= 1 << code,
                _ => problems.push(format!(
                    "{}: method {} lists error {e}, which the interface doesn't declare",
                    k.path, row.name
                )),
            }
        }
        let entry = rows
            .entry((n, row.interface))
            .or_insert_with(|| (u64::MAX, true, Vec::new()));
        entry.0 &= mask;
        entry.1 &= *waits;
        entry.2.push(format!("{}/{}", k.object, row.name));
    }
    for n in kabi::call::ALL {
        let of: Vec<_> = rows.iter().filter(|((c, _), _)| *c == n).collect();
        let Some(((_, _), (mask, waits, methods))) = of.first() else {
            problems.push(format!(
                "kabi::call: {n:#06x} has no method in kabi::METHODS"
            ));
            continue;
        };
        for ((_, _), (m, w, ms)) in of.iter().skip(1) {
            if m != mask || w != waits {
                problems.push(format!(
                    "call {n:#06x}: {} and {} disagree on their errors or deadline, but any of them may reach every target the call takes (kernel specification K30)",
                    methods.join(", "),
                    ms.join(", ")
                ));
            }
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    let mut out = String::from(DECLARED_HEAD);
    out.push_str(&format!(
        "#[rustfmt::skip]\npub const DECLARED: [Declared; {}] = [\n",
        rows.len()
    ));
    for ((n, interface), (mask, waits, methods)) in &rows {
        out.push_str(&format!("    // {}\n", methods.join(", ")));
        out.push_str(&format!(
            "    Declared {{ call: {n:#06x}, interface: {interface:#06x}, errors: {mask:#010x}, waits: {waits} }},\n"
        ));
    }
    out.push_str("];\n");
    Ok(out)
}

/// The generated table's head.
const DECLARED_HEAD: &str = "\
// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Generated by `cargo xtask idl --write` from the `[kernel]` interfaces in
//! `interfaces/aspis/kernel/`: don't edit it. `cargo xtask idl` checks that
//! it is current (kernel specification K30).
//!
//! One row per system call and interface whose methods it serves, in
//! number order, under a comment naming those methods. `errors` has bit c
//! for each code c that every one of them lists in its `error(...)`;
//! `waits` is whether every one takes a `deadline`, so may end canceled or
//! timed out. The rows of one call agree.

use super::Declared;

/// Each system call's declared statuses (module docs; [`Declared`]).
";

/// The error catalog check: each declared error's code is its status's.
fn error_catalog(kernel: &[KernelFile]) -> Vec<String> {
    let mut problems = Vec::new();
    for k in kernel {
        for (name, code) in &k.errors {
            if (0..=2).contains(code) {
                problems.push(format!(
                    "{}: error {name} = {code}: statuses 0 to 2 are ok and aspis.rpc's canceled and deadline_passed, never an interface's own",
                    k.path
                ));
                continue;
            }
            let catalog = if name == "overflow" {
                "count_at_maximum"
            } else {
                name.as_str()
            };
            match kipc::msg::Status::ALL.iter().find(|s| s.name() == catalog) {
                Some(s) if i128::from(*s as u64) == *code => {}
                Some(s) => problems.push(format!(
                    "{}: error {name} = {code}, but the status catalog gives it {}",
                    k.path, *s as u64
                )),
                None => problems.push(format!(
                    "{}: error {name} isn't in the status catalog, kipc::msg::Status",
                    k.path
                )),
            }
        }
    }
    problems
}

/// The method-number check against `kabi::METHODS`.
fn method_numbers(kernel: &[KernelFile]) -> Vec<String> {
    use kabi::Impl;
    let mut problems = Vec::new();
    let object_of = |n: u16| {
        kabi::iface::ALL
            .iter()
            .find(|(i, _)| *i == n)
            .map(|(_, o)| *o)
    };
    for k in kernel {
        if object_of(k.number) != Some(k.object.as_str()) {
            problems.push(format!(
                "{}: kabi::iface has no interface {:#06x} named {}",
                k.path, k.number, k.object
            ));
        }
        for (n, name) in &k.methods {
            match kabi::method(k.number, 1, *n) {
                Some(row) if row.name == name => {}
                Some(row) => problems.push(format!(
                    "{}: method @{n} is {name}, but kabi::METHODS names it {}",
                    k.path, row.name
                )),
                None => problems.push(format!(
                    "{}: method @{n} {name} isn't in kabi::METHODS",
                    k.path
                )),
            }
        }
    }
    let mut by_call: BTreeMap<u16, Vec<(&str, &str)>> = BTreeMap::new();
    for row in kabi::METHODS {
        let Some(object) = object_of(row.interface) else {
            problems.push(format!(
                "kabi::METHODS: interface {:#06x} isn't in kabi::iface",
                row.interface
            ));
            continue;
        };
        let file = kernel.iter().find(|k| k.number == row.interface);
        let declared = file.is_some_and(|k| {
            row.major == 1
                && k.methods
                    .iter()
                    .any(|(n, name)| *n == row.method && name == row.name)
        });
        if !declared {
            problems.push(format!(
                "kabi::METHODS: {object}/{} @{} {} isn't a method of interfaces/aspis/kernel/{object}/v{}.idl",
                row.major, row.method, row.name, row.major
            ));
        }
        match row.implementation {
            Impl::Call(n) => {
                if u16::from(kabi::block(n)) != row.interface & 0xff
                    && !shared(n, object, row.name)
                    && !(object == "job_memory" && JOB_MEMORY_CALLS.contains(&row.name))
                {
                    problems.push(format!(
                        "kabi::METHODS: {object}/{}'s call {n:#06x} isn't in its interface's block",
                        row.name
                    ));
                }
                by_call.entry(n).or_default().push((object, row.name));
            }
            Impl::Library => {}
            Impl::Unbuilt(_) => problems.push(format!(
                "kabi::METHODS: {object}/{} is unbuilt; every interface's object is built",
                row.name
            )),
        }
    }
    for (n, users) in by_call {
        if users.len() < 2 {
            continue;
        }
        let allowed = SHARED_CALLS.iter().find(|(c, _)| *c == n).map(|(_, m)| *m);
        let job_memory = users
            .iter()
            .all(|(o, m)| (*o == "job" || *o == "job_memory") && JOB_MEMORY_CALLS.contains(m));
        let ok = job_memory || allowed.is_some_and(|m| users.iter().all(|u| m.contains(u)));
        if !ok {
            let list: Vec<String> = users.iter().map(|(o, m)| format!("{o}/{m}")).collect();
            problems.push(format!(
                "kabi::METHODS: call {n:#06x} is shared by {}, which aren't one call on two kinds",
                list.join(", ")
            ));
        }
    }
    problems.extend(job_memory_twins(kabi::METHODS));
    problems
}

/// The job-memory methods of [`JOB_MEMORY_CALLS`] in `rows`: each must
/// make the same call as the job method of the same name, so that two
/// methods swapped between them can't share a call by name alone (ADR
/// 0058, rule 9; kernel specification, "The private ABI").
fn job_memory_twins(rows: &[kabi::Method]) -> Vec<String> {
    let mut problems = Vec::new();
    for row in rows
        .iter()
        .filter(|r| r.interface == kabi::iface::JOB_MEMORY && JOB_MEMORY_CALLS.contains(&r.name))
    {
        let twin = rows.iter().find(|r| {
            r.interface == kabi::iface::JOB && r.major == row.major && r.name == row.name
        });
        match twin {
            Some(t) if t.implementation == row.implementation => {}
            Some(t) => problems.push(format!(
                "kabi::METHODS: job_memory/{} is {:?}, but job/{} is {:?}",
                row.name, row.implementation, t.name, t.implementation
            )),
            None => problems.push(format!(
                "kabi::METHODS: job_memory/{} has no job method of the same name",
                row.name
            )),
        }
    }
    problems
}

/// Whether `object/method` is one of the shared calls that `n` serves.
fn shared(n: u16, object: &str, method: &str) -> bool {
    SHARED_CALLS
        .iter()
        .any(|(c, m)| *c == n && m.contains(&(object, method)))
}

/// The kind-enum check: cnode's and untyped's `kind` enums.
fn kind_enums(kernel: &[KernelFile]) -> Vec<String> {
    let mut want: Vec<(String, i128)> = vec![("none".into(), 0)];
    for row in TABLE {
        let Some(name) = row.name else { continue };
        let Some(object) = name.strip_prefix("aspis.kernel.") else {
            continue;
        };
        if row.usage == Use::Interface
            && (0x0100..=0x011f).contains(&row.first)
            && !idl::layout::KERNEL_NO_OBJECT.contains(&name)
        {
            want.push((object.to_string(), i128::from(row.first)));
        }
    }
    let mut problems = Vec::new();
    for object in ["cnode", "untyped"] {
        let Some(k) = kernel.iter().find(|k| k.object == object) else {
            problems.push(format!("aspis.kernel.{object}: no [kernel] interface file"));
            continue;
        };
        match &k.kinds {
            None => problems.push(format!("{}: no `kind` enum", k.path)),
            Some(have) => {
                let mut have = have.clone();
                have.sort_by_key(|(_, v)| *v);
                if have != want {
                    problems.push(format!(
                        "{}: its `kind` enum {have:?} isn't none = 0 and ADR 0070's bound kernel objects {want:?}",
                        k.path
                    ));
                }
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

    /// The `[kernel]` interface files, as `cargo xtask idl` reads them.
    fn kernel_sources() -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        for (_, object) in kabi::iface::ALL {
            let path = format!("interfaces/aspis/kernel/{object}/v1.idl");
            out.push((path.clone(), fs::read(root().join(&path)).unwrap()));
        }
        out
    }

    /// The sources with `old`, which must occur once in `path`, replaced.
    fn kernel_edited(path: &str, old: &str, new: &str) -> Vec<(String, Vec<u8>)> {
        let mut s = kernel_sources();
        let (_, src) = s.iter_mut().find(|(p, _)| p == path).unwrap();
        let text = String::from_utf8(src.clone()).unwrap();
        assert_eq!(text.matches(old).count(), 1, "{old}");
        *src = text.replace(old, new).into_bytes();
        s
    }

    #[test]
    fn the_kernel_interfaces_match_the_abi() {
        assert_eq!(kernel_of(&kernel_sources()), Vec::<String>::new());
    }

    /// The declared-status table generated from `sources`.
    fn table_of(sources: &[(String, Vec<u8>)]) -> String {
        declared_table(&kernel_files(sources).0).unwrap()
    }

    #[test]
    fn the_declared_table_is_current() {
        let have = fs::read_to_string(root().join(DECLARED_RS)).unwrap();
        assert_eq!(have, table_of(&kernel_sources()));
    }

    #[test]
    fn the_declared_table_follows_each_method_s_errors() {
        // eventcount/read declares invalid_capability, wrong_kind and
        // missing_right (bits 4 to 6).
        let row = "call: 0x0303, interface: 0x0103, errors: 0x00000070, waits: false";
        assert!(table_of(&kernel_sources()).contains(row));
        let ec = "interfaces/aspis/kernel/eventcount/v1.idl";
        let t = table_of(&kernel_edited(
            ec,
            "@3 read() -> u64 error(invalid_capability, wrong_kind, missing_right);",
            "@3 read() -> u64 error(invalid_capability, missing_right);",
        ));
        assert!(t.contains("call: 0x0303, interface: 0x0103, errors: 0x00000050, waits: false"));
        // A deadline makes a call one that waits.
        let t = table_of(&kernel_edited(
            ec,
            "@3 read() -> u64",
            "@3 read(deadline: u64?) -> u64",
        ));
        assert!(t.contains("call: 0x0303, interface: 0x0103, errors: 0x00000070, waits: true"));
    }

    #[test]
    fn two_methods_of_one_interface_that_share_a_call_declare_what_both_do() {
        // job/lend and job/lend_memory are one row; job_memory's methods
        // of the same call are another, which must agree with it.
        let job = "interfaces/aspis/kernel/job/v1.idl";
        let jm = "interfaces/aspis/kernel/job_memory/v1.idl";
        let narrowed = |path: &str, sources: Vec<(String, Vec<u8>)>| {
            let src = String::from_utf8(fs::read(root().join(path)).unwrap()).unwrap();
            let line = src
                .lines()
                .find(|l| l.contains("@2 lend_memory(") || l.contains("@20 lend_memory("))
                .unwrap()
                .to_string();
            let n = line.replace(", too_deep", "");
            assert_ne!(line, n);
            let mut s = sources;
            let (_, text) = s.iter_mut().find(|(p, _)| p == path).unwrap();
            let t = String::from_utf8(text.clone()).unwrap();
            *text = t.replace(&line, &n).into_bytes();
            s
        };
        // One interface's narrowed alone: the call's rows disagree.
        let one = narrowed(job, kernel_sources());
        let p = declared_table(&kernel_files(&one).0).unwrap_err();
        assert!(
            p.iter()
                .any(|x| x.contains("call 0x0c03") && x.contains("disagree")),
            "{p:?}"
        );
        // Both narrowed: each row is what both its methods declare.
        let t = table_of(&narrowed(jm, one));
        let mask = |interface: &str| {
            let l = t
                .lines()
                .find(|l| l.contains("call: 0x0c03") && l.contains(interface))
                .unwrap();
            let hex = l.split("errors: 0x").nth(1).unwrap();
            u64::from_str_radix(&hex[..8], 16).unwrap()
        };
        assert_eq!(mask("interface: 0x010c") & 1 << 21, 0);
        assert_eq!(mask("interface: 0x0113") & 1 << 21, 0);
    }

    #[test]
    fn the_rows_of_one_call_agree() {
        // device_memory/map is memory/map's call, which may meet a
        // destroyed memory object, so both declare object_destroyed.
        let t = table_of(&kernel_sources());
        let rows: Vec<&str> = t.lines().filter(|l| l.contains("call: 0x0a01")).collect();
        assert_eq!(rows.len(), 2, "{rows:?}");
        let tail = |l: &str| l.split("errors:").nth(1).unwrap().to_string();
        assert_eq!(tail(rows[0]), tail(rows[1]));
        let dm = "interfaces/aspis/kernel/device_memory/v1.idl";
        let p = declared_table(
            &kernel_files(&kernel_edited(
                dm,
                "error(object_destroyed, invalid_capability,",
                "error(invalid_capability,",
            ))
            .0,
        )
        .unwrap_err();
        assert!(
            p.iter()
                .any(|x| x.contains("call 0x0a01") && x.contains("disagree")),
            "{p:?}"
        );
    }

    #[test]
    fn the_catalog_check_finds_a_wrong_code() {
        let ec = "interfaces/aspis/kernel/eventcount/v1.idl";
        let p = kernel_of(&kernel_edited(
            ec,
            "error overflow = 11;",
            "error overflow = 12;",
        ));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("the status catalog gives it 11"), "{p:?}");
        let p = kernel_of(&kernel_edited(
            ec,
            "error overflow = 11;",
            "error canceled = 1;",
        ));
        assert!(p.iter().any(|x| x.contains("statuses 0 to 2")), "{p:?}");
        let p = kernel_of(&kernel_edited(
            ec,
            "error overflow = 11;",
            "error overflowed = 11;",
        ));
        assert!(
            p.iter().any(|x| x.contains("isn't in the status catalog")),
            "{p:?}"
        );
    }

    #[test]
    fn the_number_check_finds_a_missing_or_renamed_method() {
        let ec = "interfaces/aspis/kernel/eventcount/v1.idl";
        let p = kernel_of(&kernel_edited(ec, "@3 read()", "@4 read()"));
        assert!(
            p.iter()
                .any(|x| x.contains("@4 read isn't in kabi::METHODS")),
            "{p:?}"
        );
        assert!(
            p.iter()
                .any(|x| x.contains("eventcount/1 @3 read isn't a method")),
            "{p:?}"
        );
        let p = kernel_of(&kernel_edited(ec, "@3 read()", "@3 peek()"));
        assert!(
            p.iter().any(|x| x.contains("kabi::METHODS names it read")),
            "{p:?}"
        );
    }

    #[test]
    fn the_number_check_finds_swapped_job_memory_twins() {
        assert_eq!(job_memory_twins(kabi::METHODS), Vec::<String>::new());
        // Swap job_memory/info's and job_memory/answer's calls: each still
        // shares a job call, but not its own name's.
        let mut rows = kabi::METHODS.to_vec();
        let at = |rows: &[kabi::Method], name: &str| {
            rows.iter()
                .position(|r| r.interface == kabi::iface::JOB_MEMORY && r.name == name)
                .expect(name)
        };
        let (i, a) = (at(&rows, "info"), at(&rows, "answer"));
        let swap = rows[i].implementation;
        rows[i].implementation = rows[a].implementation;
        rows[a].implementation = swap;
        let p = job_memory_twins(&rows);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p.iter().any(|x| x.contains("job_memory/info is")), "{p:?}");
        assert!(
            p.iter().any(|x| x.contains("job_memory/answer is")),
            "{p:?}"
        );
    }

    #[test]
    fn the_rights_check_finds_a_missing_or_extra_right() {
        let jb = "interfaces/aspis/kernel/job/v1.idl";
        let p = kernel_of(&kernel_edited(
            jb,
            "[requires(write)]\n    @4 take_back(",
            "@4 take_back(",
        ));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(
            p[0].contains("method take_back requires rights 0x0"),
            "{p:?}"
        );
        let cn = "interfaces/aspis/kernel/cnode/v1.idl";
        let p = kernel_of(&kernel_edited(
            cn,
            "@6 move(",
            "[requires(read)]\n    @6 move(",
        ));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("but the kernel checks 0x0"), "{p:?}");
    }

    #[test]
    fn the_kind_check_finds_a_drifted_enum() {
        let cn = "interfaces/aspis/kernel/cnode/v1.idl";
        let p = kernel_of(&kernel_edited(
            cn,
            "job_memory = 0x0113,",
            "job_memory = 0x0114,",
        ));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("cnode/v1.idl: its `kind` enum"), "{p:?}");
        let un = "interfaces/aspis/kernel/untyped/v1.idl";
        let p = kernel_of(&kernel_edited(un, "        none = 0,\n", ""));
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("untyped/v1.idl"), "{p:?}");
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
            "| 0xf003–0xffff | node | — | spare |",
            "| 0xf003–0xfffe | node | — | spare | — | |\n   | 0xffff | node | — | spare |",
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
