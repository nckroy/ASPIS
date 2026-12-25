// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The code generated into `OUT_DIR` that a target's coverage counts,
//! besides its crates' `src/` ([`harness::coverage_dirs`]).
//!
//! `aspis-interfaces` and `idl-fixtures` hold only an `include!` of the
//! modules their build scripts generate ([`GENERATED`]), and those modules
//! are what `idl-decode`, `idl-generated` and the `idl-kernel-` rows
//! fuzz, and what C18's runtime rows call and serve through. So:
//!
//! - a row whose `paths` name one interface's directory,
//!   `interfaces/<a>/<b>/<c>`, as each `idl-kernel-` row does, counts that
//!   interface's module of `aspis-interfaces`' `interfaces.rs`, and in it
//!   the word codec's submodules ([`WORD_CODEC`]): the rest of the module
//!   is its text and wire forms, which `idl-decode` fuzzes;
//! - any other row whose `paths` or `extra_paths` list a crate of
//!   [`GENERATED`] counts that crate's generated files, whole. Those of
//!   [`WITHOUT_CODE`] have nothing to count.
//!
//! `llvm-cov` counts a whole file, never part of one, so a module's lines
//! are read from `llvm-cov show`'s line counts ([`line_counts`]), and its
//! regions and functions from `llvm-cov export`'s functions
//! ([`count_slice`]). Its regions and functions are counted as
//! `llvm-cov report` counts them; its lines are counted once each, as
//! `show` and the HTML show them, where `report` counts a line once for
//! each function around it, so that a closure's lines count twice (on
//! `idl-kernel-job`'s `interfaces.rs`, 16,729 lines against `show`'s
//! 15,527). This module is the `fuzz-gate` binary's, which no fuzz target
//! links; `tests/coverage.rs` includes it.

use std::collections::BTreeMap;

use fuzz_gate::{
    Target,
    crypto_repo::vectors::{Value, json},
    harness::{self, Coverage},
};

/// A file a crate's build script writes into its `OUT_DIR`, and its
/// `src/` includes.
#[derive(Debug, PartialEq, Eq)]
pub struct GeneratedFile {
    /// The crate's directory, as the table's paths name it.
    pub krate: &'static str,
    /// Its package name, which names its build directory.
    pub package: &'static str,
    /// The file's name in `OUT_DIR`.
    pub file: &'static str,
}

/// Every generated file a target's crates include. `tests/coverage.rs`
/// checks it against the `include!`s of the crates the table names.
pub const GENERATED: &[GeneratedFile] = &[
    GeneratedFile {
        krate: "crates/interfaces",
        package: "aspis-interfaces",
        file: "interfaces.rs",
    },
    GeneratedFile {
        krate: "crates/idl-fixtures",
        package: "idl-fixtures",
        file: "fixtures.rs",
    },
    GeneratedFile {
        krate: "crates/idl-fixtures",
        package: "idl-fixtures",
        file: "conformance.rs",
    },
];

/// Generated files that a target's crates include and that have no code: their
/// crates and names. `llvm-cov` maps nothing of them, so no row counts them.
/// `crates/words`'s has sentences for the help, and its own `tests/texts.rs`
/// checks that it has nothing else.
#[allow(dead_code)]
pub const WITHOUT_CODE: &[(&str, &str)] = &[("crates/words", "texts.rs")];

/// The submodules of a `[kernel]` interface's generated module that hold
/// its word codec: the `Words` codecs, the buffer-borne values' codecs,
/// and `fuzz::words`.
pub const WORD_CODEC: &[&str] = &["plain", "buffer", "fuzz"];

/// What of the generated code a target's coverage counts.
#[derive(Debug, PartialEq, Eq)]
pub enum Part {
    /// A whole file.
    Whole(&'static GeneratedFile),
    /// The module at `path` in `interfaces.rs`, such as
    /// `aspis::kernel::job`, and in it the [`WORD_CODEC`] submodules.
    Module {
        file: &'static GeneratedFile,
        path: Vec<&'static str>,
    },
}

impl Part {
    pub fn file(&self) -> &'static GeneratedFile {
        match self {
            Part::Whole(f) | Part::Module { file: f, .. } => f,
        }
    }

    /// The part as the table names it.
    pub fn label(&self) -> String {
        match self {
            Part::Whole(f) => format!("`{}`'s generated `{}`", f.package, f.file),
            Part::Module { file, path } => format!(
                "`{}`'s generated `{}::{{{}}}`",
                file.package,
                path.join("::"),
                WORD_CODEC.join(", ")
            ),
        }
    }

    /// A name for the part's report files.
    pub fn slug(&self) -> String {
        match self {
            Part::Whole(f) => format!("{}-{}", f.package, f.file.trim_end_matches(".rs")),
            Part::Module { file, path } => {
                format!("{}-{}", file.package, path.join("-").replace('_', "-"))
            }
        }
    }
}

/// The generated code `t`'s coverage counts ([module docs](self)).
pub fn parts(t: &Target) -> Vec<Part> {
    let interfaces = GENERATED
        .iter()
        .find(|g| g.file == "interfaces.rs")
        .expect("interfaces.rs is generated");
    let modules: Vec<Part> = t
        .paths
        .iter()
        .filter_map(|p| p.strip_prefix("interfaces/"))
        .map(|i| Part::Module {
            file: interfaces,
            path: i.split('/').collect(),
        })
        .collect();
    if !modules.is_empty() {
        return modules;
    }
    GENERATED
        .iter()
        .filter(|g| t.paths.contains(&g.krate) || t.extra_paths.contains(&g.krate))
        .map(Part::Whole)
        .collect()
}

/// The path of `g` among the source files a binary's coverage maps,
/// `filenames`: the one in the build directory of `g`'s package that ends
/// `out/<file>`. Every binary maps all of them, since the gate's library
/// links both crates; there is exactly one in a coverage build.
pub fn find(filenames: &[String], g: &GeneratedFile) -> Result<String, String> {
    let found: Vec<&String> = filenames
        .iter()
        .filter(|f| {
            let mut parts = f.rsplit('/');
            parts.next() == Some(g.file)
                && parts.next() == Some("out")
                && parts.any(|p| p == g.package || p.starts_with(&format!("{}-", g.package)))
        })
        .collect();
    match found.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(format!(
            "the coverage maps no {}'s generated {}",
            g.package, g.file
        )),
        many => Err(format!(
            "the coverage maps {} files for {}'s generated {}: {many:?}",
            many.len(),
            g.package,
            g.file
        )),
    }
}

/// The source files `llvm-cov export -summary-only` lists.
pub fn export_filenames(export: &str) -> Vec<String> {
    let v = json::parse(export);
    v.get("data")
        .as_array()
        .iter()
        .flat_map(|d| d.get("files").as_array())
        .map(|f| f.get("filename").as_str().to_string())
        .collect()
}

/// The lines, from 1 and inclusive, of the module at `path` in a
/// generated file. The files nest a module per name part, each opened by
/// a line `pub mod <name> {` and closed by a line `}`, both at column 0
/// (`crates/interfaces/build.rs`); a module's own code is indented.
pub fn module_lines(src: &str, path: &[&str]) -> Option<(usize, usize)> {
    let mut stack: Vec<&str> = Vec::new();
    let mut start = None;
    for (i, line) in src.lines().enumerate() {
        let n = i + 1;
        if let Some(name) = line
            .strip_prefix("pub mod ")
            .and_then(|l| l.strip_suffix(" {"))
        {
            stack.push(name);
            if stack == path {
                start = Some(n);
            }
        } else if line == "}" {
            if stack == path {
                return start.map(|s| (s, n));
            }
            stack.pop();
        }
    }
    None
}

/// The submodules in `lines` of a generated file, each opened by a line
/// `    pub mod <name> {` and closed by the next line `    }`, with its
/// lines from 1, inclusive.
pub fn submodules(src: &str, (lo, hi): (usize, usize)) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    let mut open: Option<(String, usize)> = None;
    for (i, line) in src.lines().enumerate() {
        let n = i + 1;
        if n < lo || n > hi {
            continue;
        }
        if let Some(name) = line
            .strip_prefix("    pub mod ")
            .and_then(|l| l.strip_suffix(" {"))
            .filter(|_| open.is_none())
        {
            open = Some((name.to_string(), n));
        } else if line == "    }"
            && let Some((name, start)) = open.take()
        {
            out.push((name, start, n));
        }
    }
    out
}

/// The executable lines of `llvm-cov show -show-line-counts`'s text for
/// one file, each with whether it ran. Its lines are `<line>|<count>|<code>`,
/// with the count blank where nothing is mapped, and written like `12.3k`
/// when large.
pub fn line_counts(show: &str) -> BTreeMap<usize, bool> {
    let mut out = BTreeMap::new();
    for l in show.lines() {
        let mut cols = l.splitn(3, '|');
        let (Some(n), Some(count)) = (cols.next(), cols.next()) else {
            continue;
        };
        let (Ok(n), count) = (n.trim().parse::<usize>(), count.trim()) else {
            continue;
        };
        if !count.is_empty() {
            out.insert(n, count != "0");
        }
    }
    out
}

/// A region's span: its first line and column, and its last.
pub type Span = (u64, u64, u64, u64);

/// The coverage of a part of one file, and what it misses.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Slice {
    pub coverage: Coverage,
    pub uncovered_lines: Vec<usize>,
    pub uncovered_regions: Vec<Span>,
}

/// The coverage of the lines `ranges` of `file`: its executable lines
/// there (`lines`, from [`line_counts`]), and, from `llvm-cov export`'s
/// functions (`export`), the code regions and the functions that start
/// there. A generic function's instantiations are one function, which
/// ran if any did, and their regions are counted once, as run if any
/// instantiation ran them, as `llvm-cov report` counts them.
pub fn count_slice(
    lines: &BTreeMap<usize, bool>,
    export: &Value,
    file: &str,
    ranges: &[(usize, usize)],
) -> Slice {
    let inside = |n: u64| {
        ranges
            .iter()
            .any(|&(lo, hi)| (lo as u64..=hi as u64).contains(&n))
    };
    let mut out = Slice::default();
    for (&n, &ran) in lines {
        if inside(n as u64) {
            out.coverage.lines += 1;
            if !ran {
                out.coverage.lines_missed += 1;
                out.uncovered_lines.push(n);
            }
        }
    }
    // Functions by where they start, and regions by their span: whether
    // any instantiation ran them.
    let mut functions: BTreeMap<(u64, u64), bool> = BTreeMap::new();
    let mut regions: BTreeMap<Span, bool> = BTreeMap::new();
    for d in export.get("data").as_array() {
        for f in d.get("functions").as_array() {
            let names = f.get("filenames").as_array();
            if names.first().map(Value::as_str) != Some(file) {
                continue;
            }
            let mut start = None;
            for r in f.get("regions").as_array() {
                let r: Vec<u64> = r.as_array().iter().map(Value::as_u64).collect();
                // [line, column, end line, end column, count, file,
                // expanded file, kind]: a code region (kind 0) of the
                // function's own file (file 0).
                let [ls, cs, le, ce, count, file_id, _, kind] = r[..] else {
                    continue;
                };
                if file_id != 0 {
                    continue;
                }
                start = start.or(Some((ls, cs)));
                if kind == 0 && inside(ls) {
                    *regions.entry((ls, cs, le, ce)).or_default() |= count > 0;
                }
            }
            if let Some(s) = start.filter(|s| inside(s.0)) {
                *functions.entry(s).or_default() |= f.get("count").as_u64() > 0;
            }
        }
    }
    out.coverage.functions = functions.len() as u64;
    out.coverage.functions_missed = functions.values().filter(|r| !**r).count() as u64;
    out.coverage.regions = regions.len() as u64;
    for (span, ran) in regions {
        if !ran {
            out.coverage.regions_missed += 1;
            out.uncovered_regions.push(span);
        }
    }
    out
}

/// What [`count_slice`] found, written out: each submodule's lines,
/// regions and functions, then the counted submodules' lines and regions
/// that never ran.
pub fn slice_report(
    title: &str,
    src: &str,
    subs: &[(String, usize, usize, Slice)],
    counted: &Slice,
) -> String {
    let code: Vec<&str> = src.lines().collect();
    let line = |n: usize| code.get(n - 1).map_or("", |l| l.trim());
    let sub_of = |n: usize| {
        subs.iter()
            .find(|(_, lo, hi, _)| (*lo..=*hi).contains(&n))
            .map_or("", |s| s.0.as_str())
    };
    let pct = |c: &Coverage| {
        format!(
            "lines {}/{} ({:.1} %), regions {}/{} ({:.1} %), functions {}/{} ({:.1} %)",
            c.lines - c.lines_missed,
            c.lines,
            c.lines_percent(),
            c.regions - c.regions_missed,
            c.regions,
            c.regions_percent(),
            c.functions - c.functions_missed,
            c.functions,
            c.functions_percent()
        )
    };
    let mut out = format!(
        "# {title}\n\ncounted ({}): {}\n\n",
        WORD_CODEC.join(", "),
        pct(&counted.coverage)
    );
    for (name, lo, hi, s) in subs {
        out.push_str(&format!("{name} (lines {lo}-{hi}): {}\n", pct(&s.coverage)));
    }
    out.push_str("\n## Lines never run\n\n");
    for &n in &counted.uncovered_lines {
        out.push_str(&format!("{n}\t[{}]\t{}\n", sub_of(n), line(n)));
    }
    out.push_str("\n## Regions never run\n\n");
    for &(ls, cs, le, ce) in &counted.uncovered_regions {
        out.push_str(&format!(
            "{ls}:{cs}-{le}:{ce}\t[{}]\t{}\n",
            sub_of(ls as usize),
            line(ls as usize)
        ));
    }
    out
}

/// A row of the summary table, for a target's crates or a part of its
/// generated code.
pub fn table_row(target: &str, what: &str, c: &Coverage) -> String {
    format!(
        "| `{target}` | {what} | {:.1} % ({}/{}) | {:.1} % ({}/{}) | {:.1} % ({}/{}) |\n",
        c.lines_percent(),
        c.lines - c.lines_missed,
        c.lines,
        c.regions_percent(),
        c.regions - c.regions_missed,
        c.regions,
        c.functions_percent(),
        c.functions - c.functions_missed,
        c.functions,
    )
}

/// The totals of `llvm-cov report` on one file ([`harness::coverage_totals`]).
pub fn report_totals(report: &str) -> Result<Coverage, String> {
    harness::coverage_totals(report)
        .ok_or_else(|| format!("llvm-cov report gave no totals:\n{report}"))
}
