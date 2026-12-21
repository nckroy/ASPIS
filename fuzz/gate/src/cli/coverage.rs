// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `coverage`: the coverage report a chunk's pull request reviews
//! (ADR 0068, rule 5; docs/design/call-language.md, "The gate for each
//! target", item 5, and "The harness").
//!
//! It does what `cargo fuzz coverage` does, but keeps everything under
//! `build/fuzz/`: `cargo fuzz coverage` writes under `fuzz/`, which is in
//! iCloud in the real checkout.
//!
//! 1. `cargo fuzz build -s none` with `RUSTFLAGS=-Cinstrument-coverage`
//!    and the fuzz build's backends
//!    ([`harness::CRYPTO_SHIPPED_BACKENDS`]), into
//!    `build/fuzz/target-coverage/`;
//! 2. each target's binary once over its seeds, regressions and corpus
//!    (`-runs=0`), writing `build/fuzz/coverage/<t>/raw/*.profraw`, with
//!    [`TIMEOUT_FACTOR`] times the target's timeout for each input;
//! 3. `llvm-profdata merge -sparse`, from the pinned `llvm-tools`
//!    component;
//! 4. `llvm-cov report` (`report.txt`), `export -summary-only`
//!    (`summary.json`) and `show -format=html` (`html/`), on the `src/`
//!    of the target's crates;
//! 5. the code generated into `OUT_DIR` that the target counts
//!    ([`generated`]): a whole file through `llvm-cov report`, or an
//!    `idl-kernel-` row's own module of `interfaces.rs`, counted from
//!    `llvm-cov show`'s line counts and `export`'s functions, each written
//!    to `generated-<part>.txt` with what it misses, and in `html/`;
//! 6. one table for all of them, a row for each target's crates and one
//!    for each part of its generated code, then each crate and each whole
//!    generated file over all the targets that count it, printed and
//!    written to `build/fuzz/coverage/summary.md`.
//!
//! Lines, regions and functions are counted. Branch coverage needs an
//! unstable `-Z` option, so it isn't.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use fuzz_gate::{
    Target,
    crypto_repo::vectors::json,
    harness::{self, Coverage},
};

use crate::{
    cargo,
    cli::generated::{self, GeneratedFile, Part},
    fail, fuzz_build, host, output, replay_dirs, root, run_cmd, selected,
};

/// How many times its target's timeout an input may take in the
/// instrumented replay. That timeout is sized for the fuzz build, and
/// `replay` and the runs that grow the corpus hold the inputs to it there.
/// The coverage build is slower: `crypto-differential`'s slowest input
/// took 2.5 times as long in it on an 18-core aarch64 Mac, and on CI's
/// runner its inputs took at least 5 times as long on average, and one
/// passed the timeout (the nightly of 2026-12-21). So this limit only
/// stops a hang.
const TIMEOUT_FACTOR: u32 = 10;

/// The coverage build's directory.
fn target_dir() -> PathBuf {
    fuzz_build().join("target-coverage")
}

/// The pinned toolchain's LLVM tools (`llvm-tools` in
/// rust-toolchain.toml).
fn llvm_tool(name: &str) -> PathBuf {
    let sysroot = output(
        Command::new("rustc")
            .args(["--print", "sysroot"])
            .current_dir(root()),
    );
    let p = Path::new(sysroot.trim())
        .join("lib/rustlib")
        .join(host())
        .join("bin")
        .join(name);
    if !p.is_file() {
        fail(format!(
            "{} is missing: rust-toolchain.toml's llvm-tools component provides it",
            p.display()
        ));
    }
    p
}

/// Builds every target with coverage instrumentation.
fn build() {
    run_cmd(
        cargo()
            .args(["fuzz", "build", "-s", "none", "--fuzz-dir", "fuzz"])
            .arg("--target-dir")
            .arg(target_dir())
            .env(
                "RUSTFLAGS",
                format!("-Cinstrument-coverage {}", harness::CRYPTO_SHIPPED_BACKENDS),
            ),
    );
}

/// `llvm-cov <sub> <bin> -instr-profile=<profdata>`.
fn llvm_cov(sub: &str, bin: &Path, profdata: &Path) -> Command {
    let mut c = Command::new(llvm_tool("llvm-cov"));
    c.arg(sub)
        .arg(bin)
        .arg(format!("-instr-profile={}", profdata.display()));
    c
}

/// What one target's coverage measured: its crates', and each part of the
/// generated code it counts, with the part's coverage or why there is
/// none.
struct Measured {
    crates: Coverage,
    generated: Vec<(Part, Result<Coverage, String>)>,
    /// The generated files' paths in the coverage build, by part.
    paths: Vec<Option<String>>,
}

/// What a failed replay's standard error says went wrong: the panic,
/// libFuzzer's report and the input it saved, or the last lines when it
/// has none of them.
fn why(stderr: &str) -> String {
    const SAYS: &[&str] = &[
        "panicked at",
        "ALARM:",
        "libFuzzer:",
        "Test unit written to",
    ];
    let lines: Vec<&str> = stderr.lines().collect();
    let said: Vec<&str> = lines
        .iter()
        .enumerate()
        .filter(|&(i, l)| {
            // A panic's message is on the line after its place.
            SAYS.iter().any(|s| l.contains(s)) || (i > 0 && lines[i - 1].contains("panicked at"))
        })
        .map(|(_, l)| *l)
        .collect();
    if said.is_empty() {
        lines[lines.len().saturating_sub(10)..].join("\n")
    } else {
        said.join("\n")
    }
}

/// One target's coverage, or why there is none.
fn one(t: &Target) -> Result<Measured, String> {
    let dir = fuzz_build().join("coverage").join(t.name);
    if dir.exists() {
        fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let raw = dir.join("raw");
    fs::create_dir_all(&raw).unwrap();
    let bin = target_dir().join(host()).join("release").join(t.name);
    let inputs = replay_dirs(t);
    if inputs.is_empty() {
        return Err("no seeds: run cargo xtask fuzz build".into());
    }
    let s = Command::new(&bin)
        .current_dir(root())
        .arg("-runs=0")
        .args(harness::libfuzzer_flags(t))
        // libFuzzer takes the last of a repeated flag.
        .arg(format!("-timeout={}", t.timeout_s * TIMEOUT_FACTOR))
        .arg(format!("-artifact_prefix={}/", dir.display()))
        .args(&inputs)
        .env("LLVM_PROFILE_FILE", raw.join("%m_%p.profraw"))
        .output()
        .map_err(|e| format!("{}: {e}", bin.display()))?;
    if !s.status.success() {
        return Err(format!(
            "the instrumented replay failed ({}); run cargo xtask fuzz replay {}\n{}",
            s.status,
            t.name,
            why(&String::from_utf8_lossy(&s.stderr))
        ));
    }
    let profraw: Vec<PathBuf> = fs::read_dir(&raw)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "profraw"))
        .collect();
    if profraw.is_empty() {
        return Err("the replay wrote no profile".into());
    }
    let profdata = dir.join("merged.profdata");
    let merged = Command::new(llvm_tool("llvm-profdata"))
        .args(["merge", "-sparse"])
        .args(&profraw)
        .arg("-o")
        .arg(&profdata)
        .status()
        .map_err(|e| e.to_string())?;
    if !merged.success() {
        return Err(format!("llvm-profdata merge failed: {merged}"));
    }
    let sources: Vec<PathBuf> = harness::coverage_dirs(t)
        .iter()
        .map(|d| root().join(d))
        .collect();
    let cov = |sub: &str, extra: &[&str]| {
        let mut c = llvm_cov(sub, &bin, &profdata);
        c.args(extra).args(&sources);
        c
    };
    let report = output(&mut cov("report", &["-show-branch-summary=false"]));
    fs::write(dir.join("report.txt"), &report).unwrap();
    let json = output(&mut cov("export", &["-summary-only"]));
    fs::write(dir.join("summary.json"), json).unwrap();
    let crates = harness::coverage_totals(&report)
        .ok_or_else(|| format!("llvm-cov report gave no totals:\n{report}"))?;
    // The generated code the target counts, in the files this build maps.
    let parts = generated::parts(t);
    let mut paths = Vec::new();
    let mut measured = Vec::new();
    if !parts.is_empty() {
        let all = output(llvm_cov("export", &bin, &profdata).arg("-summary-only"));
        let names = guarded(|| generated::export_filenames(&all));
        for p in parts {
            let path = names.clone().and_then(|n| generated::find(&n, p.file()));
            let c = path
                .clone()
                .and_then(|f| generated_part(&p, &f, &bin, &profdata, &dir));
            paths.push(path.ok());
            measured.push((p, c));
        }
    }
    let html = dir.join("html");
    let shown = cov(
        "show",
        &["-format=html", &format!("-output-dir={}", html.display())],
    )
    .args(paths.iter().flatten())
    .status()
    .map_err(|e| e.to_string())?;
    if !shown.success() {
        return Err(format!("llvm-cov show failed: {shown}"));
    }
    Ok(Measured {
        crates,
        generated: measured,
        paths,
    })
}

/// Runs `f`, which parses `llvm-cov`'s output with a reader that panics
/// on what it can't read, and gives the panic as an error.
fn guarded<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .map_err(|_| "llvm-cov's output couldn't be read".to_string())
}

/// One part of the generated code a target counts, in the file `file`: a
/// whole file through `llvm-cov report`, or a module through its line
/// counts and functions ([`generated::count_slice`]), written with what it
/// misses to `<dir>/generated-<part>.txt`.
fn generated_part(
    p: &Part,
    file: &str,
    bin: &Path,
    profdata: &Path,
    dir: &Path,
) -> Result<Coverage, String> {
    let Part::Module { path, .. } = p else {
        let report = output(
            llvm_cov("report", bin, profdata)
                .arg("-show-branch-summary=false")
                .arg(file),
        );
        fs::write(dir.join(format!("generated-{}.txt", p.slug())), &report).unwrap();
        return generated::report_totals(&report);
    };
    let src = fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let (lo, hi) = generated::module_lines(&src, path)
        .ok_or_else(|| format!("{file} has no module {}", path.join("::")))?;
    let subs = generated::submodules(&src, (lo, hi));
    let counted: Vec<(usize, usize)> = subs
        .iter()
        .filter(|(n, _, _)| generated::WORD_CODEC.contains(&n.as_str()))
        .map(|(_, a, b)| (*a, *b))
        .collect();
    if counted.is_empty() {
        return Err(format!(
            "{}'s module in {file} has none of {}",
            path.join("::"),
            generated::WORD_CODEC.join(", ")
        ));
    }
    let show = output(
        llvm_cov("show", bin, profdata)
            .args([
                "-show-line-counts",
                "-show-instantiations=false",
                "-use-color=false",
            ])
            .arg(file),
    );
    let export = output(
        llvm_cov("export", bin, profdata)
            .arg("-skip-expansions")
            .arg(file),
    );
    let (whole, by_sub) = guarded(|| {
        let lines = generated::line_counts(&show);
        let export = json::parse(&export);
        let by_sub: Vec<(String, usize, usize, generated::Slice)> = subs
            .iter()
            .map(|(n, a, b)| {
                let s = generated::count_slice(&lines, &export, file, &[(*a, *b)]);
                (n.clone(), *a, *b, s)
            })
            .collect();
        (
            generated::count_slice(&lines, &export, file, &counted),
            by_sub,
        )
    })?;
    let title = format!("{} in {file}, lines {lo}-{hi}", path.join("::"));
    fs::write(
        dir.join(format!("generated-{}.txt", p.slug())),
        generated::slice_report(&title, &src, &by_sub, &whole),
    )
    .unwrap();
    Ok(whole.coverage)
}

/// The coverage of `path`, a crate's `src/` or a generated file, over
/// every target in `covering`: their merged profiles, with all their
/// binaries, written to `build/fuzz/coverage/crates/<name>/report.txt`.
fn union(name: &str, path: &Path, covering: &[&Target]) -> Result<Coverage, String> {
    let dir = fuzz_build().join("coverage/crates").join(name);
    fs::create_dir_all(&dir).unwrap();
    let profdata = dir.join("merged.profdata");
    let merged = Command::new(llvm_tool("llvm-profdata"))
        .args(["merge", "-sparse"])
        .args(covering.iter().map(|t| {
            fuzz_build()
                .join("coverage")
                .join(t.name)
                .join("merged.profdata")
        }))
        .arg("-o")
        .arg(&profdata)
        .status()
        .map_err(|e| e.to_string())?;
    if !merged.success() {
        return Err(format!("llvm-profdata merge failed: {merged}"));
    }
    let bins = covering
        .iter()
        .map(|t| target_dir().join(host()).join("release").join(t.name));
    let mut cmd = Command::new(llvm_tool("llvm-cov"));
    cmd.arg("report");
    for (i, b) in bins.enumerate() {
        if i > 0 {
            cmd.arg("-object");
        }
        cmd.arg(b);
    }
    let report = output(
        cmd.arg(format!("-instr-profile={}", profdata.display()))
            .arg("-show-branch-summary=false")
            .arg(path),
    );
    fs::write(dir.join("report.txt"), &report).unwrap();
    harness::coverage_totals(&report)
        .ok_or_else(|| format!("llvm-cov report gave no totals:\n{report}"))
}

/// A crate table row: `what` over `covering`, or "not measured".
fn union_row(what: &str, name: &str, path: &Path, covering: &[&Target]) -> String {
    match union(name, path, covering) {
        Ok(v) => format!(
            "| {what} | {} | {:.1} % ({}/{}) | {:.1} % ({}/{}) | {:.1} % ({}/{}) |\n",
            covering.len(),
            v.lines_percent(),
            v.lines - v.lines_missed,
            v.lines,
            v.regions_percent(),
            v.regions - v.regions_missed,
            v.regions,
            v.functions_percent(),
            v.functions - v.functions_missed,
            v.functions,
        ),
        Err(e) => {
            eprintln!("xtask fuzz: coverage of {name}: {e}");
            format!("| {what} | {} | not measured | | |\n", covering.len())
        }
    }
}

/// Measures `targets`' coverage, and writes the summary table. It returns
/// the targets whose coverage, or a part of it, couldn't be measured.
pub fn coverage_of(targets: &[&'static Target]) -> Vec<&'static str> {
    build();
    let mut table =
        String::from("| Target | Crates | Lines | Regions | Functions |\n|---|---|---|---|---|\n");
    let mut failed = Vec::new();
    let mut partial = Vec::new();
    // Each whole generated file, by its path, with the targets that count
    // it.
    let mut whole: Vec<(String, &'static GeneratedFile, Vec<&Target>)> = Vec::new();
    for t in targets {
        match one(t) {
            Ok(m) => {
                let c = m.crates;
                eprintln!(
                    "xtask fuzz: coverage {}: lines {:.1} %, regions {:.1} %, functions {:.1} %",
                    t.name,
                    c.lines_percent(),
                    c.regions_percent(),
                    c.functions_percent()
                );
                let crates = harness::coverage_dirs(t)
                    .iter()
                    .map(|d| format!("`{d}`"))
                    .collect::<Vec<_>>()
                    .join(", ");
                table.push_str(&generated::table_row(t.name, &crates, &c));
                for ((p, g), path) in m.generated.iter().zip(&m.paths) {
                    match g {
                        Ok(c) => {
                            eprintln!(
                                "xtask fuzz: coverage {} of {}: lines {:.1} %, regions {:.1} %, functions {:.1} %",
                                t.name,
                                p.slug(),
                                c.lines_percent(),
                                c.regions_percent(),
                                c.functions_percent()
                            );
                            table.push_str(&generated::table_row(t.name, &p.label(), c));
                            if let (Part::Whole(f), Some(path)) = (p, path) {
                                match whole.iter_mut().find(|(q, _, _)| q == path) {
                                    Some((_, _, ts)) => ts.push(t),
                                    None => whole.push((path.clone(), f, vec![t])),
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("xtask fuzz: coverage {} of {}: {e}", t.name, p.slug());
                            table.push_str(&format!(
                                "| `{}` | {} | not measured | | |\n",
                                t.name,
                                p.label()
                            ));
                            partial.push(t.name);
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("xtask fuzz: coverage {}: {e}", t.name);
                table.push_str(&format!("| `{}` | | not measured | | |\n", t.name));
                failed.push(t.name);
            }
        }
    }
    // Each crate's coverage over every target that covers it: the
    // targets' profiles merged, and their binaries reported together.
    let mut crates: Vec<String> = targets
        .iter()
        .filter(|t| !failed.contains(&t.name))
        .flat_map(|t| harness::coverage_dirs(t))
        .collect();
    crates.sort();
    crates.dedup();
    table.push_str("\n| Crate | Targets | Lines | Regions | Functions |\n|---|---|---|---|---|\n");
    for c in &crates {
        let covering: Vec<&Target> = targets
            .iter()
            .copied()
            .filter(|t| !failed.contains(&t.name) && harness::coverage_dirs(t).contains(c))
            .collect();
        let name = c.trim_end_matches("/src").replace('/', "-");
        table.push_str(&union_row(
            &format!("`{c}`"),
            &name,
            &root().join(c),
            &covering,
        ));
    }
    // And each whole generated file's, likewise.
    for (path, f, covering) in &whole {
        table.push_str(&union_row(
            &Part::Whole(f).label(),
            &Part::Whole(f).slug(),
            Path::new(path),
            covering,
        ));
    }
    fs::create_dir_all(fuzz_build().join("coverage")).unwrap();
    let summary = fuzz_build().join("coverage/summary.md");
    fs::write(&summary, &table).unwrap();
    print!("{table}");
    eprintln!(
        "xtask fuzz: coverage reports in {}",
        fuzz_build().join("coverage").display()
    );
    for t in partial {
        if !failed.contains(&t) {
            failed.push(t);
        }
    }
    failed
}

/// `coverage [<target>...]`.
pub fn coverage(args: &[String]) {
    let targets: Vec<&'static Target> = if args.is_empty() {
        selected(None)
    } else {
        args.iter().flat_map(|a| selected(Some(a))).collect()
    };
    let failed = coverage_of(&targets);
    if !failed.is_empty() {
        fail(format!("coverage not measured: {}", failed.join(", ")));
    }
}
