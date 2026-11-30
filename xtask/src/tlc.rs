// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cargo xtask tlc [--nightly [--shard i/3]] [--list]`: the TLA+ specs in
//! `specs/`, checked with TLC (ADR 0068, rule 10; call-language
//! specification, "Model checking").
//!
//! - **The tools.** TLC v1.7.4's `tla2tools.jar`, fetched into `build/tla/`
//!   if missing and checked against its pinned SHA-256 before every run. A
//!   JRE, 11 or later, from `JAVA_HOME` or the path; CI uses the runner's
//!   Java 21.
//!   The JRE is a CI-only tool, outside ADR 0008, rule 4 (call-language
//!   specification, "Engine and tools").
//! - **Where it runs.** The specs are copied into `build/tla/run/` and
//!   checked there, so TLC's state files never land in `specs/`.
//! - **What it runs.** Per change, the per-change models, each with its own
//!   `.cfg` beside its spec, then trace validation: the `donation_traces`
//!   test of `crates/ksched`, the `endpoint_traces` and
//!   `eventcount_traces` tests of `crates/kipc` (C14), and the
//!   `pager_traces` test of `crates/kvm` (C15) write seeded traces of the
//!   Rust, and `SchedDonationTrace.tla`, `IpcEndpointTrace.tla`,
//!   `EventcountTrace.tla` and `PagerTrace.tla` check them step by step. `--nightly` runs the
//!   nightly in three shards, which [`NIGHTLY_MODELS`] assigns: shard 1 is
//!   the per-change models, trace validation with longer traces, and the
//!   cheaper nightly models; shard 2 is the costliest model, after C15's
//!   four, and shard 3 the next two.
//!   `--shard i/3` runs shard i alone, as each of `nightly.yml`'s `tlc`
//!   jobs does; without it, the three run in turn. Within a shard the
//!   nightly models run cheapest first, so a run past its budget is killed
//!   in its costliest. `--list` prints what the run would check, and exits.
//! - **Its budget.** 10 minutes per change, and 60 for each nightly shard,
//!   from that shard's start. A run past it is killed, and fails. So
//!   `--nightly` without `--shard` has up to 3 hours; on CI's runners it
//!   would take about 80 minutes. TLC uses at most min(4, cores / 2)
//!   workers, never `auto`, at low priority (`nice -n 10`), since other
//!   work shares the machine.

use crate::{build_dir, fail, root};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

const JAR_URL: &str = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar";
/// The release asset's SHA-256 (2,274,532 bytes). GitHub records no digest
/// for it; it was computed from the asset on 2026-11-26.
const JAR_SHA256: &str = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88";

/// The per-change models: (spec, config). Each config is `specs/<config>.cfg`.
const CI_MODELS: [(&str, &str); 17] = [
    ("SchedDonation", "SchedDonation"),
    ("SchedDonation", "SchedDonationTwo"),
    ("SchedDonation", "SchedDonationRefine"),
    ("SchedDonation", "SchedDonationDestroy"),
    ("SchedDonation", "SchedDonationSuspend"),
    // C14's queued sends and faults.
    ("SchedDonation", "SchedDonationQueue"),
    // C14's endpoints and eventcounts.
    ("IpcEndpoint", "IpcEndpoint"),
    ("IpcEndpoint", "IpcEndpointDestroy"),
    ("IpcEndpoint", "IpcEndpointLife"),
    ("Eventcount", "Eventcount"),
    ("Eventcount", "EventcountSets"),
    ("Eventcount", "EventcountSetsLife"),
    ("Eventcount", "EventcountBound"),
    // C15's pager protocol.
    ("Pager", "Pager"),
    ("Pager", "PagerDestroy"),
    ("Pager", "PagerLife"),
    // C15's snapshot clones and their shares.
    ("PagerShare", "PagerShare"),
];

/// The nightly's shards, each a job of `nightly.yml` on a runner of its
/// own, with a budget of its own.
const SHARDS: usize = 3;

/// The nightly models: (spec, config, shard), each in the one shard this
/// table names. Shard 1 runs the per-change models and trace validation
/// first. Within a shard, the models are listed cheapest first. The times
/// are on an Apple M-series machine with 4 workers, on 2026-11-28, and
/// on 2026-11-29 for C15's (specs/README.md, "Running them"); CI's runners
/// took 2.3 to 4.3 times
/// as long, and the shards are planned at 4.5 times, with a third of each
/// budget left free.
const NIGHTLY_MODELS: [(&str, &str, usize); 11] = [
    ("Eventcount", "EventcountSets.nightly", 1), // 26 s
    ("SchedDonation", "SchedDonationRefine.nightly", 1), // 40 s
    ("Eventcount", "EventcountBound.nightly", 1), // 74 s
    ("IpcEndpoint", "IpcEndpoint.nightly", 1),   // 123 s
    // C15's four, measured to completion on 2026-11-29: shard 2 then
    // takes 482 s there, so about 36 of its 60 minutes at 4.5 times
    // (specs/README.md). K78's cut is estimated to take
    // `PagerDestroy.nightly` to about 14 s; `PagerLife.nightly` leaves it
    // out, and takes less than before, unmeasured.
    ("PagerShare", "PagerShare.nightly", 2), // under 1 s
    ("Pager", "PagerDestroy.nightly", 2),    // 6 s; about 14 s with the cut
    ("Pager", "Pager.nightly", 2),           // 55 s
    ("Pager", "PagerLife.nightly", 2),       // 111 s; less without R's end
    ("SchedDonation", "SchedDonation.nightly", 2), // 309 s
    ("SchedDonation", "SchedDonationQueue.nightly", 3), // 154 s
    ("SchedDonation", "SchedDonationLive.nightly", 3), // 248 s
];

/// A trace validation: the crate and test that write the traces, the
/// environment variables that set where and how many, and the module the
/// traces are written as, which the trace spec of the same name without
/// its final `s` extends.
struct Traced {
    krate: &'static str,
    test: &'static str,
    out: &'static str,
    count: &'static str,
    steps: &'static str,
    module: &'static str,
}

static TRACED: [Traced; 4] = [
    Traced {
        krate: "ksched",
        test: "donation_traces",
        out: "KSCHED_TRACE_OUT",
        count: "KSCHED_TRACES",
        steps: "KSCHED_TRACE_STEPS",
        module: "SchedDonationTraces",
    },
    Traced {
        krate: "kipc",
        test: "endpoint_traces",
        out: "KIPC_TRACE_OUT_EP",
        count: "KIPC_TRACES",
        steps: "KIPC_TRACE_STEPS",
        module: "IpcEndpointTraces",
    },
    Traced {
        krate: "kipc",
        test: "eventcount_traces",
        out: "KIPC_TRACE_OUT_EC",
        count: "KIPC_TRACES",
        steps: "KIPC_TRACE_STEPS",
        module: "EventcountTraces",
    },
    // C15's pager protocol.
    Traced {
        krate: "kvm",
        test: "pager_traces",
        out: "KVM_TRACE_OUT",
        count: "KVM_TRACES",
        steps: "KVM_TRACE_STEPS",
        module: "PagerTraces",
    },
];

/// The traces of the Rust that trace validation checks, per change and
/// nightly, and their steps; nightly's are longer.
const TRACES: u64 = 100;
const TRACE_STEPS: u64 = 80;
const NIGHTLY_TRACE_STEPS: u64 = 200;

/// One thing a run checks: a model, or a trace validation.
#[derive(Clone, Copy)]
enum Step {
    Model(&'static str, &'static str),
    Trace(&'static Traced),
}

/// A run: per change, or nightly shard i.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Part {
    PerChange,
    Shard(usize),
}

impl Part {
    fn name(self) -> String {
        match self {
            Part::PerChange => "per change".into(),
            Part::Shard(i) => format!("nightly shard {i}/{SHARDS}"),
        }
    }

    fn budget(self) -> Duration {
        Duration::from_secs(match self {
            Part::PerChange => 600,
            Part::Shard(_) => 3600,
        })
    }

    fn trace_steps(self) -> u64 {
        match self {
            Part::PerChange => TRACE_STEPS,
            Part::Shard(_) => NIGHTLY_TRACE_STEPS,
        }
    }

    /// What it checks, in order.
    fn steps(self) -> Vec<Step> {
        let mut steps = vec![];
        if matches!(self, Part::PerChange | Part::Shard(1)) {
            steps.extend(CI_MODELS.iter().map(|&(spec, cfg)| Step::Model(spec, cfg)));
            steps.extend(TRACED.iter().map(Step::Trace));
        }
        if let Part::Shard(i) = self {
            steps.extend(
                NIGHTLY_MODELS
                    .iter()
                    .filter(|m| m.2 == i)
                    .map(|&(spec, cfg, _)| Step::Model(spec, cfg)),
            );
        }
        steps
    }
}

/// `--shard i/n`'s shard i. The shards are [`NIGHTLY_MODELS`]'s, so n must
/// be their number.
fn parse_shard(spec: &str) -> Result<usize, String> {
    let bad = || format!("--shard {spec}: give i/{SHARDS}, 1 <= i <= {SHARDS}");
    let (i, n) = spec.split_once('/').ok_or_else(bad)?;
    let (i, n): (usize, usize) = (i.parse().map_err(|_| bad())?, n.parse().map_err(|_| bad())?);
    if n != SHARDS || i == 0 || i > n {
        return Err(bad());
    }
    Ok(i)
}

/// The runs that `--nightly` and `--shard` select.
fn parts(nightly: bool, shard: Option<usize>) -> Vec<Part> {
    match (nightly, shard) {
        (false, _) => vec![Part::PerChange],
        (true, Some(i)) => vec![Part::Shard(i)],
        (true, None) => (1..=SHARDS).map(Part::Shard).collect(),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The jar, fetched if missing, and checked.
fn jar() -> PathBuf {
    let dir = build_dir().join("tla");
    fs::create_dir_all(&dir).unwrap();
    let jar = dir.join("tla2tools.jar");
    if !jar.exists() {
        eprintln!("xtask: fetching {JAR_URL}");
        let part = dir.join("tla2tools.jar.part");
        let ok = Command::new("curl")
            .args(["-fsSL", "--retry", "3", "-o"])
            .arg(&part)
            .arg(JAR_URL)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            let _ = fs::remove_file(&part);
            fail("couldn't fetch tla2tools.jar");
        }
        fs::rename(&part, &jar).unwrap();
    }
    let got = sha256_hex(&fs::read(&jar).unwrap());
    if got != JAR_SHA256 {
        let _ = fs::remove_file(&jar);
        fail(format!(
            "tla2tools.jar's SHA-256 is {got}, not the pinned {JAR_SHA256}: deleted"
        ));
    }
    jar
}

/// The JRE, version 11 or later.
fn java() -> PathBuf {
    let java = std::env::var_os("JAVA_HOME")
        .map(|h| Path::new(&h).join("bin/java"))
        .filter(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from("java"));
    let out = Command::new(&java)
        .arg("-version")
        .output()
        .unwrap_or_else(|e| fail(format!("{}: {e}", java.display())));
    // `java -version` writes to stderr: `openjdk version "21.0.13" ...`.
    let text = String::from_utf8_lossy(&out.stderr);
    let major = text
        .split('"')
        .nth(1)
        .and_then(|v| v.split('.').next())
        .and_then(|m| m.parse::<u32>().ok())
        .unwrap_or(0);
    if major < 11 {
        fail(format!(
            "TLC needs Java 11 or later; found: {}",
            text.trim()
        ));
    }
    java
}

/// The specs' files, from git where it can (iCloud's conflict copies, with
/// spaces in their names, are never listed), else from the directory.
fn spec_files() -> Vec<PathBuf> {
    let listed = Command::new("git")
        .args([
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "specs",
        ])
        .current_dir(root())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    let mut files: Vec<PathBuf> = match listed {
        Some(text) => text.lines().map(|l| root().join(l)).collect(),
        None => fs::read_dir(root().join("specs"))
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect(),
    };
    files.retain(|p| {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or(" ");
        !name.contains(' ') && (name.ends_with(".tla") || name.ends_with(".cfg")) && p.exists()
    });
    files.sort();
    files
}

/// Workers: min(4, cores / 2), at least 1.
fn workers() -> usize {
    let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
    (cores / 2).clamp(1, 4)
}

/// Runs `cmd` with its output in `log`, killing it at `deadline`. Returns
/// whether it succeeded.
fn run_until(mut cmd: Command, log: &Path, deadline: Instant) -> bool {
    let out = fs::File::create(log).unwrap();
    let err = out.try_clone().unwrap();
    let mut child = cmd
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .unwrap_or_else(|e| fail(format!("{cmd:?}: {e}")));
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.success();
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            eprintln!("xtask: past the TLC budget: killed");
            return false;
        }
        sleep(Duration::from_millis(200));
    }
}

/// A command at low priority, where `nice` exists.
fn niced(program: &Path) -> Command {
    if Command::new("nice")
        .args(["-n", "10", "true"])
        .status()
        .is_ok_and(|s| s.success())
    {
        let mut c = Command::new("nice");
        c.args(["-n", "10"]).arg(program);
        c
    } else {
        Command::new(program)
    }
}

/// The lines of a TLC log worth showing.
fn summary(log: &Path) -> String {
    let text = fs::read_to_string(log).unwrap_or_default();
    text.lines()
        .filter(|l| {
            (l.contains("distinct states found") && !l.starts_with("Progress"))
                || l.starts_with("Error")
                || l.contains("is violated")
                || l.starts_with("Finished in")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// From a TLC log: the initial states, and the distinct states found.
fn state_counts(log: &Path) -> Option<(u64, u64)> {
    let text = fs::read_to_string(log).ok()?;
    let number = |line: &str, before: &str| -> Option<u64> {
        let head = line.split(before).next()?;
        head.split_whitespace()
            .last()?
            .replace(',', "")
            .parse()
            .ok()
    };
    let init = text
        .lines()
        .find(|l| l.starts_with("Finished computing initial states"))
        .and_then(|l| number(l, " distinct states generated"))?;
    let found = text
        .lines()
        .rfind(|l| l.contains("distinct states found") && !l.starts_with("Progress"))
        .and_then(|l| number(l, " distinct states found"))?;
    Some((init, found))
}

fn tlc(java: &Path, jar: &Path, dir: &Path, spec: &str, cfg: &str, deadlock_ok: bool) -> Command {
    let mut c = niced(java);
    c.current_dir(dir)
        .arg("-XX:+UseParallelGC")
        .arg("-cp")
        .arg(jar)
        .arg("tlc2.TLC")
        .args(["-workers", &workers().to_string(), "-cleanup"]);
    if deadlock_ok {
        c.arg("-deadlock");
    }
    c.args(["-config", &format!("{cfg}.cfg"), &format!("{spec}.tla")]);
    c
}

const USAGE: &str = "usage: cargo xtask tlc [--nightly [--shard i/3]] [--list]";

/// `cargo xtask tlc` with its options.
pub fn run(args: &[String]) {
    let (mut nightly, mut shard, mut list) = (false, None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--nightly" => nightly = true,
            "--list" => list = true,
            "--shard" => {
                let spec = it.next().unwrap_or_else(|| fail(USAGE));
                shard = Some(parse_shard(spec).unwrap_or_else(|e| fail(e)));
            }
            _ => fail(USAGE),
        }
    }
    if shard.is_some() && !nightly {
        fail("--shard is for --nightly");
    }
    let parts = parts(nightly, shard);
    if list {
        for part in parts {
            for step in part.steps() {
                match step {
                    Step::Model(spec, cfg) => println!("{}: {cfg}.cfg ({spec}.tla)", part.name()),
                    Step::Trace(tr) => println!(
                        "{}: trace validation of {}, {TRACES} traces of {} steps",
                        part.name(),
                        tr.module.trim_end_matches('s'),
                        part.trace_steps()
                    ),
                }
            }
        }
        return;
    }
    check(&parts);
}

fn check(parts: &[Part]) {
    let start = Instant::now();
    let jar = jar();
    let java = java();
    let dir = build_dir().join("tla/run");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for f in spec_files() {
        fs::copy(&f, dir.join(f.file_name().unwrap())).unwrap();
    }
    let mut failed = vec![];
    for &part in parts {
        // Each part's budget runs from its own start.
        let p0 = Instant::now();
        let deadline = p0 + part.budget();
        for step in part.steps() {
            match step {
                Step::Model(spec, cfg) => {
                    let t0 = Instant::now();
                    let log = dir.join(format!("{cfg}.log"));
                    // Terminal states are legal in these models: every
                    // thread may be blocked or stranded.
                    let ok = run_until(tlc(&java, &jar, &dir, spec, cfg, true), &log, deadline);
                    eprintln!(
                        "xtask: TLC {cfg}: {} in {:.0?}\n{}",
                        if ok { "passed" } else { "FAILED" },
                        t0.elapsed(),
                        summary(&log)
                    );
                    if !ok {
                        failed.push(cfg.to_string());
                    }
                }
                // Trace validation: traces of the Rust, then TLC over them.
                Step::Trace(tr) => {
                    if let Err(why) = validate(&java, &jar, &dir, tr, part.trace_steps(), deadline)
                    {
                        failed.push(why);
                    }
                }
            }
        }
        eprintln!(
            "xtask: TLC {} done in {:.0?} (budget {:.0?})",
            part.name(),
            p0.elapsed(),
            part.budget()
        );
    }
    if failed.is_empty() {
        eprintln!("xtask: TLC passed in {:.0?}", start.elapsed());
    } else {
        fail(format!("TLC failed: {}", failed.join(", ")));
    }
}

/// Writes `tr`'s traces and checks them with its trace spec. Returns what
/// failed, if anything.
fn validate(
    java: &Path,
    jar: &Path,
    dir: &Path,
    tr: &Traced,
    steps: u64,
    deadline: Instant,
) -> Result<(), String> {
    let t0 = Instant::now();
    let spec = tr.module.trim_end_matches('s');
    let traces = dir.join(format!("{}.tla", tr.module));
    let mut test = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    test.current_dir(root())
        .args([
            "test", "--locked", "--quiet", "-p", tr.krate, "--test", tr.test,
        ])
        .env(tr.out, &traces)
        .env(tr.count, TRACES.to_string())
        .env(tr.steps, steps.to_string());
    let log = dir.join(format!("{}-build.log", tr.test));
    if !run_until(test, &log, deadline) || !traces.exists() {
        eprintln!("{}", fs::read_to_string(&log).unwrap_or_default());
        return Err(format!("writing {}", tr.module));
    }
    let log = dir.join(format!("{spec}.log"));
    // Deadlock checking stays on: a step the spec doesn't allow deadlocks.
    let ran = run_until(tlc(java, jar, dir, spec, spec, false), &log, deadline);
    // TLC passes a model with no initial state, so the run must have
    // started every trace, and visited at least one state of each.
    let counted = state_counts(&log);
    let ok = ran && counted.is_some_and(|(init, found)| init == TRACES && found >= TRACES);
    if ran && !ok {
        eprintln!(
            "xtask: trace validation of {spec} checked {counted:?} (initial, distinct) states, not {TRACES} traces"
        );
    }
    eprintln!(
        "xtask: TLC trace validation of {spec}: {} in {:.0?}\n{}",
        if ok { "passed" } else { "FAILED" },
        t0.elapsed(),
        summary(&log)
    );
    if ok {
        Ok(())
    } else {
        Err(format!("trace validation of {spec}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The models each part checks, by config.
    fn models(part: Part) -> Vec<&'static str> {
        part.steps()
            .into_iter()
            .filter_map(|s| match s {
                Step::Model(_, cfg) => Some(cfg),
                Step::Trace(_) => None,
            })
            .collect()
    }

    #[test]
    fn shard_parses() {
        assert_eq!(parse_shard("1/3"), Ok(1));
        assert_eq!(parse_shard("3/3"), Ok(3));
        for bad in ["0/3", "4/3", "1/2", "2/4", "1", "a/3", "1/3/3", ""] {
            assert!(parse_shard(bad).is_err(), "{bad}");
        }
    }

    /// Every nightly model is in exactly one shard, every shard has one,
    /// and only shard 1 runs the per-change models and trace validation.
    #[test]
    fn nightly_models_in_one_shard_each() {
        let shards: Vec<Part> = parts(true, None);
        assert_eq!(shards.len(), SHARDS);
        for &(_, cfg, _) in &NIGHTLY_MODELS {
            let holders = shards.iter().filter(|&&p| models(p).contains(&cfg)).count();
            assert_eq!(holders, 1, "{cfg} is in {holders} shards");
        }
        for &p in &shards {
            assert!(
                NIGHTLY_MODELS.iter().any(|m| Part::Shard(m.2) == p),
                "{} has no nightly model",
                p.name()
            );
            let traces = p
                .steps()
                .iter()
                .filter(|s| matches!(s, Step::Trace(_)))
                .count();
            let per_change = CI_MODELS
                .iter()
                .filter(|m| models(p).contains(&m.1))
                .count();
            let first = p == Part::Shard(1);
            assert_eq!(traces, if first { TRACED.len() } else { 0 });
            assert_eq!(per_change, if first { CI_MODELS.len() } else { 0 });
        }
        assert_eq!(parts(false, None), [Part::PerChange]);
        assert_eq!(parts(true, Some(2)), [Part::Shard(2)]);
    }

    /// Every model config in `specs/` is run, per change or in a shard,
    /// or is a trace validation's; and every listed one exists.
    #[test]
    fn every_config_is_run() {
        let traces: Vec<String> = TRACED
            .iter()
            .map(|t| t.module.trim_end_matches('s').to_string())
            .collect();
        let listed: Vec<&str> = CI_MODELS
            .iter()
            .map(|m| m.1)
            .chain(NIGHTLY_MODELS.iter().map(|m| m.1))
            .collect();
        for f in spec_files() {
            let name = f.file_name().unwrap().to_str().unwrap();
            let Some(cfg) = name.strip_suffix(".cfg") else {
                continue;
            };
            assert!(
                listed.contains(&cfg) || traces.iter().any(|t| t == cfg),
                "specs/{name} is in no run"
            );
        }
        for (spec, cfg) in CI_MODELS
            .iter()
            .copied()
            .chain(NIGHTLY_MODELS.iter().map(|m| (m.0, m.1)))
        {
            assert!(
                root().join(format!("specs/{cfg}.cfg")).exists(),
                "{cfg}.cfg"
            );
            assert!(
                root().join(format!("specs/{spec}.tla")).exists(),
                "{spec}.tla"
            );
        }
    }
}
