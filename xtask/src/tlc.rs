// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cargo xtask tlc [--nightly] [--shard i/3] [--list]`: the TLA+ specs in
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
//!   `.cfg` beside its spec, and trace validation: the `donation_traces`
//!   test of `crates/ksched`, the `endpoint_traces` and
//!   `eventcount_traces` tests of `crates/kipc` (C14), and the
//!   `pager_traces` and `share_traces` tests of `crates/kvm` (C15, C16),
//!   the `job_traces` test of `crates/kjob` (C16) and the `cache_traces`
//!   test of `crates/call` (C18) write seeded traces of the Rust, and
//!   `SchedDonationTrace.tla`, `IpcEndpointTrace.tla`,
//!   `EventcountTrace.tla`, `PagerTrace.tla`, `PagerShareTrace.tla`,
//!   `JobTrace.tla` and `ReplyCacheTrace.tla` check them step by step.
//! - **The per-change shards** (C16). [`CI_MODELS`] and [`TRACED`] put
//!   each per-change model and trace validation in one of three shards,
//!   which `ci.yml`'s `tlc` job runs as parallel jobs: `--shard i/3` runs
//!   shard i alone. Without `--shard`, the three run in turn, so
//!   `cargo xtask tlc` still checks every per-change model.
//! - **The nightly shards.** `--nightly` runs the nightly in three shards:
//!   nightly shard i runs per-change shard i, its traces 200 steps long,
//!   then the nightly models [`NIGHTLY_MODELS`] assigns it, cheapest first,
//!   or an unmeasured one last, so a run past its budget is killed in its
//!   costliest. `--nightly --shard i/3` runs nightly shard i alone, as each
//!   of `nightly.yml`'s `tlc` jobs does. `--list` prints what the run would
//!   check, and exits.
//! - **Its budget.** 10 minutes for each per-change shard, and 60 for each
//!   nightly shard, each from that shard's start. A run past it is killed,
//!   and fails. So `cargo xtask tlc` without `--shard` has up to 30
//!   minutes, and `--nightly` without `--shard` up to 3 hours. TLC uses at
//!   most min(4, cores / 2) workers, never `auto`, at low priority
//!   (`nice -n 10`), since other work shares the machine.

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

/// The per-change shards, each a job of `ci.yml`'s `tlc` matrix on a
/// runner of its own, with a budget of its own (C16).
const CI_SHARDS: usize = 3;

/// The per-change models: (spec, config, shard). Each config is
/// `specs/<config>.cfg`. The shards are planned from main's CI run
/// 46354705047 and the Apple M-series machine's times, each
/// at 4.5 times the latter, or CI's own where that is longer, within
/// 400 s, a third of the 10-minute budget left free: on 2026-11-29 the
/// shards took 48, 41 and 36 s on that machine, so about 225, 205 and
/// 200 s on CI; with C16's job models, on 2026-11-30, they took 50, 62
/// and 65 s, so about 225, 280 and 295 s; with C16's raw revokes
/// and untyped pages, on 2026-12-01, 72, 75 and 58 s, so about 325, 340
/// and 260 s, each local total within 88 s (specs/README.md, "Running
/// them"). C18's reply cache adds about 10 s there,
/// so about 45 s, to shard 3, and C19a's gives to the store about 14 s, so
/// about 65 s: shard 3 is then at about 88 s, an estimate from a busy
/// machine's ratio. C18's passive server adds about 12 s there, so about
/// 55 s, to shard 1, which was the shortest.
const CI_MODELS: [(&str, &str, usize); 30] = [
    // Shard 1: the costliest donation models, 212 s on CI and 48 s on the
    // M-series machine.
    ("SchedDonation", "SchedDonation", 1),
    ("SchedDonation", "SchedDonationRefine", 1),
    ("SchedDonation", "SchedDonationSuspend", 1),
    // C16's raw revokes of pieces, 23 s.
    ("Job", "JobRevoke", 1),
    // C18's passive server and its guardian: safety, then liveness, about
    // 12 s together.
    ("PassiveGuardian", "PassiveGuardian", 1),
    ("PassiveGuardian", "PassiveGuardianLife", 1),
    // Shard 2: the other donation models, C14's queued sends and faults
    // among them, and C14's endpoints, 135 s on CI and 41 s on the
    // M-series machine.
    ("SchedDonation", "SchedDonationTwo", 2),
    ("SchedDonation", "SchedDonationDestroy", 2),
    ("SchedDonation", "SchedDonationQueue", 2),
    ("IpcEndpoint", "IpcEndpoint", 2),
    ("IpcEndpoint", "IpcEndpointDestroy", 2),
    ("IpcEndpoint", "IpcEndpointLife", 2),
    // C16's stops and resumes, 2 s, and the jobs' liveness, 28 s with
    // C16's untyped page.
    ("Job", "JobStop", 2),
    ("Job", "JobLife", 2),
    // C16's memory requests, each about 1 s, here rather than in shard 3,
    // which their trace validation joins.
    ("MemoryRequest", "MemoryRequest", 2),
    ("MemoryRequest", "MemoryRequestEnd", 2),
    ("MemoryRequest", "MemoryRequestLife", 2),
    // Shard 3: C14's eventcounts, C15's pager protocol and snapshot
    // clones, and every trace validation, 92 s on CI before C16's
    // PagerShareTrace, and 36 s on the M-series machine with it.
    ("Eventcount", "Eventcount", 3),
    ("Eventcount", "EventcountSets", 3),
    ("Eventcount", "EventcountSetsLife", 3),
    ("Eventcount", "EventcountBound", 3),
    ("Pager", "Pager", 3),
    ("Pager", "PagerDestroy", 3),
    ("Pager", "PagerLife", 3),
    ("PagerShare", "PagerShare", 3),
    // C16's accounts and ends, 20 s with its one page and one
    // untyped page, and 1.7 times that with C19a's gives to the store.
    ("Job", "Job", 3),
    // C16's negative test of JobTrace's raw-revoke labels, a few
    // states, under 1 s.
    ("JobTraceReject", "JobTraceReject", 3),
    // C18's reply cache: 5 s, then under 1 s and 1 s.
    ("ReplyCache", "ReplyCache", 3),
    ("ReplyCache", "ReplyCacheOneWay", 3),
    ("ReplyCache", "ReplyCacheLife", 3),
];

/// The nightly's shards, each a job of `nightly.yml` on a runner of its
/// own, with a budget of its own. Nightly shard i runs per-change shard i
/// first.
const NIGHTLY_SHARDS: usize = 3;

/// The nightly models: (spec, config, shard), each in the one shard this
/// table names, after that shard's per-change models and traces. Within
/// a shard, the models are listed cheapest first, but for `Job.nightly`
/// and `ReplyCache.nightly`, not yet measured, which run last in their
/// shards. The times are on an
/// Apple M-series machine with 4 workers, on 2026-11-28, and on
/// 2026-11-29 for C15's (specs/README.md, "Running them"); CI's runners
/// took 2.3 to 4.3 times as long, and the shards are planned at 4.5
/// times, with a third of each budget left free: about 34, 34 and 35
/// minutes, with the per-change shard each starts with as measured on
/// 2026-12-01, and C16's
/// `MemoryRequest.nightly` (shard 1) and `Job.nightly` (shard 2) and C18's
/// `ReplyCache.nightly` (shard 3), which are unmeasured.
const NIGHTLY_MODELS: [(&str, &str, usize); 14] = [
    ("Eventcount", "EventcountSets.nightly", 1), // 26 s
    ("SchedDonation", "SchedDonationRefine.nightly", 1), // 40 s
    ("Eventcount", "EventcountBound.nightly", 1), // 74 s
    // Moved from shard 2 with C16's split, so shard 2, which now starts
    // with per-change shard 2, keeps a third of its budget free.
    ("Pager", "PagerLife.nightly", 1), // 111 s; less without R's end
    ("IpcEndpoint", "IpcEndpoint.nightly", 1), // 123 s
    // C16's: unmeasured (specs/README.md). Four threads and two pages.
    ("MemoryRequest", "MemoryRequest.nightly", 1),
    // C15's other three, measured to completion on 2026-11-29. K78's cut
    // is estimated to take `PagerDestroy.nightly` to about 14 s.
    ("PagerShare", "PagerShare.nightly", 2), // under 1 s
    ("Pager", "PagerDestroy.nightly", 2),    // 6 s; about 14 s with the cut
    ("Pager", "Pager.nightly", 2),           // 55 s
    ("SchedDonation", "SchedDonation.nightly", 2), // 309 s
    // C16's: unmeasured (specs/README.md). Three pages, one page of
    // root-job untyped memory and two threads: J2's thread is the
    // per-change Job.cfg's. Its constants grew late in C16, so it
    // runs last, where a blow-up can't starve the models before it; the
    // first nightly after C16 merges measures it.
    ("Job", "Job.nightly", 2),
    ("SchedDonation", "SchedDonationQueue.nightly", 3), // 154 s
    ("SchedDonation", "SchedDonationLive.nightly", 3),  // 248 s
    // C18's: unmeasured (specs/README.md), about 45 s by its parts. Last,
    // where a blow-up can't starve the models before it.
    ("ReplyCache", "ReplyCache.nightly", 3),
];

/// A trace validation: the crate and test that write the traces, the
/// environment variables that set where and how many, the module the
/// traces are written as, which the trace spec of the same name without
/// its final `s` extends, and its per-change shard.
struct Traced {
    krate: &'static str,
    test: &'static str,
    out: &'static str,
    count: &'static str,
    steps: &'static str,
    module: &'static str,
    shard: usize,
}

static TRACED: [Traced; 8] = [
    Traced {
        krate: "ksched",
        test: "donation_traces",
        out: "KSCHED_TRACE_OUT",
        count: "KSCHED_TRACES",
        steps: "KSCHED_TRACE_STEPS",
        module: "SchedDonationTraces",
        shard: 3,
    },
    Traced {
        krate: "kipc",
        test: "endpoint_traces",
        out: "KIPC_TRACE_OUT_EP",
        count: "KIPC_TRACES",
        steps: "KIPC_TRACE_STEPS",
        module: "IpcEndpointTraces",
        shard: 3,
    },
    Traced {
        krate: "kipc",
        test: "eventcount_traces",
        out: "KIPC_TRACE_OUT_EC",
        count: "KIPC_TRACES",
        steps: "KIPC_TRACE_STEPS",
        module: "EventcountTraces",
        shard: 3,
    },
    // C15's pager protocol.
    Traced {
        krate: "kvm",
        test: "pager_traces",
        out: "KVM_TRACE_OUT",
        count: "KVM_TRACES",
        steps: "KVM_TRACE_STEPS",
        module: "PagerTraces",
        shard: 3,
    },
    // C15's snapshot clones and their shares, whose trace validation C16
    // took on (specs/README.md).
    Traced {
        krate: "kvm",
        test: "share_traces",
        out: "KVM_SHARE_TRACE_OUT",
        count: "KVM_TRACES",
        steps: "KVM_TRACE_STEPS",
        module: "PagerShareTraces",
        shard: 3,
    },
    // C16's jobs: accounts, pieces, stops and ends.
    Traced {
        krate: "kjob",
        test: "job_traces",
        out: "KJOB_TRACE_OUT",
        count: "KJOB_TRACES",
        steps: "KJOB_TRACE_STEPS",
        module: "JobTraces",
        shard: 3,
    },
    // C16's memory requests.
    Traced {
        krate: "kvm",
        test: "memreq_traces",
        out: "KVM_MEMREQ_TRACE_OUT",
        count: "KVM_TRACES",
        steps: "KVM_TRACE_STEPS",
        module: "MemoryRequestTraces",
        shard: 3,
    },
    // C18's reply cache.
    Traced {
        krate: "aspis-call",
        test: "cache_traces",
        out: "CALL_TRACE_OUT",
        count: "CALL_TRACES",
        steps: "CALL_TRACE_STEPS",
        module: "ReplyCacheTraces",
        shard: 3,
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

/// A run: per-change shard i, or nightly shard i.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Part {
    PerChange(usize),
    Nightly(usize),
}

impl Part {
    fn name(self) -> String {
        match self {
            Part::PerChange(i) => format!("per-change shard {i}/{CI_SHARDS}"),
            Part::Nightly(i) => format!("nightly shard {i}/{NIGHTLY_SHARDS}"),
        }
    }

    fn budget(self) -> Duration {
        Duration::from_secs(match self {
            Part::PerChange(_) => 600,
            Part::Nightly(_) => 3600,
        })
    }

    fn trace_steps(self) -> u64 {
        match self {
            Part::PerChange(_) => TRACE_STEPS,
            Part::Nightly(_) => NIGHTLY_TRACE_STEPS,
        }
    }

    /// What it checks, in order: per-change shard i's models, then its
    /// trace validations, then, nightly, shard i's nightly models.
    fn steps(self) -> Vec<Step> {
        let (Part::PerChange(i) | Part::Nightly(i)) = self;
        let mut steps: Vec<Step> = CI_MODELS
            .iter()
            .filter(|m| m.2 == i)
            .map(|&(spec, cfg, _)| Step::Model(spec, cfg))
            .collect();
        steps.extend(TRACED.iter().filter(|t| t.shard == i).map(Step::Trace));
        if let Part::Nightly(i) = self {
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

/// `--shard i/n`'s shard i, where n is the number of shards of the run
/// it selects: [`CI_SHARDS`] per change, [`NIGHTLY_SHARDS`] nightly.
pub fn parse_shard(spec: &str, shards: usize) -> Result<usize, String> {
    let bad = || format!("--shard {spec}: give i/{shards}, 1 <= i <= {shards}");
    let (i, n) = spec.split_once('/').ok_or_else(bad)?;
    let (i, n): (usize, usize) = (i.parse().map_err(|_| bad())?, n.parse().map_err(|_| bad())?);
    if n != shards || i == 0 || i > n {
        return Err(bad());
    }
    Ok(i)
}

/// The runs that `--nightly` and `--shard` select: one shard, or every
/// shard in turn.
fn parts(nightly: bool, shard: Option<usize>) -> Vec<Part> {
    match (nightly, shard) {
        (false, Some(i)) => vec![Part::PerChange(i)],
        (false, None) => (1..=CI_SHARDS).map(Part::PerChange).collect(),
        (true, Some(i)) => vec![Part::Nightly(i)],
        (true, None) => (1..=NIGHTLY_SHARDS).map(Part::Nightly).collect(),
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

/// From a TLC log's text: the number variables of the last state it
/// prints, such as `i = 129, k = 78`. In a trace spec these are the trace
/// and the state in it that no step of the spec follows. CI keeps no log,
/// so a failed validation prints them.
fn last_place(text: &str) -> Option<String> {
    let at = text.rfind("\nState ")? + 1;
    let place: Vec<&str> = text[at..]
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.strip_prefix("/\\ "))
        .filter(|l| {
            l.split_once(" = ")
                .is_some_and(|(_, v)| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect();
    (!place.is_empty()).then(|| place.join(", "))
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

/// The most heap Java may use for one run: 8 GiB.
const MAX_HEAP: u64 = 8 << 30;

/// The option that limits Java's heap: the smaller of half the machine's
/// memory and [`MAX_HEAP`].
///
/// Half the memory, not Java's default quarter: the nightly's JobTraces
/// module, 100 traces of 200 steps, needs more than 3 GiB of heap, and
/// ran out with a quarter of a CI runner's 16 GiB. No more than 8 GiB,
/// which is what those runners give: Java lets its heap grow toward the
/// limit rather than collect more often, so with half of a 128 GiB Mac's
/// memory as the limit, two runs grew to 24 GiB, on a machine that other
/// work shares.
///
/// Where the memory isn't known, Java takes half of what it finds.
fn heap_limit(memory: Option<u64>) -> String {
    match memory {
        Some(m) if m / 2 > MAX_HEAP => format!("-Xmx{}m", MAX_HEAP >> 20),
        _ => "-XX:MaxRAMPercentage=50".into(),
    }
}

/// The machine's memory in octets, from Linux's `/proc/meminfo` or macOS's
/// `sysctl`.
fn machine_memory() -> Option<u64> {
    if let Ok(info) = fs::read_to_string("/proc/meminfo") {
        let kib = info.lines().find_map(|l| l.strip_prefix("MemTotal:"))?;
        let kib: u64 = kib.trim().strip_suffix("kB")?.trim().parse().ok()?;
        return Some(kib << 10);
    }
    let out = Command::new("sysctl").args(["-n", "hw.memsize"]).output();
    String::from_utf8(out.ok()?.stdout)
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn tlc(java: &Path, jar: &Path, dir: &Path, spec: &str, cfg: &str, deadlock_ok: bool) -> Command {
    let mut c = niced(java);
    c.current_dir(dir)
        .arg("-XX:+UseParallelGC")
        .arg(heap_limit(machine_memory()))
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

const USAGE: &str = "usage: cargo xtask tlc [--nightly] [--shard i/3] [--list]";

/// `cargo xtask tlc` with its options.
pub fn run(args: &[String]) {
    let (mut nightly, mut shard, mut list) = (false, None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--nightly" => nightly = true,
            "--list" => list = true,
            "--shard" => shard = Some(it.next().unwrap_or_else(|| fail(USAGE)).clone()),
            _ => fail(USAGE),
        }
    }
    // The shard's number is checked against the run's own count.
    let shards = if nightly { NIGHTLY_SHARDS } else { CI_SHARDS };
    let shard = shard.map(|spec| parse_shard(&spec, shards).unwrap_or_else(|e| fail(e)));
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
        if let Some(place) = last_place(&fs::read_to_string(&log).unwrap_or_default()) {
            eprintln!("xtask: {spec} stopped at {place}");
        }
        Err(format!("trace validation of {spec}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heap_is_half_the_memory_up_to_8_gib() {
        let half = "-XX:MaxRAMPercentage=50";
        assert_eq!(heap_limit(None), half);
        assert_eq!(heap_limit(Some(8 << 30)), half);
        assert_eq!(heap_limit(Some(16 << 30)), half);
        assert_eq!(heap_limit(Some(24 << 30)), "-Xmx8192m");
        assert_eq!(heap_limit(Some(128 << 30)), "-Xmx8192m");
    }

    #[test]
    fn a_failed_validation_names_its_trace_and_state() {
        let log = "Error: Deadlock reached.\n\
            Error: The behavior up to this point is:\n\
            State 1: <Initial predicate>\n/\\ i = 1\n/\\ k = 78\n/\\ s = [ gv |-> 0 ]\n\n\
            State 2: <TraceNext line 31>\n/\\ i = 2\n/\\ k = 78\n/\\ s = [ gv |-> 1,\n  \
            ru |-> 16 ]\n\n\
            14568 states generated, 14550 distinct states found, 98 states left on queue.\n";
        assert_eq!(last_place(log).as_deref(), Some("i = 2, k = 78"));
        assert_eq!(last_place("Error: Parsing failed.\n"), None);
    }

    #[test]
    fn this_machines_memory_is_known() {
        // The build runs on Linux and macOS, where it can be read.
        assert!(machine_memory().is_some_and(|m| m > 1 << 30));
    }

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

    /// The trace validations each part checks, by module.
    fn traces(part: Part) -> Vec<&'static str> {
        part.steps()
            .into_iter()
            .filter_map(|s| match s {
                Step::Trace(t) => Some(t.module),
                Step::Model(..) => None,
            })
            .collect()
    }

    #[test]
    fn shard_parses() {
        assert_eq!(parse_shard("1/3", 3), Ok(1));
        assert_eq!(parse_shard("3/3", 3), Ok(3));
        for bad in ["0/3", "4/3", "1/2", "2/4", "1", "a/3", "1/3/3", ""] {
            assert!(parse_shard(bad, 3).is_err(), "{bad}");
        }
        // n is the selected run's count of shards.
        assert!(parse_shard("2/3", 2).is_err());
    }

    /// Every per-change model and trace validation is in exactly one
    /// per-change shard, and every shard has a model; `cargo xtask tlc`
    /// without `--shard` runs all three.
    #[test]
    fn per_change_models_in_one_shard_each() {
        let shards = parts(false, None);
        assert_eq!(
            shards,
            (1..=CI_SHARDS).map(Part::PerChange).collect::<Vec<_>>()
        );
        for &(_, cfg, i) in &CI_MODELS {
            assert!((1..=CI_SHARDS).contains(&i), "{cfg} is in shard {i}");
            let holders = shards.iter().filter(|&&p| models(p).contains(&cfg)).count();
            assert_eq!(holders, 1, "{cfg} is in {holders} shards");
        }
        for t in &TRACED {
            assert!(
                (1..=CI_SHARDS).contains(&t.shard),
                "{} is in shard {}",
                t.module,
                t.shard
            );
            let holders = shards
                .iter()
                .filter(|&&p| traces(p).contains(&t.module))
                .count();
            assert_eq!(holders, 1, "{} is in {holders} shards", t.module);
        }
        for &p in &shards {
            assert!(!models(p).is_empty(), "{} has no model", p.name());
        }
        assert_eq!(parts(false, Some(2)), [Part::PerChange(2)]);
    }

    /// Every nightly model is in exactly one shard, every shard has one,
    /// and nightly shard i starts with per-change shard i, its models and
    /// its trace validations, and nothing else per change.
    #[test]
    fn nightly_models_in_one_shard_each() {
        let shards: Vec<Part> = parts(true, None);
        assert_eq!(shards.len(), NIGHTLY_SHARDS);
        for &(_, cfg, _) in &NIGHTLY_MODELS {
            let holders = shards.iter().filter(|&&p| models(p).contains(&cfg)).count();
            assert_eq!(holders, 1, "{cfg} is in {holders} shards");
        }
        for (k, &p) in shards.iter().enumerate() {
            let i = k + 1;
            assert!(
                NIGHTLY_MODELS.iter().any(|m| m.2 == i),
                "{} has no nightly model",
                p.name()
            );
            let per = Part::PerChange(i);
            let n = models(per).len();
            assert_eq!(models(p)[..n], models(per)[..], "{}", p.name());
            assert_eq!(traces(p), traces(per), "{}", p.name());
            for &(_, cfg, j) in &CI_MODELS {
                assert_eq!(models(p).contains(&cfg), i == j, "{cfg} in {}", p.name());
            }
        }
        assert_eq!(parts(true, Some(2)), [Part::Nightly(2)]);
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
            .chain(NIGHTLY_MODELS.iter())
            .map(|m| (m.0, m.1))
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
