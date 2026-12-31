// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cargo xtask fuzz kernel`: the kernel-call fuzzer (C71; ADR 0068, rule
//! 11; docs/design/call-language.md, "The kernel-call fuzzer").
//!
//! It boots the test flavor's own `aspis.efi`, with `test.fuzz` on the
//! command line, beside another `initfs.img`: `fuzz-root` as the root
//! server, `fuzz-worker`, and the `fuzz-plan` entry that says what to run
//! (`aspis_kfuzz::plan`). The test flavor's stub takes an initial image
//! whose digest isn't the one it was built with, so a new seed, a replay
//! or a step of a shrink costs one file and no build.
//!
//! ```text
//! cargo xtask fuzz kernel [run] [options]       fuzz, for --time seconds a seed
//! cargo xtask fuzz kernel show (<finding or program> | --seed N --index I)
//! cargo xtask fuzz kernel replay (<finding or program> | --seed N --index I) [--tries N] [--stop]
//! cargo xtask fuzz kernel tmin <finding> [--budget S]
//! cargo xtask fuzz kernel regressions
//! cargo xtask fuzz kernel self-test [--seed N] [--budget S] [--plants a,b] [--shrink one|all|none]
//! ```
//!
//! | Option | Says |
//! |---|---|
//! | `--time S` | How long to fuzz each seed, in seconds; 60 unless `--programs` is there |
//! | `--seeds N` | How many seeds to fuzz, one after another; 1 |
//! | `--seed N` | The seed the run's seeds are made from ([`aspis_kfuzz::rng::sub_seed`]); 0 |
//! | `--programs N`, `--first N` | How many programs a seed runs, and the first one's index |
//! | `--audit N` | Every how many of its calls an executor has audited; by default [`SPACING`], and 1 in every fourth seed |
//! | `--max-findings N` | How many findings end a seed; [`MAX_FINDINGS`] |
//! | `--shrink-budget S` | Seconds to shrink the run's findings in; 0 |
//! | `--self-check` | Check the fuzzer's sandbox first, and that a worker's panic is heard |
//! | `--coverage` | Fail, status 2, unless the seeds' clean boots together made every method, had each return ok, and met every kind of fault, but for `aspis_kfuzz::coverage`'s exceptions |
//! | `--smp N`, `--config C` | The cores and the machine; 4 and `max-v3` |
//! | `--accel hvf\|tcg\|auto` | Who runs the machine; `tcg`, emulation, which alone has a seed mean what it does in the nightly. `ASPIS_ACCEL` says nothing here |
//! | `--plant NAME` | Arm a planted bug (`kernel/src/testing/plant.rs`), to try the oracle |
//! | `--silence S` | How long the UART may say nothing before the kernel counts as hung; [`SILENCE_S`] |
//! | `--no-build` | Use the programs and the kernel as they are |
//! | `--redact` | Refused until ADR 0068 rule 13's redaction exists, never ignored |
//!
//! **What a finding is.** The kernel panics with a report that names the
//! program (`kernel/src/testing/fuzz.rs`): a check of its own, a finding
//! the supervisor sent (`fuzz finding:`), or any other panic. A UART
//! silent for `--silence` seconds is one too: the host stops QEMU over its
//! monitor, reads each core's registers and the program's index, and
//! names the program counters. `the fuzzer itself failed:` is no finding
//! but a failure of the harness, and so is a fault of the supervisor's own,
//! which the kernel calls a root server thread's ([`harness_failure`]). Each finding has a *title* ([`title`]),
//! which a replay and a shrink must meet again, and a directory under
//! `build/fuzz-kernel/findings/` with the program, the raw UART log, the
//! symbolized report and a summary ([`Finding`]).
//!
//! **A finding doesn't end a seed.** QEMU starts again at the next program,
//! for the time left, until `--max-findings` findings of different titles.
//! One whose title the seed has met is kept as a repeat, and not shrunk. A
//! finding outside the run's programs, in its self-checks or its warm-up
//! program, names no program, and ends the seed.
//!
//! **Exit status:** 0 clean, 1 findings, 2 the harness failed. A run that
//! made no calls is a failure of the harness, never a pass, and so is one
//! that falls short of `--coverage`. A run's summary is also
//! `build/fuzz-kernel/summary.txt`, and the last clean seed's counts
//! `methods.txt`.
//!
//! **Replay** ([`replay`]) runs the program alone, up to `--tries` times,
//! with the audit after every call, and says how many failed. If none did
//! and the program came from a seed, it runs it again after the
//! [`BEFORE`] programs before it. **A shrink** ([`tmin`]) tries the
//! shrinker's proposals (`aspis_kfuzz::shrink`), many to a boot; the guest
//! makes them itself from the program and the history of what was kept
//! (`aspis_kfuzz::plan::Shrinking`).
//!
//! **The self-test** ([`self_test`]) arms each planted bug in turn: the
//! fuzzer must find it within [`PLANT_FIND_S`] seconds with the right
//! title, the program it found must fail again at its first replay (the
//! `wake` plant, which needs a victim that waits, in 3 of 5), the seed must
//! be clean without a plant, and one plant, chosen by the seed, or every
//! one, must shrink to at most twice its smallest program. The finds and
//! the clean run audit after every call, or as `--audit` says, to try the
//! nightly's spacing; the replays and the shrinks always after every call.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    process::exit,
    thread,
    time::{Duration, Instant},
};

use aspis_kfuzz::generate::generate;
use aspis_kfuzz::plan::{self, ENTRY, Plan, SPACING, Shrinking};
use aspis_kfuzz::program::{MAX_BYTES, Program};
use aspis_kfuzz::rng::sub_seed;

use crate::{
    Flavor, accel, build, build_dir, initfs, ksyms, programs, qemu, read_boot_manifest, root,
    side_by_side, symbolize,
};

/// `count` of `what`, as "1 boot" or "2 boots" ("try", "tries").
fn n(count: impl TryInto<u64>, what: &str) -> String {
    let count = count.try_into().unwrap_or(u64::MAX);
    match (count, what.strip_suffix('y')) {
        (1, _) => format!("1 {what}"),
        (_, Some(stem)) => format!("{count} {stem}ies"),
        _ => format!("{count} {what}s"),
    }
}

/// Says what is wrong and exits with status 2: the harness failed, or was
/// asked for what it can't do. Status 1 means findings, and only that,
/// though a build that fails first exits as `cargo xtask build` does.
fn fail(msg: impl AsRef<str>) -> ! {
    eprintln!("xtask: {}", msg.as_ref());
    exit(2)
}

/// How long the UART may be silent before the kernel counts as hung, in
/// seconds. The kernel prints a heartbeat each second, so this is many
/// missed heartbeats, as slow runners need: an estimate until a CI runner
/// has measured its stalls.
pub const SILENCE_S: u64 = 60;
/// The same, for the runs of the `hang` plant and for shrinking a hang,
/// whose every find costs one.
const HANG_SILENCE_S: u64 = 15;
/// How long a boot may take beyond the time its plan has, in seconds: the
/// boot itself, and the last program.
const SLACK_S: u64 = 90;
/// How long QEMU has to finish a panic's report and exit.
const REPORT_S: u64 = 20;
/// How many findings end a seed.
pub const MAX_FINDINGS: usize = 3;
/// How many times a replay runs a program, at most.
const REPLAY_TRIES: u64 = 10;
/// How many programs a replay runs before the one that failed, when it
/// doesn't fail alone.
const BEFORE: u64 = 32;
/// How many of the shrinker's proposals a boot tries, at most.
const SHRINK_BATCH: u64 = 48;
/// How long the self-test gives each plant to be found, in seconds of
/// fuzzing after boot. Here each plant is found within about 25 s; this
/// leaves a runner several times slower room. An estimate until a CI runner
/// has measured the finds.
const PLANT_FIND_S: u64 = 180;
/// The self-test's budget, in seconds.
const SELF_TEST_BUDGET_S: u64 = 1_200;
/// The most QEMUs the self-test runs at once: fewer on a host without a
/// CPU for each of their cores ([`at_once`]).
const MOST_AT_ONCE: usize = 2;
/// How long a boot may take for each program it is to run, in seconds,
/// when it has no time of its own.
const PROGRAM_S: u64 = 30;

/// How many QEMUs of `m` the self-test runs at once: as many as the host
/// has CPUs for all their cores, from 1 to [`MOST_AT_ONCE`]. Two 4-core
/// guests on a 4-CPU runner would each run at half speed, and the plants'
/// finds would race the clock.
fn at_once(m: &Machine) -> usize {
    let cpus = thread::available_parallelism().map_or(1, usize::from);
    (cpus / m.smp.max(1) as usize).clamp(1, MOST_AT_ONCE)
}

/// Where the fuzzer's images, runs and findings are.
fn out() -> PathBuf {
    build_dir().join("fuzz-kernel")
}

/// The programs a fuzz image carries, as built.
fn built() -> Vec<programs::Built> {
    let dir = Flavor::Test.out().join("programs");
    programs::KERNEL_FUZZ
        .iter()
        .map(|p| programs::Built {
            entry: p.entry,
            file: dir.join(format!("{}.elf", p.name)),
        })
        .collect()
}

/// The plan's octets: its header, its history and its programs.
fn octets(plan: &Plan<'_>) -> Vec<u8> {
    let mut b = plan.header().to_vec();
    b.extend_from_slice(plan.kept);
    b.extend_from_slice(plan.listed);
    b
}

/// Puts the images for `plan` in `dir`, for a kernel and programs that are
/// built, and returns the initial image.
fn images_in(dir: &Path, plan: &[u8]) -> Vec<u8> {
    fs::create_dir_all(dir).unwrap();
    fs::copy(Flavor::Test.out().join("aspis.efi"), dir.join("aspis.efi"))
        .unwrap_or_else(|e| fail(format!("no test build's aspis.efi: {e}")));
    // The test build's manifest, which has no entries: the tool ran once,
    // for that build.
    initfs(
        dir,
        Flavor::Test,
        read_boot_manifest(Flavor::Test),
        &built(),
        vec![(ENTRY, plan.to_vec())],
    )
}

/// Builds the fuzzer's programs, beside a test build that is there, and
/// the images for `plan`. Returns the initial image.
pub fn image(plan: &Plan<'_>) -> Vec<u8> {
    programs::build(Flavor::Test, programs::KERNEL_FUZZ);
    images_in(&out().join("image"), &octets(plan))
}

/// The machine every boot of a command runs on.
#[derive(Clone, Debug)]
struct Machine {
    config: String,
    smp: u32,
}

/// One boot: its plan, a plant to arm, and its limits.
struct Boot {
    plan: Vec<u8>,
    plant: Option<String>,
    silence: u64,
    /// The most seconds it may take.
    limit: u64,
    /// Its directory's name under `build/fuzz-kernel/`.
    slot: String,
}

/// How a boot ended.
#[derive(Clone, Debug, PartialEq, Eq)]
enum End {
    /// `fuzz: done`.
    Done,
    /// The kernel panicked with this message, the program named.
    Finding(String),
    /// The UART was silent: the message to report, and each core's program
    /// counter.
    Silent(String, Vec<u64>),
    /// The harness failed, so the run says nothing of the kernel.
    Broken(String),
}

/// What a boot showed.
struct Ran {
    end: End,
    uart: String,
    dir: PathBuf,
    /// The program that ran last, by its index.
    index: Option<u64>,
    /// The kernel's virtual address.
    base: Option<u64>,
}

impl Ran {
    /// The program of the run's that ran last: none for one outside the
    /// run's programs, its self-checks or its warm-up ([`plan::OUTSIDE`]).
    fn program(&self) -> Option<u64> {
        self.index.filter(|&i| i != plan::OUTSIDE)
    }

    /// Whether what ran last was outside the run's programs.
    fn outside(&self) -> bool {
        self.index == Some(plan::OUTSIDE)
    }
}

/// The first number in `s`, in hexadecimal with `0x`, or decimal.
fn number(s: &str) -> Option<u64> {
    let s = s.trim_start();
    if let Some(h) = s.strip_prefix("0x") {
        let end = h.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(h.len());
        return u64::from_str_radix(&h[..end], 16).ok();
    }
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    s[..end].parse().ok()
}

/// The number after `key` in `line`.
fn after(line: &str, key: &str) -> Option<u64> {
    line.find(key)
        .and_then(|at| number(&line[at + key.len()..]))
}

/// Boots once (module docs), with the UART in the slot's `uart.log`.
fn boot(m: &Machine, b: &Boot) -> Ran {
    let dir = out().join(&b.slot);
    let _ = fs::remove_dir_all(&dir);
    images_in(&dir, &b.plan);
    let mut args = "test.fuzz".to_string();
    if let Some(p) = &b.plant {
        args += &format!(" test.fuzz-plant={p}");
    }
    let o = qemu::Options {
        flavor: Flavor::Test,
        config: m.config.clone(),
        smp: m.smp,
        args,
        images: Some(dir.clone()),
        log: Some(dir.join("uart.log")),
        work: Some(match side_by_side::here() {
            Some(of) => format!("{of}/{}", b.slot),
            None => format!("run-fuzz-kernel-{}", b.slot),
        }),
        timeout: None,
        ..qemu::Options::default()
    };
    let start = Instant::now();
    let mut q = qemu::start(&o);
    let mut seen = String::new();
    let (mut heard, mut said) = (Instant::now(), 0);
    let mut panicked: Option<Instant> = None;
    let mut silent = None;
    let mut status;
    loop {
        q.take_lines(&mut seen);
        if seen.len() != said {
            (heard, said) = (Instant::now(), seen.len());
        }
        status = q.exited();
        if status.is_some() {
            break;
        }
        if panicked.is_none() && seen.contains("KERNEL PANIC: ") {
            panicked = Some(Instant::now());
        }
        if let Some(at) = panicked {
            if at.elapsed() > Duration::from_secs(REPORT_S) {
                break;
            }
        } else if heard.elapsed() > Duration::from_secs(b.silence) {
            silent = Some(hung(&q, &seen, heard.elapsed().as_secs()));
            break;
        } else if start.elapsed() > Duration::from_secs(b.limit) {
            q.finish(&mut seen);
            qemu::missed();
            return Ran {
                end: End::Broken(format!("the boot took more than its {} s", b.limit)),
                uart: seen,
                dir,
                index: None,
                base: None,
            };
        }
        thread::sleep(Duration::from_millis(50));
    }
    q.finish(&mut seen);
    let base = seen
        .lines()
        .find_map(|l| l.strip_prefix("fuzz: the kernel is at ").and_then(number));
    let mut index = seen.lines().rev().find_map(|l| {
        l.strip_prefix("fuzz: seed ")
            .and_then(|l| after(l, "program "))
    });
    let end = if let Some((message, pcs, at)) = silent {
        index = at.or(index);
        End::Silent(message, pcs)
    } else if let Some(m) = seen.lines().find_map(|l| l.strip_prefix("KERNEL PANIC: ")) {
        match harness_failure(m) {
            Some(why) => End::Broken(why.to_string()),
            None => End::Finding(m.to_string()),
        }
    } else if seen.lines().any(|l| l == "fuzz: done") {
        // Both QEMU and the kernel's last line say how it ended.
        match o.ended(status.unwrap_or(1), &seen) {
            Ok(0) => End::Done,
            Ok(status) => End::Broken(format!("it ended with status {status}")),
            Err(why) => End::Broken(why),
        }
    } else {
        End::Broken("QEMU ended with no report and no `fuzz: done`".into())
    };
    Ran {
        end,
        uart: seen,
        dir,
        index,
        base,
    }
}

/// What the harness got wrong, if the panic `message` says that it failed,
/// and not the kernel (module docs): in its own words, or as the kernel's
/// words for a fault in a thread of the root server's, which is the
/// supervisor in fuzz mode (`kernel/src/sched/fault.rs`; C19a).
fn harness_failure(message: &str) -> Option<&str> {
    message
        .strip_prefix("the fuzzer itself failed: ")
        .or_else(|| {
            message
                .starts_with("root server thread ")
                .then_some(message)
        })
}

/// Stops a silent guest and reads what it can: the message, each core's
/// program counter, and the index of the program that ran.
fn hung(q: &qemu::Qemu, seen: &str, secs: u64) -> (String, Vec<u64>, Option<u64>) {
    let message = format!("no heartbeat: the UART was silent for {secs} s");
    let at = seen.lines().find_map(|l| {
        l.strip_prefix("fuzz: the kernel is at ")
            .and_then(|l| after(l, "index at "))
    });
    let mut asks = vec!["info registers -a".to_string()];
    if let Some(a) = at {
        asks.push(format!("x /1gx {a:#x}"));
    }
    match q.ask(&asks) {
        Ok(answers) => {
            let pcs = answers[0]
                .split("PC=")
                .skip(1)
                .filter_map(|r| u64::from_str_radix(r.get(..16)?, 16).ok())
                .collect();
            let index = answers
                .get(1)
                .and_then(|a| a.split_once(": ").and_then(|(_, v)| number(v)));
            (message, pcs, index)
        }
        Err(e) => (
            format!("{message}, and QEMU's monitor failed: {e}"),
            Vec::new(),
            None,
        ),
    }
}

/// A finding's title: what a replay and a shrink must meet again (module
/// docs). For a finding the supervisor or the kernel's fuzz mode sent, the
/// words before its first `: `; for a check of the audit's or a
/// postcondition's, the check's name too; for any other panic, its words
/// with their numbers left out, and where it was.
pub fn title(message: &str) -> String {
    let (text, place) = match message.rfind(" (") {
        Some(at) if message.ends_with(')') && message[at..].contains(':') => {
            (&message[..at], &message[at + 1..])
        }
        _ => (message, ""),
    };
    let head = |s: &str| s.split(": ").next().unwrap_or(s).to_string();
    if let Some(rest) = text.strip_prefix("fuzz finding: ") {
        return head(rest);
    }
    for kind in ["audit: ", "postcondition: "] {
        if let Some(rest) = text.strip_prefix(kind) {
            return format!("{kind}{}", head(rest));
        }
    }
    if let Some(rest) = text.strip_prefix("no heartbeat") {
        let _ = rest;
        return "no heartbeat".into();
    }
    let mut masked = String::new();
    let mut digits = false;
    for c in head(text).chars() {
        if c.is_ascii_hexdigit() && (digits || c.is_ascii_digit()) {
            if !digits {
                masked.push('#');
            }
            digits = true;
        } else if digits && c == 'x' && masked.ends_with('#') {
        } else {
            digits = false;
            masked.push(c);
        }
    }
    match place {
        "" => masked,
        p => format!("{masked} {p}"),
    }
}

/// A finding: the program, and what the boot showed of it.
struct Finding {
    title: String,
    message: String,
    seed: u64,
    index: Option<u64>,
    /// Whether it came outside the run's programs ([`Ran::outside`]).
    outside: bool,
    /// The programs of the same seed that failed again with its title
    /// later, each in a directory of its own.
    again: Vec<Option<u64>>,
    spacing: u64,
    plant: Option<String>,
    program: Option<Program>,
    /// The symbolized report.
    report: String,
    uart: String,
    /// Each core's program counter, for a silence.
    pcs: Vec<u64>,
}

impl Finding {
    /// The finding a boot showed. `program` gives the program of an
    /// index, if the run's programs have indices.
    fn of(m: &Machine, ran: &Ran, plan: &Plan<'_>, plant: Option<&str>) -> Option<Finding> {
        let (message, pcs) = match &ran.end {
            End::Finding(msg) => (msg.clone(), Vec::new()),
            End::Silent(msg, pcs) => (msg.clone(), pcs.clone()),
            _ => return None,
        };
        let program = ran.program().and_then(|i| program_of(m, plan, i));
        let mut report = symbolize::log(&ran.uart, None).text;
        if !pcs.is_empty() {
            report += &named_pcs(&pcs, ran.base);
        }
        Some(Finding {
            title: title(&message),
            message,
            seed: plan.seed,
            index: ran.program(),
            outside: ran.outside(),
            again: Vec::new(),
            spacing: plan.spacing,
            plant: plant.map(str::to_string),
            program,
            report,
            uart: ran.uart.clone(),
            pcs,
        })
    }

    /// Whether a core's program counter lies in `function`: a line that
    /// names one is followed by the frames there.
    fn spins_in(&self, function: &str) -> bool {
        let mut core = false;
        for l in self.report.lines() {
            if l.starts_with("core ") {
                core = true;
            } else if core && l.trim_start().starts_with(function) {
                return true;
            } else if !l.starts_with(' ') {
                core = false;
            }
        }
        false
    }

    /// Writes the finding's directory, and returns it.
    fn keep(&self) -> PathBuf {
        let slug: String = self
            .title
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .split('-')
            .filter(|w| !w.is_empty())
            .take(8)
            .collect::<Vec<_>>()
            .join("-");
        let name = match (self.index, self.outside) {
            (Some(i), _) => format!("{slug}-{:x}-{i}", self.seed),
            (None, true) => format!("{slug}-{:x}-outside", self.seed),
            (None, false) => format!("{slug}-{:x}", self.seed),
        };
        let dir = out().join("findings").join(name);
        fs::create_dir_all(&dir).unwrap();
        if let Some(p) = &self.program {
            fs::write(dir.join("program"), encode(p)).unwrap();
            fs::write(dir.join("program.txt"), p.to_string()).unwrap();
        }
        fs::write(dir.join("uart.log"), &self.uart).unwrap();
        fs::write(dir.join("report.txt"), &self.report).unwrap();
        fs::write(dir.join("finding.txt"), self.summary()).unwrap();
        dir
    }

    /// The finding's summary: its `finding.txt`, and its lines in the run's
    /// summary.
    fn summary(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "title: {}", self.title);
        let _ = writeln!(s, "message: {}", self.message);
        let _ = writeln!(s, "seed: {:#x}", self.seed);
        if let Some(i) = self.index {
            let _ = writeln!(s, "index: {i}");
        }
        if self.outside {
            let _ = writeln!(
                s,
                "outside the run's programs: in its self-checks or its warm-up program"
            );
        }
        let _ = writeln!(s, "spacing: {}", self.spacing);
        if let Some(p) = &self.plant {
            let _ = writeln!(s, "plant: {p}");
        }
        if let Some(p) = &self.program {
            let _ = writeln!(s, "records: {}", p.records().len());
        }
        if !self.pcs.is_empty() {
            let pcs: Vec<String> = self.pcs.iter().map(|pc| format!("{pc:#x}")).collect();
            let _ = writeln!(s, "program counters: {}", pcs.join(" "));
        }
        s
    }
}

/// Names each core's program counter, as offsets from the kernel's
/// `base`, with the test build's `kernel.elf`.
fn named_pcs(pcs: &[u64], base: Option<u64>) -> String {
    let Some(base) = base else {
        return "\nno kernel address was printed, so the program counters aren't named\n".into();
    };
    let elf = Flavor::Test.out().join("kernel.elf");
    let id = fs::read(&elf)
        .map(|d| ksyms::hex(&ksyms::build_id(&d)))
        .unwrap_or_default();
    let mut text = format!("\nKERNEL PANIC: the host stopped a silent kernel\nkernel build {id}\n");
    for (i, pc) in pcs.iter().enumerate() {
        let _ = writeln!(
            text,
            "core {i}: PC {pc:#x} +{:#010x}",
            pc.wrapping_sub(base)
        );
    }
    symbolize::log(&text, Some(&elf)).text
}

/// The program of index `i` in a run of `plan`: generated, listed or
/// proposed, as the guest made it.
fn program_of(m: &Machine, plan: &Plan<'_>, i: u64) -> Option<Program> {
    let mut p = Program::new();
    match plan.source() {
        plan::Source::Generated => generate(plan.seed, i, &mut p),
        plan::Source::Listed => {
            let n = plan.listed_count().max(1) as u64;
            p.decode_from(plan.listed((i.checked_sub(plan.first)? % n) as usize)?);
        }
        plan::Source::Shrink => {
            let mut failed = Program::decode(plan.listed(0)?);
            failed.fit(m.smp as usize);
            let mut s = Shrinking::new(failed, plan.kept());
            if !s.pass_over(i) {
                return None;
            }
            p = s.shrinker.propose()?;
        }
    }
    p.fit(m.smp as usize);
    Some(p)
}

fn encode(p: &Program) -> Vec<u8> {
    let mut b = vec![0; MAX_BYTES];
    let n = p.encode(&mut b).unwrap_or(0);
    b.truncate(n);
    b
}

/// A plan's listed programs' octets.
fn listing(ps: &[&Program]) -> Vec<u8> {
    let mut b = vec![0; ps.iter().map(|p| 4 + p.encoded_len()).sum()];
    let mut at = 0;
    for p in ps {
        at = plan::list(&mut b, at, p).unwrap_or_else(|| fail("a program doesn't fit its plan"));
    }
    b
}

/// The options every command takes.
struct Common {
    machine: Machine,
    no_build: bool,
    plant: Option<String>,
    silence: Option<u64>,
    spacing: Option<u64>,
    seed: u64,
}

/// Reads the options of `args`, the common ones into `c`, and gives each
/// other one to `other` with a way to read its value.
fn options(
    args: &[String],
    c: &mut Common,
    mut other: impl FnMut(&str, &mut dyn FnMut() -> String) -> bool,
) -> Vec<String> {
    let mut rest = Vec::new();
    let mut accel = None;
    let mut config = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .unwrap_or_else(|| fail(format!("{a} needs a value")))
        };
        let n = |v: String| -> u64 {
            number(&v)
                .filter(|_| !v.is_empty())
                .unwrap_or_else(|| fail(format!("{a} takes a number, not {v}")))
        };
        match a.as_str() {
            "--smp" => c.machine.smp = n(value()) as u32,
            "--config" => (config, c.machine.config) = (true, value()),
            "--accel" => {
                let named = accel::Accel::named(&value());
                accel = Some(named.unwrap_or_else(|| fail("--accel is hvf, tcg or auto")));
            }
            "--no-build" => c.no_build = true,
            "--plant" => c.plant = Some(value()),
            "--silence" => c.silence = Some(n(value())),
            "--audit" => c.spacing = Some(n(value()).max(1)),
            "--seed" => c.seed = n(value()),
            "--redact" => fail(
                "--redact isn't built yet (ADR 0068, rule 13), and the fuzzer won't pretend to redact",
            ),
            s if s.starts_with("--") => {
                if !other(s, &mut value) {
                    fail(format!("fuzz kernel: unknown option {s}"))
                }
            }
            _ => rest.push(a.clone()),
        }
    }
    // Without the option nothing is asked, and every boot is emulated.
    if accel.is_some() {
        accel::only(accel::decide(&accel::Asked {
            accel,
            window: false,
            config,
            virtualization: false,
            gdb: false,
            extra: &std::env::var("ASPIS_QEMU_EXTRA").unwrap_or_default(),
        }));
    }
    rest
}

fn parse_u64(a: &str, v: &str) -> u64 {
    number(v)
        .filter(|_| !v.is_empty())
        .unwrap_or_else(|| fail(format!("{a} takes a number, not {v}")))
}

/// The command (module docs).
pub fn run(args: &[String]) -> ! {
    let mut c = Common {
        machine: Machine {
            config: "max-v3".into(),
            smp: 4,
        },
        no_build: false,
        plant: None,
        silence: None,
        spacing: None,
        seed: 0,
    };
    let (command, args) = match args.first().map(String::as_str) {
        Some(c @ ("run" | "show" | "replay" | "tmin" | "regressions" | "self-test")) => {
            (c, &args[1..])
        }
        _ => ("run", args),
    };
    let code = match command {
        "show" => show(args, &mut c),
        "replay" => replay_command(args, &mut c),
        "tmin" => tmin_command(args, &mut c),
        "regressions" => regressions(args, &mut c),
        "self-test" => self_test(args, &mut c),
        _ => fuzz(args, &mut c),
    };
    exit(code)
}

/// Builds the test flavor and the fuzzer's programs, unless `--no-build`.
fn prepare(c: &Common) {
    if !c.no_build {
        build(Flavor::Test);
        programs::build(Flavor::Test, programs::KERNEL_FUZZ);
    }
    for b in built() {
        if !b.file.exists() {
            fail(format!("{} isn't built; drop --no-build", b.file.display()));
        }
    }
}

/// What one seed of a run found.
struct SeedRun {
    seed: u64,
    spacing: u64,
    boots: u32,
    programs: u64,
    calls: u64,
    findings: Vec<(Finding, PathBuf)>,
    broken: Option<String>,
    methods: String,
}

/// The heartbeat's totals in a boot's log: programs and calls.
fn totals(uart: &str) -> (u64, u64) {
    uart.lines()
        .rev()
        .find(|l| l.starts_with("fuzz: ") && l.contains(" programs, "))
        .map_or((0, 0), |l| {
            (
                after(l, "s, ").unwrap_or(0),
                after(l, "programs, ").unwrap_or(0),
            )
        })
}

/// The lines of a boot's log that say what it reached: the supervisor's
/// counts at the end of a run (`programs/fuzz-root`), and the times.
const REACHED: [&str; 5] = [
    "fuzz: method ",
    "fuzz: health: ",
    "fuzz: fault ",
    "fuzz: us ",
    "fuzz: records: ",
];

/// What the clean boots of a run reached, added up (`--coverage`;
/// `aspis_kfuzz::coverage`).
#[derive(Default)]
struct Reached {
    /// Each method's calls, as `interface/name`: made and ok.
    methods: BTreeMap<String, (u64, u64)>,
    faults: BTreeMap<String, u64>,
    /// Calls made, and how many found a capability gone or a job ending.
    made: u64,
    invalid: u64,
    dying: u64,
}

impl Reached {
    /// Adds the lines of [`REACHED`] in `text`.
    fn add(&mut self, text: &str) {
        for l in text.lines() {
            if let Some(m) = l.strip_prefix("fuzz: method ") {
                let mut w = m.split_whitespace();
                let (Some(name), Some(made)) = (w.next(), w.next().and_then(number)) else {
                    continue;
                };
                let ok = after(m, "made ").unwrap_or(0);
                let e = self.methods.entry(name.to_string()).or_default();
                (e.0, e.1) = (e.0 + made, e.1 + ok);
            } else if let Some(f) = l.strip_prefix("fuzz: fault ") {
                if let Some((kind, count)) = f.split_once(' ') {
                    *self.faults.entry(kind.to_string()).or_default() += number(count).unwrap_or(0);
                }
            } else if let Some(h) = l.strip_prefix("fuzz: health: ") {
                self.made += number(h).unwrap_or(0);
                self.invalid += after(h, "made, ").unwrap_or(0);
                self.dying += after(h, "capability, ").unwrap_or(0);
            }
        }
    }

    /// The share of the calls made that `n` is, in percent, as text.
    fn share(&self, n: u64) -> String {
        match self.made {
            0 => "no calls".into(),
            m => format!("{:.1} %", n as f64 * 100.0 / m as f64),
        }
    }

    /// What the run should have reached and didn't, but for the exceptions
    /// (`aspis_kfuzz::coverage::EXCEPTIONS`): one line each.
    fn misses(&self) -> Vec<String> {
        use aspis_kfuzz::coverage::{EXCEPTIONS, FAULT_KINDS, Never, exception};
        let mut out = Vec::new();
        for m in aspis_kfuzz::table::METHODS {
            let name = format!("{}/{}", m.interface_name, m.name);
            let (made, ok) = self.methods.get(&name).copied().unwrap_or((0, 0));
            let never = exception(&name).map(|e| e.never);
            if made == 0 && never != Some(Never::Made) {
                out.push(format!("{name} was never made"));
            } else if ok == 0 && never.is_none() {
                out.push(format!("{name} never returned ok"));
            }
        }
        for kind in FAULT_KINDS {
            if self.faults.get(kind).copied().unwrap_or(0) == 0
                && exception(kind).map(|e| e.never) != Some(Never::Arrives)
            {
                out.push(format!("no {kind} fault arrived"));
            }
        }
        // An exception that the run reached after all is stale.
        for e in EXCEPTIONS {
            let reached = match e.never {
                Never::Made => self.methods.get(e.what).is_some_and(|c| c.0 > 0),
                Never::Ok => self.methods.get(e.what).is_some_and(|c| c.1 > 0),
                Never::Arrives => self.faults.get(e.what).is_some_and(|n| *n > 0),
            };
            if reached {
                out.push(format!("{} is an exception, and was reached", e.what));
            }
        }
        out
    }
}

/// `cargo xtask fuzz kernel [run]`.
fn fuzz(args: &[String], c: &mut Common) -> i32 {
    let (mut seconds, mut seeds, mut programs, mut first) = (None, 1, 0, 0);
    let (mut max_findings, mut shrink_budget, mut checks) = (MAX_FINDINGS, 0, false);
    let mut coverage = false;
    let rest = options(args, c, |a, v| {
        match a {
            "--time" => seconds = Some(parse_u64(a, &v())),
            "--seeds" => seeds = parse_u64(a, &v()).max(1),
            "--programs" => programs = parse_u64(a, &v()),
            "--first" => first = parse_u64(a, &v()),
            "--max-findings" => max_findings = parse_u64(a, &v()).max(1) as usize,
            "--shrink-budget" => shrink_budget = parse_u64(a, &v()),
            "--self-check" => checks = true,
            "--coverage" => coverage = true,
            _ => return false,
        }
        true
    });
    if let Some(r) = rest.first() {
        fail(format!("fuzz kernel: unexpected {r}"));
    }
    let seconds = seconds.unwrap_or(if programs == 0 { 60 } else { 0 });
    prepare(c);
    let started = Instant::now();
    let mut runs = Vec::new();
    for i in 0..seeds {
        let seed = sub_seed(c.seed, i);
        // The fourth seed of each four audits after every call (the
        // owner's answer to Q1).
        let spacing = c.spacing.unwrap_or(if i % 4 == 3 { 1 } else { SPACING });
        eprintln!(
            "xtask: seed {} of {seeds}: {seed:#x}, audit every {spacing}",
            i + 1
        );
        runs.push(fuzz_seed(
            c,
            seed,
            spacing,
            seconds,
            programs,
            first,
            max_findings,
            checks,
        ));
    }
    // Shrink what was found, within the budget.
    let shrink_end = Instant::now() + Duration::from_secs(shrink_budget);
    let mut shrunk = Vec::new();
    for r in &runs {
        for (f, dir) in &r.findings {
            let left = shrink_end
                .saturating_duration_since(Instant::now())
                .as_secs();
            if left < 30 || f.program.is_none() || f.title == "no heartbeat" {
                continue;
            }
            let s = tmin(&c.machine, f, dir, left, None, c.silence);
            shrunk.push(format!(
                "{}: shrunk to {} in {}",
                dir.display(),
                n(s.best.records().len(), "record"),
                n(s.boots, "boot")
            ));
        }
    }
    let mut reached = Reached::default();
    for r in &runs {
        reached.add(&r.methods);
    }
    let misses = if coverage {
        reached.misses()
    } else {
        Vec::new()
    };
    let text = summary(
        c,
        &runs,
        &shrunk,
        &reached,
        coverage.then_some(&misses),
        started.elapsed().as_secs(),
    );
    print!("{text}");
    // The run's record, which the nightly keeps.
    let _ = fs::write(out().join("summary.txt"), &text);
    if runs.iter().any(|r| r.broken.is_some()) {
        2
    } else if runs.iter().any(|r| !r.findings.is_empty()) {
        1
    } else if !misses.is_empty() {
        // The fuzzer no longer tests what it claims to: a failure of the
        // harness, not a finding.
        2
    } else {
        0
    }
}

/// Fuzzes one seed for `seconds`, starting again after each finding.
#[allow(clippy::too_many_arguments)]
fn fuzz_seed(
    c: &Common,
    seed: u64,
    spacing: u64,
    seconds: u64,
    programs: u64,
    mut first: u64,
    max_findings: usize,
    checks: bool,
) -> SeedRun {
    let mut r = SeedRun {
        seed,
        spacing,
        boots: 0,
        programs: 0,
        calls: 0,
        findings: Vec::new(),
        broken: None,
        methods: String::new(),
    };
    let start = Instant::now();
    let silence = c.silence.unwrap_or(SILENCE_S);
    loop {
        let used = start.elapsed().as_secs();
        if seconds != 0 && used + 5 >= seconds {
            break;
        }
        let left = if seconds == 0 { 0 } else { seconds - used };
        let done = r.programs;
        let plan = Plan {
            seed,
            first,
            programs: programs.saturating_sub(done),
            seconds: left,
            spacing,
            checks: checks && r.boots == 0,
            ..Plan::default()
        };
        if programs != 0 && plan.programs == 0 {
            break;
        }
        let ran = boot(
            &c.machine,
            &Boot {
                plan: octets(&plan),
                plant: c.plant.clone(),
                silence,
                // A run of `--programs` alone has as long as its programs
                // need.
                limit: if seconds == 0 {
                    PROGRAM_S * plan.programs
                } else {
                    left
                }
                .max(60)
                    + SLACK_S
                    + silence,
                slot: format!("seed-{seed:x}"),
            },
        );
        r.boots += 1;
        let (p, calls) = totals(&ran.uart);
        r.calls += calls;
        match &ran.end {
            End::Done => {
                r.programs += p;
                r.methods = ran
                    .uart
                    .lines()
                    .filter(|l| REACHED.iter().any(|p| l.starts_with(p)))
                    .map(|l| format!("{l}\n"))
                    .collect();
                break;
            }
            End::Broken(why) => {
                let _ = fs::write(out().join(format!("broken-{seed:x}.log")), &ran.uart);
                r.broken = Some(why.clone());
                break;
            }
            End::Finding(_) | End::Silent(..) => {
                let f = Finding::of(&c.machine, &ran, &plan, c.plant.as_deref())
                    .unwrap_or_else(|| fail("a finding with no report"));
                let dir = f.keep();
                eprintln!("xtask: finding: {} ({})", f.title, dir.display());
                // Outside the run's programs, every boot would meet it
                // again before its first program: the seed ends.
                if f.outside {
                    r.programs += p;
                    r.findings.push((f, dir));
                    break;
                }
                let next = ran.program().map_or(first + p + 1, |i| i.saturating_add(1));
                r.programs += next.saturating_sub(first);
                first = next;
                // A finding with a title the seed has met is the same bug
                // again, most likely: it is kept, but neither counts
                // towards `--max-findings` nor is shrunk.
                match r.findings.iter_mut().find(|(g, _)| g.title == f.title) {
                    Some((g, _)) => g.again.push(f.index),
                    None => r.findings.push((f, dir)),
                }
                if r.findings.len() >= max_findings {
                    break;
                }
            }
        }
    }
    if r.calls == 0 && r.broken.is_none() && r.findings.is_empty() {
        r.broken = Some("the run made no calls".into());
    }
    r
}

/// The run's summary for the job log, built here alone, so that
/// `--redact` will have one place to act (module docs).
fn summary(
    c: &Common,
    runs: &[SeedRun],
    shrunk: &[String],
    reached: &Reached,
    misses: Option<&Vec<String>>,
    secs: u64,
) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "\nkernel-call fuzzer: seed {:#x}, {}, {} on {} cores, {secs} s",
        c.seed,
        n(runs.len(), "seed"),
        c.machine.config,
        c.machine.smp
    );
    if let Some(p) = &c.plant {
        let _ = writeln!(s, "  plant armed: {p}");
    }
    for r in runs {
        let _ = writeln!(
            s,
            "  seed {:#x}: audit every {}, {}, {}, {}, {}{}",
            r.seed,
            r.spacing,
            n(r.boots, "boot"),
            n(r.programs, "program"),
            n(r.calls, "call"),
            n(r.findings.len(), "finding"),
            r.broken
                .as_ref()
                .map_or(String::new(), |b| format!(", the harness failed: {b}"))
        );
        for (f, dir) in &r.findings {
            let at = |i: Option<u64>| i.map_or("unknown".into(), |i| i.to_string());
            let _ = writeln!(
                s,
                "    {}: {}, in {}{}",
                f.title,
                if f.outside {
                    "outside the programs, in the self-checks or the warm-up".into()
                } else {
                    format!("program {}", at(f.index))
                },
                dir.display(),
                if f.again.is_empty() {
                    String::new()
                } else {
                    let again: Vec<String> = f.again.iter().map(|&i| at(i)).collect();
                    format!("; again at programs {}", again.join(", "))
                }
            );
        }
    }
    for l in shrunk {
        let _ = writeln!(s, "  {l}");
    }
    if reached.made != 0 {
        let _ = writeln!(
            s,
            "  health of the clean boots: {} made; invalid capability {}, job dying {}",
            n(reached.made, "call"),
            reached.share(reached.invalid),
            reached.share(reached.dying)
        );
    }
    match misses {
        Some(m) if m.is_empty() => {
            let _ = writeln!(
                s,
                "  coverage: every method made and ok, every fault kind arrived, but for {} exceptions",
                aspis_kfuzz::coverage::EXCEPTIONS.len()
            );
        }
        Some(m) => {
            let _ = writeln!(s, "  coverage falls short, over every seed together:");
            for l in m {
                let _ = writeln!(s, "    {l}");
            }
        }
        None => {}
    }
    if let Some(r) = runs.iter().rev().find(|r| !r.methods.is_empty()) {
        let _ = fs::write(out().join("methods.txt"), &r.methods);
        let _ = writeln!(
            s,
            "  the last clean seed's method table: {}",
            out().join("methods.txt").display()
        );
    }
    s
}

/// What a finding's directory, or a program file, holds: the program, and
/// the finding's title and seed and index if it has them.
struct Input {
    program: Program,
    title: Option<String>,
    seed: Option<u64>,
    index: Option<u64>,
    plant: Option<String>,
}

/// Reads `path`: a finding's directory, or a program's octets. A kept
/// program must read exactly (`aspis_kfuzz::program::Program::read_exact`).
fn input(path: &str) -> Input {
    let path = Path::new(path);
    let (file, info) = if path.is_dir() {
        (
            path.join("program"),
            fs::read_to_string(path.join("finding.txt")).ok(),
        )
    } else {
        (path.to_path_buf(), None)
    };
    let octets = fs::read(&file).unwrap_or_else(|e| fail(format!("{}: {e}", file.display())));
    let program = Program::read_exact(&octets)
        .unwrap_or_else(|e| fail(format!("{}: written by another build: {e}", file.display())));
    let field = |k: &str| {
        info.as_deref().and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()))
        })
    };
    Input {
        program,
        title: field("title:"),
        seed: field("seed:").and_then(|v| number(&v)),
        index: field("index:").and_then(|v| number(&v)),
        plant: field("plant:"),
    }
}

/// The program `args` name: a path, or `--seed` and `--index`.
fn named(args: &[String], c: &mut Common) -> Input {
    let mut index = None;
    let mut seed_given = false;
    let rest = options(args, c, |a, v| {
        match a {
            "--index" => index = Some(parse_u64(a, &v())),
            _ => return false,
        }
        true
    });
    if args.iter().any(|a| a == "--seed") {
        seed_given = true;
    }
    match (rest.first(), index) {
        (Some(p), None) => {
            let i = input(p);
            if c.plant.is_none() {
                c.plant = i.plant.clone();
            }
            i
        }
        (None, Some(i)) if seed_given => {
            let mut p = Program::new();
            generate(c.seed, i, &mut p);
            p.fit(c.machine.smp as usize);
            Input {
                program: p,
                title: None,
                seed: Some(c.seed),
                index: Some(i),
                plant: None,
            }
        }
        _ => fail("name a finding, a program, or --seed N --index I"),
    }
}

/// `cargo xtask fuzz kernel show`.
fn show(args: &[String], c: &mut Common) -> i32 {
    let i = named(args, c);
    print!("{}", i.program);
    0
}

/// What a replay found: failures in tries, and the first failure.
struct Replayed {
    failed: u64,
    tries: u64,
    first: Option<Finding>,
    broken: Option<String>,
}

/// Runs `p` alone up to `tries` times, each failure in a boot of its own,
/// and counts the failures with `title` (any finding without one). With
/// `stop`, it ends at the first.
#[allow(clippy::too_many_arguments)]
fn replay(
    m: &Machine,
    p: &Program,
    title: Option<&str>,
    plant: Option<&str>,
    spacing: u64,
    tries: u64,
    stop: bool,
    silence: u64,
    slot: &str,
) -> Replayed {
    let listed = listing(&[p]);
    let mut r = Replayed {
        failed: 0,
        tries: 0,
        first: None,
        broken: None,
    };
    while r.tries < tries {
        let plan = Plan {
            first: r.tries,
            programs: tries - r.tries,
            spacing,
            listed: &listed,
            ..Plan::default()
        };
        let ran = boot(
            m,
            &Boot {
                plan: octets(&plan),
                plant: plant.map(str::to_string),
                silence,
                limit: PROGRAM_S * (tries - r.tries) + SLACK_S + silence,
                slot: slot.to_string(),
            },
        );
        match &ran.end {
            End::Done => {
                r.tries = tries;
            }
            End::Broken(why) => {
                r.broken = Some(why.clone());
                break;
            }
            End::Finding(_) | End::Silent(..) => {
                let f = Finding::of(m, &ran, &plan, plant);
                let at = ran.program();
                let Some(at) = at else {
                    r.broken = Some(format!(
                        "a finding outside the program's runs: {:?}",
                        f.map(|f| f.message)
                    ));
                    break;
                };
                r.tries = at + 1;
                let same = f
                    .as_ref()
                    .is_some_and(|f| title.is_none_or(|t| t == f.title));
                if same {
                    r.failed += 1;
                    if r.first.is_none() {
                        r.first = f;
                    }
                    if stop {
                        break;
                    }
                }
            }
        }
    }
    r
}

/// `cargo xtask fuzz kernel replay`.
fn replay_command(args: &[String], c: &mut Common) -> i32 {
    let mut tries = REPLAY_TRIES;
    let mut stop = false;
    let mut kept = Vec::new();
    let mut rest = Vec::new();
    {
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--tries" => {
                    tries = parse_u64(a, it.next().map_or("", String::as_str)).max(1);
                }
                "--stop" => stop = true,
                _ => rest.push(a.clone()),
            }
        }
        kept.extend(rest);
    }
    let i = named(&kept, c);
    prepare(c);
    let spacing = c.spacing.unwrap_or(1);
    let silence = c.silence.unwrap_or(SILENCE_S);
    let r = replay(
        &c.machine,
        &i.program,
        i.title.as_deref(),
        c.plant.as_deref(),
        spacing,
        tries,
        stop,
        silence,
        "replay",
    );
    if let Some(b) = r.broken {
        eprintln!("xtask: the harness failed: {b}");
        return 2;
    }
    println!(
        "replay: {} in {}{}",
        n(r.failed, "failure"),
        n(r.tries, "try"),
        i.title
            .as_ref()
            .map_or(String::new(), |t| format!(", of \"{t}\""))
    );
    if r.failed == 0
        && let (Some(seed), Some(index)) = (i.seed, i.index)
    {
        // After the programs before it, with the audit after every call.
        let from = index.saturating_sub(BEFORE);
        let plan = Plan {
            seed,
            first: from,
            programs: index - from + 1,
            spacing,
            ..Plan::default()
        };
        let ran = boot(
            &c.machine,
            &Boot {
                plan: octets(&plan),
                plant: c.plant.clone(),
                silence,
                limit: PROGRAM_S * (BEFORE + 1) + SLACK_S,
                slot: "replay".into(),
            },
        );
        let f = Finding::of(&c.machine, &ran, &plan, c.plant.as_deref());
        let again = f
            .as_ref()
            .is_some_and(|f| i.title.as_ref().is_none_or(|t| *t == f.title));
        println!(
            "replay: after the {} programs before it: {}",
            index - from,
            match (&ran.end, again) {
                (_, true) => "failed again".to_string(),
                (End::Done, _) => "clean".to_string(),
                (e, _) => format!("{e:?}"),
            }
        );
        return i32::from(again);
    }
    i32::from(r.failed != 0)
}

/// What a shrink came to.
struct Shrunk {
    best: Program,
    boots: u32,
    /// Whether the shrinker ran out of proposals.
    done: bool,
}

/// Shrinks the program of finding `f`, kept in `dir`, for at most `budget`
/// seconds, or until it has at most `goal` records. Writes `dir/min`.
fn tmin(
    m: &Machine,
    f: &Finding,
    dir: &Path,
    budget: u64,
    goal: Option<usize>,
    silence: Option<u64>,
) -> Shrunk {
    let mut failed = f.program.unwrap_or_default();
    failed.fit(m.smp as usize);
    let listed = listing(&[&failed]);
    let mut kept: Vec<u8> = Vec::new();
    let mut s = Shrinking::new(failed, std::iter::empty());
    let mut skip = 0;
    let mut boots = 0;
    let mut done = false;
    let end = Instant::now() + Duration::from_secs(budget);
    let silence = silence.unwrap_or(SILENCE_S);
    while Instant::now() < end && goal.is_none_or(|g| s.shrinker.best().records().len() > g) {
        if kept.len() / 4 >= plan::MAX_KEPT {
            break;
        }
        let plan = Plan {
            first: skip,
            programs: SHRINK_BATCH,
            // As in the self-test: the audit after every call.
            spacing: 1,
            shrink: true,
            kept: &kept,
            listed: &listed,
            ..Plan::default()
        };
        let ran = boot(
            m,
            &Boot {
                plan: octets(&plan),
                plant: f.plant.clone(),
                silence,
                limit: PROGRAM_S * SHRINK_BATCH + SLACK_S,
                // The finding's directory names it, among shrinks at once.
                slot: format!(
                    "tmin-{}",
                    dir.file_name().map_or("".into(), |n| n.to_string_lossy())
                ),
            },
        );
        boots += 1;
        let found = Finding::of(m, &ran, &plan, f.plant.as_deref());
        match (&ran.end, ran.program()) {
            (End::Done, _) => {
                if ran.uart.contains("fuzz: shrink: no proposals left") {
                    done = true;
                    break;
                }
                skip += SHRINK_BATCH;
            }
            (End::Finding(_) | End::Silent(..), Some(i)) => {
                if found.as_ref().is_some_and(|x| x.title == f.title) {
                    kept.extend_from_slice(&(i as u32).to_le_bytes());
                    let mut failed = f.program.unwrap_or_default();
                    failed.fit(m.smp as usize);
                    let words = plan::Plan {
                        kept: &kept,
                        ..Plan::default()
                    };
                    s = Shrinking::new(failed, words.kept());
                    skip = 0;
                    eprintln!(
                        "xtask: tmin: {} records now",
                        s.shrinker.best().records().len()
                    );
                } else {
                    // Another failure: the proposals up to it are passed.
                    skip = i + 1;
                }
            }
            (e, _) => {
                eprintln!("xtask: tmin: a boot ended {e:?}; stopping");
                break;
            }
        }
    }
    let best = *s.shrinker.best();
    let min = dir.join("min");
    fs::create_dir_all(&min).unwrap();
    fs::write(min.join("program"), encode(&best)).unwrap();
    fs::write(min.join("program.txt"), best.to_string()).unwrap();
    let mut info = f.summary();
    let _ = writeln!(info, "shrunk: {} records", best.records().len());
    fs::write(min.join("finding.txt"), info).unwrap();
    Shrunk { best, boots, done }
}

/// `cargo xtask fuzz kernel tmin`.
fn tmin_command(args: &[String], c: &mut Common) -> i32 {
    let mut budget = 600;
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--budget" => budget = parse_u64(a, it.next().map_or("", String::as_str)),
            _ => rest.push(a.clone()),
        }
    }
    let Some(path) = rest.first().cloned() else {
        fail("tmin takes a finding's directory");
    };
    let i = named(&rest, c);
    let Some(t) = i.title.clone() else {
        fail("tmin takes a finding's directory, which says what failed");
    };
    // Every failing try of a hang costs a silence: the short one.
    let silence = match (t.as_str(), c.silence) {
        ("no heartbeat", None) => Some(HANG_SILENCE_S),
        _ => c.silence,
    };
    prepare(c);
    let f = Finding {
        title: t,
        message: String::new(),
        seed: i.seed.unwrap_or(0),
        index: i.index,
        outside: false,
        again: Vec::new(),
        spacing: c.spacing.unwrap_or(1),
        plant: c.plant.clone(),
        program: Some(i.program),
        report: String::new(),
        uart: String::new(),
        pcs: Vec::new(),
    };
    let s = tmin(&c.machine, &f, Path::new(&path), budget, None, silence);
    println!(
        "tmin: {}, from {}, in {}{}; in {}",
        n(s.best.records().len(), "record"),
        i.program.records().len(),
        n(s.boots, "boot"),
        if s.done { "" } else { ", out of time" },
        Path::new(&path).join("min").display()
    );
    0
}

/// The directory of the committed regressions.
fn regression_dir() -> PathBuf {
    root().join("fuzz/regressions/kernel")
}

/// `cargo xtask fuzz kernel regressions`: each committed regression, in
/// one boot of [`plan::MAX_LISTED`] at most, with the audit after every
/// call, and three programs of a fixed seed.
fn regressions(args: &[String], c: &mut Common) -> i32 {
    let rest = options(args, c, |_, _| false);
    if let Some(r) = rest.first() {
        fail(format!("regressions: unexpected {r}"));
    }
    prepare(c);
    i32::from(!run_regressions(c))
}

/// The committed regressions, each read as this build must write it
/// (`aspis_kfuzz::program::Program::read_exact`), in name order. A
/// regression this build wouldn't write fails loudly, never runs as some
/// other program.
pub fn committed_regressions() -> Result<Vec<(PathBuf, Program)>, String> {
    let mut files: Vec<PathBuf> = fs::read_dir(regression_dir())
        .map(|d| d.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default();
    // An iCloud conflict copy has a space in its name (CLAUDE.md).
    files.retain(|f| f.is_file() && !f.to_string_lossy().contains(' '));
    files.sort();
    files
        .into_iter()
        .map(|f| {
            let bytes = fs::read(&f).map_err(|e| format!("{}: {e}", f.display()))?;
            match Program::read_exact(&bytes) {
                Ok(p) => Ok((f, p)),
                Err(e) => Err(format!("{}: written by another build: {e}", f.display())),
            }
        })
        .collect()
}

/// Boots the committed regressions and the golden programs on `c`'s
/// machine, for a kernel and programs that are built. True when every
/// boot ended with `fuzz: done`.
fn run_regressions(c: &Common) -> bool {
    let progs = committed_regressions().unwrap_or_else(|e| fail(e));
    let mut failed = 0;
    for (n, chunk) in progs.chunks(plan::MAX_LISTED).enumerate() {
        let refs: Vec<&Program> = chunk.iter().map(|(_, p)| p).collect();
        let listed = listing(&refs);
        let plan = Plan {
            programs: chunk.len() as u64,
            spacing: 1,
            listed: &listed,
            ..Plan::default()
        };
        failed += check_boot(c, &plan, &format!("regressions-{n}"));
    }
    // Programs of a fixed seed, so the harness itself is run.
    let plan = Plan {
        seed: GOLDEN_SEED,
        programs: GOLDEN_PROGRAMS,
        spacing: 1,
        ..Plan::default()
    };
    failed += check_boot(c, &plan, "golden");
    println!(
        "regressions: {} committed, {} failed",
        progs.len(),
        n(failed, "boot")
    );
    failed == 0
}

/// `cargo xtask test`'s boot of the fuzzer (ADR 0068, rules 11 and 13):
/// the committed regressions and the golden programs, on
/// `max-v3` with 4 cores, for a test build that is there. It is no
/// fuzzing: the programs are fixed. True when it passed. [`build_for_test`] has
/// built what it needs besides.
pub fn regressions_for_test() -> bool {
    let c = Common {
        machine: Machine {
            config: "max-v3".into(),
            smp: 4,
        },
        no_build: true,
        plant: None,
        silence: None,
        spacing: None,
        seed: 0,
    };
    run_regressions(&c)
}

/// Builds the fuzzer's programs for [`regressions_for_test`].
pub fn build_for_test() {
    programs::build(Flavor::Test, programs::KERNEL_FUZZ);
}

/// The seed of the fixed programs every run of the regressions makes, and
/// how many it makes.
const GOLDEN_SEED: u64 = 0x6f6c_6467;
const GOLDEN_PROGRAMS: u64 = 3;

/// Boots `plan` and reports a failure; 1 for a failed boot.
fn check_boot(c: &Common, plan: &Plan<'_>, slot: &str) -> i32 {
    let ran = boot(
        &c.machine,
        &Boot {
            plan: octets(plan),
            plant: None,
            silence: c.silence.unwrap_or(SILENCE_S),
            limit: PROGRAM_S * plan.programs + SLACK_S,
            slot: slot.into(),
        },
    );
    match &ran.end {
        End::Done => 0,
        e => {
            eprintln!("xtask: {slot}: {e:?}; the log is in {}", ran.dir.display());
            // The report, symbolized, or the log's last lines: CI keeps no
            // file of this boot's.
            let text = symbolize::log(&ran.uart, None).text;
            let from = text.find("KERNEL PANIC").unwrap_or_else(|| {
                text.char_indices()
                    .rev()
                    .filter(|&(_, c)| c == '\n')
                    .nth(60)
                    .map_or(0, |(i, _)| i + 1)
            });
            eprint!("{}", &text[from..]);
            1
        }
    }
}

/// A planted bug, and what must show it (module docs;
/// `kernel/src/testing/plant.rs`).
struct Planted {
    name: &'static str,
    /// The records of its smallest program.
    smallest: usize,
    /// Whether a finding is this plant's.
    is: fn(&Finding) -> bool,
    /// Replays, and how many must fail.
    tries: (u64, u64),
}

const PLANTS: [Planted; 9] = [
    Planted {
        name: "status",
        smallest: 1,
        is: |f| {
            f.title.starts_with(&format!(
                "call {:#06x} returned ",
                kabi::call::WAIT_SET_REMOVE
            )) && f.title.ends_with("which it doesn't declare")
        },
        tries: (1, 1),
    },
    Planted {
        name: "rights-mask",
        smallest: 1,
        is: |f| f.title == "postcondition: cnode/copy" && f.message.contains(": its rights ("),
        tries: (1, 1),
    },
    Planted {
        name: "rights-grow",
        smallest: 1,
        is: |f| f.title == "audit: rights",
        tries: (1, 1),
    },
    Planted {
        name: "link",
        smallest: 1,
        is: |f| f.title == "audit: links",
        tries: (1, 1),
    },
    Planted {
        name: "charge",
        smallest: 1,
        is: |f| f.title == "leak",
        tries: (1, 1),
    },
    Planted {
        name: "wake",
        smallest: 1,
        is: |f| f.title == "audit: eventcounts" && f.message.contains("LostWakeup"),
        tries: (5, 3),
    },
    Planted {
        name: "overflow",
        smallest: 1,
        is: |f| {
            f.title
                .starts_with("attempt to add with overflow (kernel/src/testing/plant.rs:")
        },
        tries: (1, 1),
    },
    Planted {
        name: "deadline",
        smallest: 1,
        is: |f| f.title == "stuck" && f.message.contains("eventcount/wait"),
        tries: (1, 1),
    },
    Planted {
        name: "hang",
        smallest: 1,
        is: |f| f.title == "no heartbeat" && f.spins_in("aspis_kernel::testing::plant::spin"),
        tries: (1, 1),
    },
];

/// One plant's part of the self-test.
struct PlantRun {
    name: &'static str,
    /// The finding, if the plant's.
    found: Option<Finding>,
    /// What was found instead, or why nothing was.
    other: Option<String>,
    find_s: u64,
    replayed: Option<(u64, u64)>,
    shrunk: Option<usize>,
}

/// `cargo xtask fuzz kernel self-test` (module docs).
fn self_test(args: &[String], c: &mut Common) -> i32 {
    let mut budget = SELF_TEST_BUDGET_S;
    let mut only: Option<Vec<String>> = None;
    let mut shrink = "one".to_string();
    let rest = options(args, c, |a, v| {
        match a {
            "--budget" => budget = parse_u64(a, &v()),
            "--plants" => only = Some(v().split(',').map(str::to_string).collect()),
            "--shrink" => shrink = v(),
            _ => return false,
        }
        true
    });
    if let Some(r) = rest.first() {
        fail(format!("self-test: unexpected {r}"));
    }
    if c.plant.is_some() {
        fail("self-test arms each plant itself; drop --plant");
    }
    let start = Instant::now();
    prepare(c);
    let seed = sub_seed(c.seed, 0);
    let spacing = c.spacing.unwrap_or(1);
    let plants: Vec<&Planted> = PLANTS
        .iter()
        .filter(|p| only.as_ref().is_none_or(|o| o.iter().any(|n| n == p.name)))
        .collect();
    if plants.is_empty() {
        fail("self-test: no plant has those names");
    }
    let m = c.machine.clone();
    let silence = c.silence;

    // Find each, two at a time.
    let mut runs: Vec<PlantRun> = Vec::new();
    for group in plants.chunks(at_once(&m)) {
        let found: Vec<PlantRun> = thread::scope(|s| {
            let hs: Vec<_> = group
                .iter()
                .map(|p| {
                    let m = &m;
                    s.spawn(move || find_plant(m, p, seed, spacing, silence))
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for r in &found {
            eprintln!(
                "xtask: self-test: {}: {} in {} s",
                r.name,
                match (&r.found, &r.other) {
                    (Some(f), _) => format!("found as \"{}\"", f.title),
                    (None, Some(o)) => format!("not found: {o}"),
                    (None, None) => "not found".into(),
                },
                r.find_s
            );
        }
        runs.extend(found);
    }

    // Replay each one found, two at a time.
    let mut slots: Vec<(usize, &Planted)> = runs
        .iter()
        .enumerate()
        .filter(|(_, r)| r.found.as_ref().is_some_and(|f| f.program.is_some()))
        .map(|(i, r)| (i, *plants.iter().find(|p| p.name == r.name).unwrap()))
        .collect();
    for group in slots.chunks(at_once(&m)) {
        let results: Vec<(usize, Replayed)> = thread::scope(|s| {
            let hs: Vec<_> = group
                .iter()
                .map(|&(i, p)| {
                    let f = runs[i].found.as_ref().unwrap();
                    let m = &m;
                    s.spawn(move || {
                        let silence = if p.name == "hang" {
                            HANG_SILENCE_S
                        } else {
                            silence.unwrap_or(SILENCE_S)
                        };
                        let r = replay(
                            m,
                            f.program.as_ref().unwrap(),
                            Some(&f.title),
                            Some(p.name),
                            // As every replay and shrink: the audit after
                            // every call, whatever the finds' spacing.
                            1,
                            p.tries.0,
                            false,
                            silence,
                            &format!("replay-{}", p.name),
                        );
                        (i, r)
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for (i, r) in results {
            if let Some(b) = &r.broken {
                runs[i].other = Some(format!("its replay broke: {b}"));
            }
            runs[i].replayed = Some((r.failed, r.tries));
        }
    }
    slots.clear();

    // The seed with no plant is clean, as far as any plant was found.
    let last = runs
        .iter()
        .filter_map(|r| r.found.as_ref().and_then(|f| f.index))
        .max()
        .unwrap_or(0);
    let clean_plan = Plan {
        seed,
        programs: last + 1,
        spacing,
        ..Plan::default()
    };
    let clean = boot(
        &m,
        &Boot {
            plan: octets(&clean_plan),
            plant: None,
            silence: silence.unwrap_or(SILENCE_S),
            limit: PROGRAM_S * (last + 1) + SLACK_S,
            slot: "clean".into(),
        },
    );
    let clean_end = clean.end.clone();
    if !matches!(clean_end, End::Done) {
        let _ = fs::write(out().join("self-test-clean.log"), &clean.uart);
    }

    // Shrink one, chosen by the seed, but never the hang, whose every
    // failing try costs a silence; or, before a merge, all nine.
    let shrinkable = |hang: bool| -> Vec<usize> {
        runs.iter()
            .enumerate()
            .filter(|(_, r)| hang || r.name != "hang")
            .filter(|(_, r)| r.found.as_ref().is_some_and(|f| f.program.is_some()))
            .map(|(i, _)| i)
            .collect()
    };
    let chosen: Vec<usize> = match shrink.as_str() {
        "none" => Vec::new(),
        "all" => shrinkable(true),
        _ => {
            let one = shrinkable(false);
            one.get((seed % one.len().max(1) as u64) as usize)
                .copied()
                .into_iter()
                .collect()
        }
    };
    for group in chosen.chunks(at_once(&m)) {
        let left = budget.saturating_sub(start.elapsed().as_secs());
        let results: Vec<(usize, Shrunk)> = thread::scope(|s| {
            let hs: Vec<_> = group
                .iter()
                .map(|&i| {
                    let f = runs[i].found.as_ref().unwrap();
                    let p = PLANTS.iter().find(|p| p.name == runs[i].name).unwrap();
                    let m = &m;
                    let quiet = if p.name == "hang" {
                        Some(silence.unwrap_or(HANG_SILENCE_S))
                    } else {
                        silence
                    };
                    s.spawn(move || {
                        let dir = out().join("self-test").join(p.name);
                        (i, tmin(m, f, &dir, left, Some(2 * p.smallest), quiet))
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for (i, s) in results {
            runs[i].shrunk = Some(s.best.records().len());
        }
    }

    // The verdict.
    let secs = start.elapsed().as_secs();
    let mut ok = true;
    let mut s = String::new();
    let _ = writeln!(
        s,
        "\nkernel-call fuzzer self-test: seed {seed:#x}, audit every {spacing}, {} on {} cores, {secs} s of {budget}",
        m.config, m.smp
    );
    for r in &runs {
        let p = PLANTS.iter().find(|p| p.name == r.name).unwrap();
        let found = r.found.is_some() && r.find_s <= PLANT_FIND_S + SLACK_S;
        let replayed = r.replayed.is_some_and(|(k, _)| k >= p.tries.1);
        let shrunk = r.shrunk.is_none_or(|n| n <= 2 * p.smallest);
        ok &= found && replayed && shrunk && r.other.is_none();
        let _ = writeln!(
            s,
            "  {:<12} {}{}{}{}",
            r.name,
            match &r.found {
                Some(f) => format!(
                    "found in {} s at program {}, \"{}\", {} records",
                    r.find_s,
                    f.index.map_or("?".into(), |i| i.to_string()),
                    f.title,
                    f.program.as_ref().map_or(0, |p| p.records().len())
                ),
                None => format!("NOT FOUND in {} s", r.find_s),
            },
            r.replayed.map_or(String::new(), |(k, n)| format!(
                "; replayed {k} of {n}{}",
                if replayed { "" } else { ", TOO FEW" }
            )),
            r.shrunk.map_or(String::new(), |n| format!(
                "; shrunk to {n} records{}",
                if shrunk { "" } else { ", TOO MANY" }
            )),
            r.other.as_ref().map_or(String::new(), |o| format!("; {o}"))
        );
    }
    let clean_ok = matches!(clean_end, End::Done);
    ok &= clean_ok;
    let _ = writeln!(
        s,
        "  without a plant, programs 0 to {last}: {}",
        if clean_ok {
            "clean".into()
        } else {
            format!("{clean_end:?}")
        }
    );
    if secs > budget {
        ok = false;
        let _ = writeln!(s, "  OVER the budget of {budget} s");
    }
    let _ = writeln!(s, "  {}", if ok { "passed" } else { "FAILED" });
    print!("{s}");
    let broken = matches!(clean_end, End::Broken(_));
    if broken { 2 } else { i32::from(!ok) }
}

/// Fuzzes with plant `p` armed until a finding, or [`PLANT_FIND_S`].
fn find_plant(m: &Machine, p: &Planted, seed: u64, spacing: u64, silence: Option<u64>) -> PlantRun {
    let silence = if p.name == "hang" {
        HANG_SILENCE_S
    } else {
        silence.unwrap_or(SILENCE_S)
    };
    let plan = Plan {
        seed,
        seconds: PLANT_FIND_S,
        spacing,
        ..Plan::default()
    };
    let start = Instant::now();
    let ran = boot(
        m,
        &Boot {
            plan: octets(&plan),
            plant: Some(p.name.into()),
            silence,
            limit: PLANT_FIND_S + SLACK_S + silence,
            slot: format!("plant-{}", p.name),
        },
    );
    let find_s = start.elapsed().as_secs();
    if !ran
        .uart
        .contains(&format!("fuzz: plant {} is armed", p.name))
    {
        return PlantRun {
            name: p.name,
            found: None,
            other: Some("the kernel didn't arm it".into()),
            find_s,
            replayed: None,
            shrunk: None,
        };
    }
    let f = Finding::of(m, &ran, &plan, Some(p.name));
    let (found, other) = match (f, &ran.end) {
        (Some(f), _) if (p.is)(&f) => {
            let dir = out().join("self-test").join(p.name);
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            if let Some(prog) = &f.program {
                fs::write(dir.join("program"), encode(prog)).unwrap();
                fs::write(dir.join("program.txt"), prog.to_string()).unwrap();
            }
            fs::write(dir.join("uart.log"), &f.uart).unwrap();
            fs::write(dir.join("report.txt"), &f.report).unwrap();
            fs::write(dir.join("finding.txt"), f.summary()).unwrap();
            (Some(f), None)
        }
        (Some(f), _) => (None, Some(format!("found something else: {}", f.message))),
        (None, End::Done) => (None, Some("the run ended clean".into())),
        (None, e) => (None, Some(format!("{e:?}"))),
    };
    if found.is_none() {
        let _ = fs::write(out().join(format!("self-test-{}.log", p.name)), &ran.uart);
    }
    PlantRun {
        name: p.name,
        found,
        other,
        find_s,
        replayed: None,
        shrunk: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_of_the_harness_is_no_finding() {
        assert_eq!(
            harness_failure("the fuzzer itself failed: it made no calls"),
            Some("it made no calls")
        );
        let fault = "root server thread 0x41000: unmapped fault at PC 0x400000, ESR 0x92000046, address 0x0 (kernel/src/sched/fault.rs:150)";
        assert_eq!(harness_failure(fault), Some(fault));
        assert_eq!(harness_failure("audit: links: slot 0x4000"), None);
        assert_eq!(harness_failure("fuzz finding: a root server thread "), None);
    }

    #[test]
    fn titles() {
        assert_eq!(
            title("fuzz finding: leak: the root job's accounts differ after a program: x"),
            "leak"
        );
        assert_eq!(
            title("fuzz finding: call 0x0012 returned 0x14, which it doesn't declare"),
            "call 0x0012 returned 0x14, which it doesn't declare"
        );
        assert_eq!(
            title("audit: links: slot 0x4000 holds 0x5000 (kernel/src/testing/audit.rs:12)"),
            "audit: links"
        );
        assert_eq!(
            title("postcondition: cnode/copy: slot 0x12's ... its rights"),
            "postcondition: cnode/copy"
        );
        assert_eq!(
            title("attempt to add with overflow (kernel/src/testing/plant.rs:150)"),
            "attempt to add with overflow (kernel/src/testing/plant.rs:150)"
        );
        assert_eq!(
            title("index 12 out of range for slice of length 4 (crates/kvm/src/a.rs:3)"),
            "index # out of range for slice of length # (crates/kvm/src/a.rs:3)"
        );
        assert_eq!(
            title("no heartbeat: the UART was silent for 61 s"),
            "no heartbeat"
        );
        // One check's failures on any call are one title.
        let target = |call: &str| {
            title(&format!(
                "postcondition: target: call {call} went ahead on Thread {{ ptr: 0x1 }}, without a right it needs"
            ))
        };
        assert_eq!(target("0x0415"), "postcondition: target");
        assert_eq!(target("0x0408"), target("0x0415"));
    }

    #[test]
    fn outside_the_programs() {
        let ran = |index| Ran {
            end: End::Done,
            uart: String::new(),
            dir: PathBuf::new(),
            index,
            base: None,
        };
        let warm_up = ran(Some(plan::OUTSIDE));
        assert_eq!((warm_up.program(), warm_up.outside()), (None, true));
        let program = ran(Some(7));
        assert_eq!((program.program(), program.outside()), (Some(7), false));
        let unknown = ran(None);
        assert_eq!((unknown.program(), unknown.outside()), (None, false));
    }

    #[test]
    fn counts() {
        assert_eq!(n(1u64, "try"), "1 try");
        assert_eq!(n(3u64, "try"), "3 tries");
        assert_eq!(n(0usize, "boot"), "0 boots");
        assert_eq!(n(1usize, "seed"), "1 seed");
    }

    /// The seeds' lines add up, and coverage names what no seed reached,
    /// and no exception.
    #[test]
    fn coverage_adds_the_seeds_up() {
        let mut all = String::new();
        for m in aspis_kfuzz::table::METHODS {
            let _ = writeln!(
                all,
                "fuzz: method {}/{} 2 made 1 ok 1 refused",
                m.interface_name, m.name
            );
        }
        for k in aspis_kfuzz::coverage::FAULT_KINDS {
            let _ = writeln!(all, "fuzz: fault {k} 1");
        }
        let _ = writeln!(
            all,
            "fuzz: health: 400 made, 40 invalid capability, 4 job dying"
        );
        let mut r = Reached::default();
        r.add(&all);
        // Every exception reached: each is stale.
        let n = aspis_kfuzz::coverage::EXCEPTIONS.len();
        assert_eq!(r.misses().len(), n, "{:?}", r.misses());
        assert_eq!((r.made, r.invalid, r.dying), (400, 40, 4));
        assert_eq!(r.share(r.invalid), "10.0 %");

        // Two seeds: one made `cnode/copy` and refused it, the other had it
        // ok; neither met a debug fault, and neither reached an exception.
        let (mut one, mut two) = (String::new(), String::new());
        for l in all.lines() {
            let exception = aspis_kfuzz::coverage::EXCEPTIONS.iter().find(|e| {
                l.starts_with(&format!("fuzz: method {} ", e.what))
                    || l.starts_with(&format!("fuzz: fault {} ", e.what))
            });
            // A method that needn't return ok must still be made.
            if let Some(e) = exception
                && e.never == aspis_kfuzz::coverage::Never::Ok
            {
                one += &format!("fuzz: method {} 1 made 0 ok 1 refused\n", e.what);
                continue;
            }
            if exception.is_some() || l == "fuzz: fault debug 1" {
                continue;
            }
            if l.starts_with("fuzz: method cnode/copy ") {
                one += "fuzz: method cnode/copy 1 made 0 ok 1 refused\n";
                two += "fuzz: method cnode/copy 1 made 1 ok 0 refused\n";
            } else {
                one += &format!("{l}\n");
            }
        }
        let mut r = Reached::default();
        r.add(&one);
        assert_eq!(
            r.misses(),
            ["cnode/copy never returned ok", "no debug fault arrived"]
        );
        r.add(&two);
        assert_eq!(r.misses(), ["no debug fault arrived"]);
        assert_eq!(r.methods["cnode/copy"], (2, 1));
    }

    /// Every committed regression is a program this build writes, so the
    /// host tests catch one a change of the table or the format has made
    /// stale before any boot does (ADR 0068, rule 13).
    #[test]
    fn regressions_read_exactly() {
        if let Err(e) = committed_regressions() {
            panic!("{e}");
        }
    }

    #[test]
    fn numbers() {
        assert_eq!(number("0x1f, x"), Some(0x1f));
        assert_eq!(number(" 42 programs"), Some(42));
        assert_eq!(
            after("fuzz: seed 0x5, program 17, audit every 8", "program "),
            Some(17)
        );
    }
}
