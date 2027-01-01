// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The harness's pure logic: libFuzzer's status lines (as captured from
//! real runs in C71), `/usr/bin/time -p`, the targets a change selects,
//! smoke time boxes, dictionary escaping, and run records.

use fuzz_gate::{
    NIGHTLY_SHARDS, TARGETS, dict,
    harness::{self, InnerLog, RunRecord, Status},
};

/// A normal-mode run of kargs-parse, abridged.
const NORMAL: &str = "INFO: Seed: 7
#190\tINITED cov: 268 ft: 1171 corp: 172/45Kb exec/s: 0 rss: 27Mb
#131072\tpulse  cov: 268 ft: 1219 corp: 198/54Kb lim: 3257 exec/s: 65536 rss: 28Mb
#203700\tREDUCE cov: 268 ft: 1226 corp: 199/51Kb lim: 3477 exec/s: 67900 rss: 28Mb L: 122/3185 MS: 1 EraseBytes-
#203850\tDONE   cov: 268 ft: 1226 corp: 199/51Kb lim: 3477 exec/s: 50962 rss: 28Mb
Done 203850 runs in 4 second(s)
stat::number_of_executed_units: 203850
real 4.00
user 3.90
sys 0.09
";

/// A fork-mode run with two workers, abridged.
const FORK: &str = "INFO: -fork=2: fuzzing in separate process(s)
#152147: cov: 266 ft: 608 corp: 70 exec/s: 76073 oom/timeout/crash: 0/0/0 time: 2s job: 1 dft_time: 0
#810072: cov: 275 ft: 1209 corp: 253 exec/s: 82597 oom/timeout/crash: 1/2/3 time: 6s job: 3 dft_time: 0
INFO: fuzzed for 6 seconds, wrapping up soon
INFO: exiting: 0 time: 6s
real 6.12
user 10.57
sys 1.60
";

#[test]
fn status_lines() {
    assert_eq!(
        harness::last_status(NORMAL),
        Status {
            execs: 203_850,
            cov: 268,
            ft: 1226,
            corpus: 199,
            ..Status::default()
        }
    );
    assert_eq!(
        harness::last_status(FORK),
        Status {
            execs: 810_072,
            cov: 275,
            ft: 1209,
            corpus: 253,
            ooms: 1,
            timeouts: 2,
            crashes: 3,
        }
    );
    assert_eq!(harness::status_line("INFO: Seed: 7"), None);
    assert_eq!(harness::status_line("#12 no coverage here"), None);
}

/// A real fork-mode run, stopped by the harness's SIGINT: idl-front-end,
/// `-fork=2`, 2,300 s, on aarch64 macOS. Abridged: most of the parent's
/// status lines are left out, and so are the inner log's `NEW` and
/// `REDUCE` lines, which the console copy it was taken from drops. After
/// its last status line, the parent prints one job's whole log.
const FORK_INTERRUPTED: &str = include_str!("data/fork-interrupted.log");

#[test]
fn a_fork_mode_run_reports_the_parents_figures() {
    let parent = Status {
        execs: 550_972,
        cov: 7690,
        ft: 26_849,
        corpus: 2397,
        ..Status::default()
    };
    assert_eq!(harness::last_status(FORK_INTERRUPTED), parent);
    // The parent counts only its jobs' executions, all after its corpus
    // load.
    assert_eq!(harness::fuzz_execs(FORK_INTERRUPTED), 550_972);
    // The inner log is left out, and /usr/bin/time's lines after it are
    // still read.
    let own: Vec<&str> = harness::own_lines(FORK_INTERRUPTED).collect();
    assert_eq!(
        own.last(),
        Some(
            &"#550972: cov: 7690 ft: 26849 corp: 2397 exec/s: 71 oom/timeout/crash: 0/0/0 time: 2366s job: 95 dft_time: 0"
        )
    );
    assert!(!own.iter().any(|l| l.contains("INITED")));
    let (cpu, wall) = harness::time_p(FORK_INTERRUPTED).unwrap();
    assert!((cpu - 4648.52).abs() < 1e-6 && (wall - 2366.12).abs() < 1e-9);
}

/// A fork-mode run with `-ignore_crashes=1`, in the formats and control
/// flow of libFuzzer's `FuzzerFork.cpp` (abridged: no `NEW` lines). The
/// parent prints a job's status line before it counts that job. Jobs 1
/// and 2 crash: the parent counts each and prints only its `ERROR:` lines,
/// and goes on. Jobs 3 and 4 exit 0. After job 4 the run is over its time
/// budget, so the parent stops its jobs and exits with job 4's exit code,
/// 0. With crashes ignored it never prints an inner log. Its last status
/// line carries the crashes counted before job 4.
const FORK_CRASHES: &str = "INFO: -fork=2: fuzzing in separate process(s)
INFO: -fork=2: 70 seed inputs, starting to fuzz in /tmp/libFuzzerTemp.FuzzWithFork7.dir
#152147: cov: 266 ft: 608 corp: 70 exec/s: 76073 oom/timeout/crash: 0/0/0 time: 2s job: 1 dft_time: 0
==4101== ERROR: libFuzzer: deadly signal
#310072: cov: 270 ft: 900 corp: 120 exec/s: 80000 oom/timeout/crash: 0/0/1 time: 4s job: 2 dft_time: 0
==4102== ERROR: libFuzzer: deadly signal
#420311: cov: 275 ft: 1209 corp: 253 exec/s: 82597 oom/timeout/crash: 0/0/2 time: 6s job: 3 dft_time: 0
#530118: cov: 276 ft: 1250 corp: 260 exec/s: 80000 oom/timeout/crash: 0/0/2 time: 8s job: 4 dft_time: 0
INFO: fuzzed for 8 seconds, wrapping up soon
INFO: exiting: 0 time: 8s
real 8.12
user 14.57
sys 1.60
";

/// A fork-mode run that ends on a finding, with `-ignore_ooms=1
/// -ignore_timeouts=1 -ignore_crashes=0`, abridged to its first and last
/// status lines. The parent counted the OOMs and timeouts of jobs 1 to 5
/// and went on. Then job 6 crashed: its status line, printed before the
/// parent counts it, shows no crash. The parent printed job 6's whole log,
/// with its own status and `stat::` lines, and exited with its exit code.
/// This is the Linux shape. On macOS the parent compares and exits with a
/// job's raw wait status, so it would count no OOM or timeout here, and
/// it would print `INFO: exiting: 19712` (77 << 8) and exit 0, the low
/// byte; the tests below take the run's exit status from their case.
const FORK_FINDING: &str = "INFO: -fork=2: fuzzing in separate process(s)
INFO: -fork=2: 70 seed inputs, starting to fuzz in /tmp/libFuzzerTemp.FuzzWithFork8.dir
#152147: cov: 266 ft: 608 corp: 70 exec/s: 76073 oom/timeout/crash: 0/0/0 time: 1s job: 1 dft_time: 0
#810072: cov: 275 ft: 1209 corp: 253 exec/s: 82597 oom/timeout/crash: 2/3/0 time: 6s job: 6 dft_time: 0
INFO: log from the inner process:
INFO: Seed: 9
INFO: seed corpus: files: 9 min: 1b max: 40b total: 120b rss: 27Mb
#10\tINITED cov: 250 ft: 400 corp: 9/120b exec/s: 0 rss: 27Mb
#4096\tpulse  cov: 251 ft: 410 corp: 12/200b lim: 40 exec/s: 4096 rss: 28Mb
==4106== ERROR: libFuzzer: deadly signal
SUMMARY: libFuzzer: deadly signal
stat::number_of_executed_units: 900000
stat::average_exec_per_sec:     4096
INFO: exiting: 77 time: 6s
real 6.20
user 10.60
sys 1.60
";

#[test]
fn a_fork_mode_parent_reports_its_counts() {
    assert_eq!(
        harness::last_status(FORK_CRASHES),
        Status {
            execs: 530_118,
            cov: 276,
            ft: 1250,
            corpus: 260,
            crashes: 2,
            ..Status::default()
        }
    );
    assert_eq!(harness::fuzz_execs(FORK_CRASHES), 530_118);
    let (cpu, wall) = harness::time_p(FORK_CRASHES).unwrap();
    assert!((cpu - 16.17).abs() < 1e-9 && (wall - 8.12).abs() < 1e-9);
    // The inner job's lines, its stat:: count among them, are left out.
    assert_eq!(
        harness::last_status(FORK_FINDING),
        Status {
            execs: 810_072,
            cov: 275,
            ft: 1209,
            corpus: 253,
            ooms: 2,
            timeouts: 3,
            crashes: 0,
        }
    );
    assert_eq!(harness::fuzz_execs(FORK_FINDING), 810_072);
    let (cpu, wall) = harness::time_p(FORK_FINDING).unwrap();
    assert!((cpu - 12.2).abs() < 1e-9 && (wall - 6.2).abs() < 1e-9);
}

/// What `run`'s stderr loop makes of a log: the first inner log's start,
/// with the harness's flag to stop the run set from line `stop` on (or
/// never).
fn inner_log(log: &str, stop: Option<usize>) -> InnerLog {
    log.lines()
        .enumerate()
        .find_map(|(i, l)| InnerLog::starts(l, stop.is_some_and(|s| i >= s)))
        .unwrap_or_default()
}

/// The line of `log` that starts with `prefix`.
fn line_of(log: &str, prefix: &str) -> usize {
    log.lines().position(|l| l.starts_with(prefix)).unwrap()
}

#[test]
fn a_fork_mode_inner_log_before_the_stop_is_a_finding() {
    let log = FORK_FINDING;
    // macOS: job 6 crashed, the parent printed its log and exited with
    // its raw wait status, whose low byte is 0. The harness hadn't
    // stopped the run, and no new artifact need be written: the inner
    // log alone makes it unclean.
    let inner = inner_log(log, None);
    assert_eq!(inner, InnerLog::BeforeStop);
    assert!(harness::inner_log_is_finding(inner, log));
    assert!(!harness::ended_cleanly(Some(0), false, true, inner, log));
    // The harness's timer may fire while the parent waits for its other
    // jobs: the inner log was read before the flag was set, so it is
    // still a finding, even when the run then exits 72 or 0.
    let stop = Some(log.lines().count() - 3);
    assert_eq!(inner_log(log, stop), InnerLog::BeforeStop);
    assert!(!harness::ended_cleanly(Some(0), true, true, inner, log));
    assert!(!harness::ended_cleanly(
        Some(harness::INTERRUPTED),
        true,
        true,
        inner,
        log
    ));
    // Linux: the same finding exits 77, unclean by its exit status alone.
    assert!(!harness::ended_cleanly(Some(77), false, true, inner, log));
    assert!(!harness::ended_cleanly(
        Some(77),
        false,
        true,
        InnerLog::Absent,
        ""
    ));
    // A stopped job's log that began before the harness's flag was set
    // was no SIGINT of the harness's: it is a finding too.
    let unasked = inner_log(FORK_INTERRUPTED, None);
    assert_eq!(unasked, InnerLog::BeforeStop);
    assert!(harness::inner_log_is_stop(FORK_INTERRUPTED));
    assert!(!harness::ended_cleanly(
        Some(0),
        false,
        true,
        unasked,
        FORK_INTERRUPTED
    ));
}

#[test]
fn a_fork_mode_finding_read_after_the_stop_is_a_finding() {
    let log = FORK_FINDING;
    // Job 6 crashed just before the time box. The parent merged first,
    // and the harness read the inner log's first line only after its
    // timer set the flag. The log is a finding's, not a stopped job's, so
    // the run is unclean, on macOS with exit 0 and no new artifact.
    let stop = line_of(log, harness::INNER_LOG);
    let inner = inner_log(log, Some(stop));
    assert_eq!(inner, InnerLog::AfterStop);
    assert!(!harness::inner_log_is_stop(log));
    assert!(harness::inner_log_is_finding(inner, log));
    assert!(!harness::ended_cleanly(Some(0), true, true, inner, log));
    let stop = line_of(log, "#810072:");
    assert_eq!(inner_log(log, Some(stop)), InnerLog::AfterStop);
    assert!(!harness::ended_cleanly(Some(0), true, true, inner, log));
    // A timeout's and an OOM's logs are findings' too.
    for report in [
        "==4106== ERROR: libFuzzer: timeout after 10 seconds",
        "==4106== ERROR: libFuzzer: out-of-memory (used: 2100Mb; exceeds: 2048Mb)",
    ] {
        let log = format!(
            "#9: cov: 1 ft: 1 corp: 1 exec/s: 1 oom/timeout/crash: 0/0/0 time: 1s job: 1 dft_time: 0\n{}\n#4096\tpulse  cov: 251 ft: 410 corp: 12/200b lim: 40 exec/s: 4096 rss: 28Mb\n{report}\nINFO: exiting: 0 time: 6s\n",
            harness::INNER_LOG
        );
        assert!(!harness::inner_log_is_stop(&log));
        assert!(!harness::ended_cleanly(
            Some(0),
            true,
            true,
            InnerLog::AfterStop,
            &log
        ));
    }
    // A log with a finding's report is a finding's, even if it also has
    // the interrupt line.
    let both = format!(
        "{}\n==4106== ERROR: libFuzzer: deadly signal\n==4106== libFuzzer: run interrupted; exiting\n",
        harness::INNER_LOG
    );
    assert!(!harness::inner_log_is_stop(&both));
    // No inner log is no stopped job's.
    assert!(!harness::inner_log_is_stop(FORK));
    assert!(!harness::inner_log_is_stop(
        "==96053== libFuzzer: run interrupted; exiting\n"
    ));
}

#[test]
fn a_fork_mode_inner_log_after_the_stop_is_clean() {
    let log = FORK_INTERRUPTED;
    // The real macOS run, stopped by the harness: the flag was set before
    // the SIGINT, so before the stopped job's log began, and that log
    // ends in the job's "run interrupted" line. The parent exited with
    // the job's raw status, 18432 (72 << 8), so 0.
    let stop = line_of(log, harness::INNER_LOG);
    let inner = inner_log(log, Some(stop));
    assert_eq!(inner, InnerLog::AfterStop);
    assert!(harness::inner_log_is_stop(log));
    assert!(!harness::inner_log_is_finding(inner, log));
    assert!(harness::ended_cleanly(Some(0), true, true, inner, log));
    // The flag set well before the inner log, as when the parent was
    // merging when the SIGINT came.
    let stop = line_of(log, "#550972:");
    assert_eq!(inner_log(log, Some(stop)), InnerLog::AfterStop);
    // Linux, or a SIGINT while no job or merge subprocess ran: no inner
    // log, exit 72.
    assert!(harness::ended_cleanly(
        Some(harness::INTERRUPTED),
        true,
        true,
        InnerLog::Absent,
        ""
    ));
    // A run that ran out its backstop or exits 0 by itself, with no inner
    // log, is clean; 72 without the harness's stop isn't.
    assert_eq!(inner_log(FORK, None), InnerLog::Absent);
    assert_eq!(inner_log(FORK_CRASHES, None), InnerLog::Absent);
    assert!(!harness::inner_log_is_finding(InnerLog::Absent, FORK));
    assert!(harness::ended_cleanly(
        Some(0),
        false,
        true,
        InnerLog::Absent,
        FORK_CRASHES
    ));
    assert!(!harness::ended_cleanly(
        Some(harness::INTERRUPTED),
        false,
        true,
        InnerLog::Absent,
        FORK
    ));
    // Killed by a signal: no exit code.
    assert!(!harness::ended_cleanly(
        None,
        true,
        true,
        InnerLog::Absent,
        ""
    ));
}

#[test]
fn a_normal_mode_run_ends_by_its_exit_status() {
    assert_eq!(inner_log(NORMAL, None), InnerLog::Absent);
    assert!(harness::ended_cleanly(
        Some(0),
        false,
        false,
        InnerLog::Absent,
        NORMAL
    ));
    assert!(harness::ended_cleanly(
        Some(harness::INTERRUPTED),
        true,
        false,
        InnerLog::Absent,
        NORMAL
    ));
    for code in [Some(1), Some(70), Some(71), Some(77), None] {
        assert!(!harness::ended_cleanly(
            code,
            true,
            false,
            InnerLog::Absent,
            NORMAL
        ));
    }
    assert!(!harness::ended_cleanly(
        Some(harness::INTERRUPTED),
        false,
        false,
        InnerLog::Absent,
        NORMAL
    ));
    // In normal mode an inner-log line, which only a target could print,
    // changes nothing, before the stop or after it.
    for inner in [InnerLog::BeforeStop, InnerLog::AfterStop] {
        assert!(harness::ended_cleanly(
            Some(0),
            false,
            false,
            inner,
            FORK_FINDING
        ));
    }
    // Only the marker line starts an inner log.
    assert_eq!(InnerLog::starts("INFO: Seed: 7", false), None);
    assert_eq!(
        InnerLog::starts("INFO: log from the inner process:", true),
        Some(InnerLog::AfterStop)
    );
}

#[test]
fn executions_after_the_corpus_load() {
    // Normal mode: the INITED line's count is the corpus load's.
    assert_eq!(harness::fuzz_execs(NORMAL), 203_850 - 190);
    assert_eq!(
        harness::fuzzing_start("#190\tINITED cov: 268 ft: 1171 corp: 172/45Kb exec/s: 0 rss: 27Mb"),
        Some(190)
    );
    // Fork mode's start line has no count; the parent counts none of
    // its load.
    assert_eq!(
        harness::fuzzing_start(
            "INFO: -fork=2: 70 seed inputs, starting to fuzz in /tmp/libFuzzerTemp.FuzzWithFork7.dir"
        ),
        Some(0)
    );
    assert_eq!(harness::fuzzing_start("INFO: Seed: 7"), None);
    // A run that never finished its load counts every execution.
    assert_eq!(
        harness::fuzz_execs("#40\tNEW cov: 1 ft: 1 corp: 1/1b\n"),
        40
    );
    // Normal mode has no inner log, so every line is its own.
    assert_eq!(harness::own_lines(NORMAL).count(), NORMAL.lines().count());
}

#[test]
fn measured_cpu_time() {
    let (cpu, wall) = harness::time_p(NORMAL).unwrap();
    assert!((cpu - 3.99).abs() < 1e-9 && (wall - 4.0).abs() < 1e-9);
    let (cpu, wall) = harness::time_p(FORK).unwrap();
    assert!((cpu - 12.17).abs() < 1e-9 && (wall - 6.12).abs() < 1e-9);
    assert_eq!(harness::time_p("real 1.0\n"), None);
    // Neither a line that only ends in the word nor one without a number.
    let words = "real 4.0\nuser 3.0\nsys 1.0\nunreal\nMS: 1 real x\n";
    assert_eq!(harness::time_p(words), Some((4.0, 4.0)));
}

fn names(paths: &[&str]) -> Vec<&'static str> {
    let paths: Vec<String> = paths.iter().map(|p| p.to_string()).collect();
    harness::selected_by(TARGETS, &paths)
        .iter()
        .map(|t| t.name)
        .collect()
}

#[test]
fn a_change_selects_its_targets() {
    assert_eq!(
        names(&["crates/kargs/src/lib.rs"]),
        ["kargs-parse", "kargs-grub"]
    );
    // grammars/ also selects the ABNF targets that read every grammar.
    assert_eq!(
        names(&["grammars/kernel-args.vectors"]),
        [
            "abnf-grammar",
            "abnf-match",
            "abnf-vectors",
            "kargs-parse",
            "kargs-grub"
        ]
    );
    assert_eq!(
        names(&["grammars/constraint.abnf"]),
        [
            "abnf-grammar",
            "abnf-match",
            "abnf-vectors",
            "abnf-constraint"
        ]
    );
    // crates/abnf is the reference matcher, so it selects kargs-parse,
    // whose oracle matches against kernel-args.abnf, the idl- targets,
    // whose oracles match against names.abnf, idl.abnf and the generated
    // grammars, object-id-text, whose oracle matches against
    // object-id.abnf, initfs-parse, whose one-way check matches against
    // initfs.abnf, the call- targets, whose oracles match against
    // call-header.abnf, names-resolve, whose oracle matches against
    // namespace.abnf, x509-certificate, whose oracle matches against
    // identity-uri.abnf, the tree- targets, whose oracles match against
    // authorization-tree.abnf and the records' generated grammar,
    // authzen-answer and authzen-request, whose one-way checks match against
    // authzen.abnf, key-record, whose oracle matches against its records', the rpc-
    // targets, whose oracles match against call-header.abnf, authz-state,
    // whose oracle matches against the audit log's, crash-copy, whose oracle
    // matches against its head's, net-settings, whose oracle matches against
    // net-settings.abnf, log-ring and log-kept, whose oracles match against
    // the record's, and token-read, whose oracle matches against token.abnf.
    assert_eq!(
        names(&["crates/abnf/src/matcher.rs"]),
        [
            "abnf-grammar",
            "abnf-match",
            "abnf-vectors",
            "abnf-constraint",
            "abnf-generated",
            "kargs-parse",
            "idl-names",
            "idl-front-end",
            "idl-decode",
            "idl-generated",
            "object-id-text",
            "initfs-parse",
            "call-header",
            "call-protocol",
            "call-stream",
            "call-server",
            "call-client",
            "call-envelope",
            "call-text",
            "idl-bind",
            "names-resolve",
            "x509-certificate",
            "tree-proof",
            "tree-root",
            "tree-record",
            "authzen-answer",
            "key-record",
            "rpc-frame",
            "rpc-translate",
            "authz-state",
            "crash-copy",
            "net-settings",
            "log-ring",
            "log-kept",
            "authzen-request",
            "token-read"
        ]
    );
    // C07's crates and files (docs/design/call-language.md, "Per change").
    // C17a's 13 kernel rows decode with idl-rt's word codec, from
    // modules aspis-interfaces generates with idl's back end, so those
    // crates select them all; each interface's own directory selects only
    // its row, and an interface with no row only the three C07 targets.
    // C20a's row is after C18's in the table, apart from the other 13.
    const DEVICE: &str = "idl-kernel-device";
    let kernel: Vec<&str> = TARGETS
        .iter()
        .map(|t| t.name)
        .filter(|n| n.starts_with("idl-kernel-") && *n != DEVICE)
        .collect();
    let with_kernel = |a: &[&'static str]| -> Vec<&str> {
        a.iter().copied().chain(kernel.iter().copied()).collect()
    };
    let idl3 = ["idl-front-end", "idl-decode", "idl-generated"];
    let idl4 = ["idl-names", "idl-front-end", "idl-decode", "idl-generated"];
    // C18's framing codecs and its runtime are built on idl-rt too. The
    // runtime speaks the bind interfaces' bindings, and the last three of
    // its targets judge bindings by the compiler's dynamic codec.
    let call = [
        "call-header",
        "call-protocol",
        "call-stream",
        "call-server",
        "call-client",
        "call-envelope",
        "call-text",
        "idl-bind",
    ];
    let (runtime, judged) = (&call[3..], &call[5..]);
    let and = |a: &[&'static str], b: &[&'static str]| -> Vec<&str> { [a, b].concat() };
    let mut idl_rt = with_kernel(&idl4);
    idl_rt.extend(call);
    idl_rt.extend([DEVICE, "boot-manifest", "call-reader"]);
    // C27's records are read through a generated binding, of their own
    // interface, and hold object IDs. So are C25's, and so do they. C30a's
    // log is read through the audit log's, whose IDs are octets there. A
    // crash copy's head (C85) is read through a binding too, and holds none,
    // and so is a server's log record (C74a), whose IDs are octets.
    let tree = ["tree-proof", "tree-root", "tree-record"];
    let records = [
        "tree-record",
        "key-record",
        "authz-state",
        "crash-copy",
        "log-ring",
        "log-kept",
    ];
    // The I-JSON check and action strings, which the reader of
    // authorization answers calls (C31).
    idl_rt.extend(["tree-record", "authzen-answer", "key-record"]);
    // C29's frames, whose messages are made with idl-rt and aspis-call.
    let rpc = ["rpc-frame", "rpc-translate"];
    idl_rt.extend(rpc);
    // And the network server's calls, with managers made of the runtime.
    idl_rt.extend([
        "authz-state",
        "crash-copy",
        "rpc-peer",
        "log-ring",
        "log-kept",
    ]);
    // C36's requests and answers are read through the CA's binding, and an
    // answer has records of the tree.
    idl_rt.push("ca-request");
    // And the reader of authorization requests (C32).
    idl_rt.push("authzen-request");
    // And the realm's tokens, whose scopes are action strings (C37).
    idl_rt.extend(["token-read", "token-check"]);
    assert_eq!(names(&["crates/idl-rt/src/names.rs"]), idl_rt);
    let mut idl = with_kernel(&idl3);
    idl.extend(judged);
    idl.push(DEVICE);
    idl.extend(records);
    idl.push("ca-request");
    assert_eq!(names(&["crates/idl/src/value.rs"]), idl);
    let mut interfaces = with_kernel(&["idl-decode", "idl-generated"]);
    interfaces.extend(runtime);
    interfaces.extend([DEVICE, "boot-manifest"]);
    interfaces.extend(&records[..4]);
    interfaces.extend(["rpc-peer", "log-ring", "log-kept", "ca-request"]);
    assert_eq!(names(&["crates/interfaces/build.rs"]), interfaces);
    assert_eq!(
        names(&["crates/idl-fixtures/build.rs"]),
        and(&["idl-decode", "idl-generated"], judged)
    );
    for rpc in ["rpc", "rpc/node", "rpc/peers"] {
        let file = format!("interfaces/aspis/{rpc}/v1.idl");
        assert_eq!(names(&[&file]), and(&idl3, judged), "{file}");
    }
    assert_eq!(
        names(&["interfaces/aspis/tree/record/v1.idl"]),
        and(&and(&idl3, judged), &["tree-record", "ca-request"])
    );
    assert_eq!(
        names(&["interfaces/aspis/ca/v1.idl"]),
        and(&and(&idl3, judged), &["ca-request"])
    );
    // The tree's other interface isn't read by the records' target.
    assert_eq!(names(&["interfaces/aspis/tree/v1.idl"]), and(&idl3, judged));
    // The records import the type of a date, and so do the audit log, a
    // crash copy's head and a server's log.
    assert_eq!(
        names(&["interfaces/aspis/time/date/v1.idl"]),
        and(
            &and(&idl3, judged),
            &[
                "tree-record",
                "authz-state",
                "crash-copy",
                "log-ring",
                "log-kept"
            ]
        )
    );
    assert_eq!(
        names(&["interfaces/aspis/crash/record/v1.idl"]),
        and(&and(&idl3, judged), &["crash-copy"])
    );
    assert_eq!(
        names(&["interfaces/aspis/log/v1.idl"]),
        and(&and(&idl3, judged), &["log-ring", "log-kept"])
    );
    assert_eq!(
        names(&["interfaces/aspis/audit/v1.idl"]),
        and(&and(&idl3, judged), &["authz-state"])
    );
    assert_eq!(
        names(&["interfaces/aspis/keys/record/v1.idl"]),
        and(&and(&idl3, judged), &["key-record"])
    );
    assert_eq!(
        names(&["interfaces/aspis/keys/manage/v1.idl"]),
        and(&idl3, judged)
    );
    assert_eq!(
        names(&["interfaces/aspis/bind/v1.idl"]),
        and(&and(&idl3, runtime), &["rpc-peer"])
    );
    assert_eq!(
        names(&["interfaces/aspis/kernel/log_ring/v1.idl"]),
        [
            "idl-front-end",
            "idl-decode",
            "idl-generated",
            "idl-kernel-log-ring",
            "call-envelope",
            "call-text",
            "idl-bind"
        ]
    );
    assert_eq!(
        names(&["interfaces/aspis/kernel/clock/v1.idl"]),
        and(&idl3, judged)
    );
    // The fixtures lie under crates/idl, which the kernel rows' coverage
    // is counted on, so they select those rows too.
    assert_eq!(
        names(&["crates/idl/tests/data/interfaces/org/example/kinds/v1.2.vectors"]),
        idl
    );
    assert_eq!(names(&["tools/idlc/src/main.rs"]), idl);
    // C08's crate selects its three targets, and the front end, which
    // hashes each canonical form with aspis-crypto's SHA3-256; so do its
    // vectors, which the crypto targets' seeds are made from. C28's five
    // are certificates, whose keys and signatures it reads. The tree-
    // targets hash with it, and verify a composite signature. key-record
    // opens keys, `net-stack`'s identifiers and random numbers are its
    // hashes, `quic-handshake`'s TLS has all its cryptography from it,
    // `authz-state`'s hashes are too, so is all of `crash-copy`'s, and
    // `rpc-peer`'s nodes check each other's certificates with it, and
    // `ca-request`'s keys sign with it. The tokens' hashes and lengths are its
    // too. `net-dhcp`'s names are fixed, so it isn't among them.
    let x509 = [
        "x509-certificate",
        "x509-request",
        "x509-crl",
        "x509-bundle",
        "x509-path",
    ];
    let own = [
        "idl-front-end",
        "crypto-decode",
        "crypto-aead",
        "crypto-differential",
    ];
    let last = and(
        &tree,
        &[
            "key-record",
            "net-stack",
            "quic-handshake",
            "authz-state",
            "crash-copy",
        ],
    );
    // The object store's encryption is aspis-crypto's too (C22).
    let store = ["store-format", "store-mount"];
    let stored = and(&own, &store);
    // C34c's certificates have keys and signatures too, and the servers'
    // times have tags.
    let public = ["public-cert"];
    let outside = [
        "public-cert",
        "nts-wire",
        "rpc-peer",
        "ca-request",
        "token-read",
        "token-check",
    ];
    let crypto = and(&and(&and(&stored, &x509), &last), &outside);
    assert_eq!(names(&["crates/crypto/src/hash.rs"]), crypto);
    assert_eq!(names(&["crates/crypto/tests/data/rfc8032.json"]), crypto);
    assert_eq!(names(&["crates/crypto/Cargo.toml"]), crypto);
    // C22's crates.
    assert_eq!(names(&["crates/store/src/mount.rs"]), store);
    assert_eq!(names(&["crates/gpt/src/read.rs"]), ["gpt-read"]);
    // C19's.
    assert_eq!(names(&["crates/boot/src/check.rs"]), ["boot-manifest"]);
    let boot = names(&["interfaces/aspis/boot/manifest/v1.idl"]);
    assert_eq!(boot.last(), Some(&"boot-manifest"));
    // The root manifest pins aspis-crypto's primitives, their versions and
    // features, in `[workspace.dependencies]`, initfs's SHA-512,
    // aspis-x509's decoder, the vendored quinn-proto's `bytes`,
    // aspis-quic's rustls and aspis-token's base64url; a crate's own manifest
    // isn't the root one.
    assert_eq!(
        names(&["Cargo.toml"]),
        and(
            &and(&and(&and(&own, &["initfs-parse"]), &x509), &tree),
            &[
                "key-record",
                "net-stack",
                "quic-datagram",
                "quic-handshake",
                "authz-state",
                "crash-copy",
                "public-cert",
                "rpc-peer",
                "ca-request",
                "token-read",
                "token-check"
            ]
        )
    );
    // C29's vendored quinn-proto, and what it has in place of std.
    for file in [
        "third_party/quinn-proto/src/frame.rs",
        "crates/quic-std/src/lib.rs",
    ] {
        assert_eq!(names(&[file]), ["quic-datagram", "rpc-peer"], "{file}");
    }
    assert_eq!(
        names(&["crates/quic/src/ask.rs"]),
        ["quic-handshake", "rpc-peer"]
    );
    // C28's crate, its goldens among it. C34c's builds on it, `rpc-peer`'s
    // nodes have those certificates, and `ca-request`'s node gets one.
    let shown = and(&x509, &["public-cert", "rpc-peer", "ca-request"]);
    assert_eq!(names(&["crates/x509/src/path.rs"]), shown);
    assert_eq!(names(&["crates/x509/tests/data/node.cer"]), shown);
    assert_eq!(names(&["crates/public-cert/src/verify.rs"]), public);
    assert_eq!(names(&["crates/public-cert/tests/data/server.key"]), public);
    // C34c's client, with the servers' half of its tests, which the seeds
    // are made with.
    for file in ["src/tcp.rs", "tests/common/mod.rs"] {
        let file = format!("crates/nts/{file}");
        assert_eq!(names(&[&file]), ["nts-wire", "tcp-client"], "{file}");
    }
    // C25's crate, and what it takes from C28's: a realm's name, and the
    // test keys.
    assert_eq!(names(&["crates/keys/src/slot.rs"]), ["key-record"]);
    // And the slot's seal, of the crate that seals a node's keys.
    assert_eq!(names(&["crates/seal/src/slot.rs"]), ["key-record"]);
    // The statement is C36's, whose crates select its target, and so do the
    // replica's checks and the realm ceremony, which founds its realm.
    assert_eq!(
        names(&["crates/keys/src/succession.rs"]),
        ["key-record", "ca-request"]
    );
    for file in [
        "registry/src/request.rs",
        "node-identity/src/answer.rs",
        "node-identity/tests/life/machine.rs",
        "tree-replica/src/roots.rs",
        "ceremony/tests/common/realm.rs",
    ] {
        let file = format!("crates/{file}");
        assert_eq!(names(&[&file]), ["ca-request"], "{file}");
    }
    // C37's tokens name a realm, and a program by its identity.
    for (file, more) in [
        (
            "src/name.rs",
            &["key-record", "token-read", "token-check"][..],
        ),
        ("src/identity.rs", &["token-read", "token-check"]),
        ("tests/data/keys.json", &["key-record", "token-check"]),
    ] {
        let file = format!("crates/x509/{file}");
        let mut all = names(&[&file]);
        for name in &shown {
            let at = all.iter().position(|n| n == name);
            all.remove(at.unwrap_or_else(|| panic!("{file}: {name}")));
        }
        assert_eq!(all, more, "{file}");
    }
    assert_eq!(
        names(&["crates/token/src/form.rs"]),
        ["token-read", "token-check"]
    );
    // C17b's loader parsers: each crate selects its row, and initfs's
    // grammar and vectors select initfs-parse beside the ABNF targets
    // that read every grammar.
    assert_eq!(names(&["crates/elf/src/lib.rs"]), ["elf-load-plan"]);
    assert_eq!(
        names(&["crates/startup-block/tests/data/minimum.hex"]),
        ["startup-block"]
    );
    // Its part that says what a namespace's prefix is, which the boot
    // manifest's checks and the resolver ask too (C23).
    assert_eq!(
        names(&["crates/startup-block/src/namespace.rs"]),
        ["startup-block", "boot-manifest", "names-resolve"]
    );
    assert_eq!(names(&["crates/initfs/src/fuzz.rs"]), ["initfs-parse"]);
    // C23's names and resolver. The grammar selects the ABNF targets too.
    assert_eq!(
        names(&["crates/names/src/resolve.rs"]),
        ["names-resolve", "names-stored"]
    );
    assert_eq!(
        names(&["grammars/namespace.vectors"]),
        [
            "abnf-grammar",
            "abnf-match",
            "abnf-vectors",
            "names-resolve"
        ]
    );
    // C20b's PCIe driver logic, and its virtio library.
    assert_eq!(names(&["crates/pci/src/scan.rs"]), ["pci-config"]);
    assert_eq!(names(&["crates/virtio/src/queue.rs"]), ["virtio-device"]);
    // C48's virtio GPU driver, with the device that lies in its tests, and the
    // two crates that it stands on.
    for file in ["virtio-gpu/src/screen.rs", "virtio-gpu/tests/common/mod.rs"]
        .into_iter()
        .chain(["display/src/lib.rs", "driver/tests/common/mod.rs"])
    {
        let file = format!("crates/{file}");
        assert_eq!(names(&[&file]), ["virtio-gpu-answers"], "{file}");
    }
    // C21's entropy service logic.
    assert_eq!(names(&["crates/entropy/src/pool.rs"]), ["entropy-core"]);
    // C45a's display server, with the model that its tests share, and its two
    // interfaces.
    for file in ["src/desk.rs", "src/desk/mode.rs", "tests/run/mod.rs"] {
        let file = format!("crates/display-svg/{file}");
        assert_eq!(names(&[&file]), ["surface-batch"], "{file}");
    }
    // A client's batch goes through the crate to a real document.
    let batch = names(&["crates/display-svg/src/batch.rs"]);
    assert_eq!(batch, ["svg-operations", "surface-batch"]);
    for name in ["surface", "screen"] {
        let interface = format!("interfaces/aspis/{name}/v1.idl");
        assert!(names(&[&interface]).contains(&"surface-batch"), "{name}");
    }
    // C86's input logic, with the model that its tests share, and the
    // interface that its drivers push through.
    for file in ["src/source.rs", "tests/common/model.rs"] {
        let file = format!("crates/input/{file}");
        assert_eq!(names(&[&file]), ["input-events"], "{file}");
    }
    let interface = names(&["interfaces/aspis/input/source/v1.idl"]);
    assert!(interface.contains(&"input-events"));
    // C63's SD card, with the model that its tests share.
    for file in ["src/lib.rs", "tests/model/mod.rs"] {
        let file = format!("crates/sdcard/{file}");
        assert_eq!(names(&[&file]), ["sdcard-answers"], "{file}");
    }
    assert_eq!(
        names(&["grammars/initfs.abnf"]),
        ["abnf-grammar", "abnf-match", "abnf-vectors", "initfs-parse"]
    );
    assert_eq!(
        names(&["crates/kargs/Cargo.toml"]),
        ["kargs-parse", "kargs-grub"]
    );
    assert_eq!(
        names(&["fuzz/fuzz_targets/crypto-aead.rs"]),
        ["crypto-aead"]
    );
    // The product lock alone selects none: the fuzz workspace resolves
    // aspis-crypto's dependencies in its own lock (`tests/targets.rs`,
    // `shared_registry_crates_keep_one_version_set`, makes it follow).
    assert!(names(&["Cargo.lock"]).is_empty());
    let abnf3 = ["abnf-grammar", "abnf-match", "abnf-vectors"];
    let with = |more: &[&'static str]| -> Vec<&'static str> {
        abnf3.iter().chain(more).copied().collect()
    };
    assert_eq!(
        names(&["grammars/names.abnf"]),
        with(&and(
            &and(&["idl-names", "idl-front-end"], judged),
            &["authzen-answer", "authzen-request", "token-read"]
        ))
    );
    assert_eq!(names(&["grammars/names.vectors"]), with(&["idl-names"]));
    assert_eq!(names(&["grammars/idl.vectors"]), with(&["idl-front-end"]));
    assert_eq!(
        names(&["grammars/json.abnf"]),
        with(&[
            "idl-names",
            "idl-front-end",
            "authzen-answer",
            "authzen-request",
            "token-read"
        ])
    );
    let idl_call: Vec<&str> = idl4.iter().chain(&call).copied().collect();
    let mut core = and(&and(&idl_call, &["x509-certificate"]), &tree);
    core.extend(["authzen-answer", "key-record"]);
    core.extend(rpc);
    core.extend([
        "authz-state",
        "crash-copy",
        "log-ring",
        "log-kept",
        "authzen-request",
        "token-read",
    ]);
    assert_eq!(names(&["grammars/core.abnf"]), with(&core));
    // The identity URI's grammar and vectors, and the tokens', which use it.
    assert_eq!(
        names(&["grammars/identity-uri.abnf"]),
        with(&["x509-certificate", "token-read"])
    );
    assert_eq!(
        names(&["grammars/identity-uri.vectors"]),
        with(&["x509-certificate"])
    );
    for file in ["grammars/token.abnf", "grammars/token.vectors"] {
        assert_eq!(names(&[file]), with(&["token-read"]), "{file}");
    }
    // C27's crate, and its grammar and vectors. The records have their own.
    // C30a's state holds a root's body, and C36's answers have proofs.
    let stored = and(&tree, &["authz-state", "ca-request"]);
    assert_eq!(names(&["crates/tree/src/proof.rs"]), stored);
    assert_eq!(names(&["crates/tree/tests/data/golden.txt"]), stored);
    assert_eq!(
        names(&["grammars/authorization-tree.abnf"]),
        with(&and(&tree[..2], &["authz-state"]))
    );
    assert_eq!(
        names(&["grammars/authorization-tree.vectors"]),
        with(&tree[..2])
    );
    // C30a's crate, and what a life of its service stored.
    for file in ["src/state.rs", "tests/data/golden.txt"] {
        let file = format!("crates/authz/{file}");
        assert_eq!(names(&[&file]), ["authz-state"], "{file}");
    }
    // C85's crate, and the writer of the core files that lie in a copy.
    for file in [
        "crash-copy/src/open.rs",
        "crash-copy/tests/data/golden.txt",
        "core-dump/src/write.rs",
    ] {
        assert_eq!(
            names(&[&format!("crates/{file}")]),
            ["crash-copy"],
            "{file}"
        );
    }
    // C74a's.
    assert_eq!(names(&["crates/log/src/read.rs"]), ["log-ring", "log-kept"]);
    assert_eq!(names(&["crates/log-service/src/view.rs"]), ["log-kept"]);
    // C75's crate.
    let net = ["net-frame", "net-stack", "net-dhcp"];
    assert_eq!(
        names(&["crates/net/src/receive.rs"]),
        and(&net, &["rpc-peer", "net-settings"])
    );
    for file in [
        "grammars/net-settings.abnf",
        "grammars/net-settings.vectors",
    ] {
        assert_eq!(names(&[file]), with(&["net-settings"]), "{file}");
    }
    // C18's crate, its grammar and its vectors, which are the seeds of the
    // stream reader's target too, and C29's, which builds on the crate and
    // shares the files.
    let call = and(&call, &["call-reader"]);
    let framed = and(&call, &rpc);
    let peer = ["rpc-peer"];
    assert_eq!(names(&["crates/call/src/header.rs"]), and(&framed, &peer));
    for file in ["grammars/call-header.abnf", "grammars/call-header.vectors"] {
        assert_eq!(names(&[file]), with(&framed), "{file}");
    }
    assert_eq!(names(&["crates/rpc/src/frame.rs"]), and(&rpc, &peer));
    assert_eq!(
        names(&["crates/rpc/tests/callers/mod.rs"]),
        and(&rpc, &peer)
    );
    // The object ID text form, which names.abnf, json.abnf and idl.abnf
    // use, and its library, which idl-rt and idl use (ADR 0070), select
    // their own target, object-id-text, and the IDL targets.
    assert_eq!(
        names(&["grammars/object-id.abnf"]),
        with(&[
            "idl-names",
            "idl-front-end",
            "object-id-text",
            "x509-certificate",
            "authzen-answer",
            "net-settings",
            "authzen-request",
            "token-read"
        ])
    );
    assert_eq!(
        names(&["grammars/object-id.vectors"]),
        with(&["object-id-text"])
    );
    // And the kernel rows, whose interfaces' numbers are its table's,
    // C18's targets that read a binding's names and numbers, C28's, whose
    // identities hold an ID, the tree- targets, whose keys are made of
    // them, key-record, whose keys have one each, authz-state, whose files
    // do, rpc-peer, whose nodes are called by theirs, net-settings, whose
    // peers are, log-kept, whose object names the authority of the one before,
    // ca-request, authzen-request, which asks about objects by theirs, and
    // the token- targets, whose tokens name people, programs and objects by
    // them.
    let id5: Vec<&str> = idl4.iter().copied().chain(["object-id-text"]).collect();
    let mut id = with_kernel(&id5);
    id.extend(judged);
    id.push(DEVICE);
    // The store keeps objects by their IDs.
    id.extend(store);
    id.extend(x509);
    id.extend(tree);
    id.extend(["authzen-answer", "key-record", "authz-state"]);
    id.extend(["rpc-peer", "net-settings", "log-kept"]);
    id.extend(["ca-request", "authzen-request"]);
    id.extend(["token-read", "token-check"]);
    assert_eq!(names(&["crates/object-id/src/text.rs"]), id);
    assert_eq!(names(&["crates/object-id/src/well_known.rs"]), id);
    assert!(names(&["crates/idl-other/src/lib.rs"]).is_empty());
    // C31's crate, its grammar and its vectors. The reader of requests (C32)
    // is judged by its writer and by the same grammar.
    let authzen = ["authzen-answer", "authzen-request"];
    assert_eq!(names(&["crates/authzen/src/read.rs"]), authzen);
    for file in ["grammars/authzen.abnf", "grammars/authzen.vectors"] {
        assert_eq!(names(&[file]), with(&authzen), "{file}");
    }
    assert_eq!(
        names(&["crates/policy/src/request.rs"]),
        ["authzen-request"]
    );
    // C26a's limits on policies, the versions beside them, and the policies
    // that ship, which are in the first tree of ca-request's realm too. Not the
    // programs that use the crate.
    for file in [
        "std-programs/policy-load/src/lib.rs",
        "std-programs/Cargo.toml",
    ] {
        assert_eq!(names(&[file]), ["policy-text", "schema-text"], "{file}");
    }
    assert_eq!(
        names(&["crates/ceremony/policies/token-ceiling.cedar"]),
        ["policy-text", "ca-request", "schema-text"]
    );
    // C44a's drawing library, with the model in its tests that the target
    // includes.
    for file in ["src/band.rs", "tests/common/model.rs"] {
        let file = format!("crates/raster/{file}");
        let all = [
            "raster-path",
            "svg-operations",
            "surface-batch",
            "font-file",
            "font-calls",
        ];
        assert_eq!(names(&[&file]), all, "{file}");
    }
    // And its documents, with their model.
    for file in [
        "crates/svg/src/paint.rs",
        "crates/svg/tests/common/model.rs",
    ] {
        let all = ["svg-operations", "surface-batch"];
        assert_eq!(names(&[file]), all, "{file}");
    }
    // And its letters: what reads a font file, what is told of it, and what
    // draws that.
    for file in [
        "crates/fonts/src/cff.rs",
        "crates/font-info/src/block.rs",
        "crates/text/src/fit.rs",
        "crates/fonts/tests/common/mod.rs",
    ] {
        assert_eq!(names(&[file]), ["font-file", "font-calls"], "{file}");
    }
    // The fragments that `schema-text` puts others beside.
    for name in [
        "pdp",
        "directory",
        "policy",
        "ca",
        "registry",
        "people",
        "node",
    ] {
        let file = format!("interfaces/aspis/{name}/v1.cedarschema");
        assert!(names(&[&file]).contains(&"schema-text"), "{file}");
    }
    assert!(names(&["std-programs/pdp/src/main.rs"]).is_empty());
    // C46's text of a window, with the model in its tests that the target
    // includes.
    for file in ["src/view.rs", "tests/common/pad.rs"] {
        let file = format!("crates/pad/{file}");
        assert_eq!(names(&[&file]), ["pad-content"], "{file}");
    }
    // And its command language, with the models in its tests and the example
    // lines that the target includes.
    for file in ["src/parse.rs", "tests/common/slow.rs", "tests/lines.txt"] {
        let file = format!("crates/words/{file}");
        assert_eq!(names(&[&file]), ["words-line"], "{file}");
    }
    // The oracle copies the stub's buffers.
    assert_eq!(names(&["boot/stub/src/main.rs"]), ["kargs-grub"]);
    let all: Vec<&str> = TARGETS.iter().map(|t| t.name).collect();
    assert_eq!(names(&["fuzz/gate/src/lib.rs"]), all);
    assert_eq!(names(&["fuzz/Cargo.lock"]), all);
    assert_eq!(names(&["rust-toolchain.toml"]), all);
    assert_eq!(names(&[".cargo/config.toml"]), all);
    assert_eq!(names(&["xtask/src/fuzz.rs"]), all);
    assert!(names(&["xtask/src/main.rs"]).is_empty());
    assert_eq!(
        names(&["fuzz/seeds/abnf-constraint/x"]),
        ["abnf-constraint"]
    );
    assert_eq!(names(&["fuzz/fuzz_targets/kargs-grub.rs"]), ["kargs-grub"]);
    assert!(names(&["docs/x.md"]).is_empty());
    assert!(names(&["crates/kargs-other/src/lib.rs"]).is_empty());
    assert!(names(&["fuzz/README.md"]).is_empty());
}

#[test]
fn time_boxes() {
    assert_eq!(harness::time_box(0, 60, 600), 0);
    assert_eq!(harness::time_box(7, 60, 600), 60);
    assert_eq!(harness::time_box(10, 60, 600), 60);
    assert_eq!(harness::time_box(20, 60, 600), 30);
    for n in 1..100 {
        assert!(n as u32 * harness::time_box(n, 60, 600) <= 600.max(n as u32));
    }
}

#[test]
fn dictionary_entries() {
    assert_eq!(dict::escape(b"a=b"), "\"a=b\"");
    assert_eq!(dict::escape(b"\"\\"), "\"\\\"\\\\\"");
    assert_eq!(
        dict::escape(&[0, 0x7f, 0xff, b'\t']),
        "\"\\x00\\x7F\\xFF\\x09\""
    );
    let d = dict::render(vec![
        b"b".to_vec(),
        vec![],
        b"a".to_vec(),
        b"b".to_vec(),
        vec![b'x'; 65],
    ]);
    assert_eq!(d, "\"a\"\n\"b\"\n");
    // Every target's dictionary renders, and each but abnf-generated's
    // and crypto-aead's has entries.
    for t in TARGETS {
        let d = dict::render((t.dict)());
        let none = ["abnf-generated", "crypto-aead"].contains(&t.name);
        assert_eq!(d.is_empty(), none, "{}", t.name);
        assert!(
            d.lines().all(|l| l.starts_with('"') && l.ends_with('"')),
            "{}",
            t.name
        );
    }
    // The pieces of the object ID text form fit an entry, so render keeps
    // every one (a whole text, 72 octets, wouldn't fit), and each is in
    // the dictionaries of the targets that read IDs.
    let pieces = dict::object_id_pieces();
    assert!(!pieces.is_empty());
    for p in &pieces {
        assert!(!p.is_empty() && p.len() <= dict::MAX_ENTRY, "{p:?}");
        for d in [
            dict::idl_names(),
            dict::idl_front_end(),
            dict::object_id_text(),
        ] {
            assert!(d.contains(p), "{p:?}");
        }
    }
    // object-id-text's own entries all fit too, so none is dropped.
    for e in dict::object_id_text() {
        assert!(!e.is_empty() && e.len() <= dict::MAX_ENTRY, "{e:?}");
    }
}

#[test]
fn run_records_round_trip() {
    let r = RunRecord {
        utc: harness::utc(1_795_000_000),
        build: "0123456789abcdef".into(),
        commit: "7e86e3e1a2b3".into(),
        dirty: true,
        rustc: "1.100.0".into(),
        cargo_fuzz: "0.13.2".into(),
        seed: 42,
        workers: 2,
        wall_s: 1800.0,
        fuzz_s: 1790.0,
        fuzz_execs: 999_000,
        cpu_s: 3590.5,
        status: Status {
            execs: 1_000_000,
            cov: 1555,
            ft: 3074,
            corpus: 242,
            ooms: 0,
            timeouts: 0,
            crashes: 0,
        },
        artifacts: 0,
        clean: true,
    };
    let line = r.to_line();
    assert_eq!(RunRecord::from_line(&line), Some(r.clone()));
    assert_eq!(
        line.split('\t').count(),
        harness::RUN_HEADER.split('\t').count()
    );
    assert!(!r.finding());
    let found = RunRecord {
        artifacts: 1,
        ..r.clone()
    };
    // A crash on an input whose artifact was already on disk writes no new
    // file: the unclean end alone makes it a finding.
    let unclean = RunRecord {
        clean: false,
        ..r.clone()
    };
    assert!(unclean.finding());
    assert_eq!(
        RunRecord::from_line(&unclean.to_line()),
        Some(unclean.clone())
    );
    // A run of another build isn't counted.
    let other = RunRecord {
        build: "fedcba9876543210".into(),
        ..r.clone()
    };
    let s = harness::summarize(
        &[r.clone(), found, unclean, other.clone(), r.clone()],
        "0123456789abcdef",
    );
    assert_eq!(s.runs, 4);
    assert_eq!(s.findings, 2);
    assert!((s.clean_cpu_s - 3590.5).abs() < 1e-9);
    assert!((s.cpu_s - 4.0 * 3590.5).abs() < 1e-9);
    assert!((s.asked_s - 4.0 * 3600.0).abs() < 1e-9);
    assert_eq!(harness::summarize(&[other], "0123456789abcdef").runs, 0);
    assert_eq!(RunRecord::from_line("too\tfew"), None);
    // An older harness's record, without a build or fuzzing time, isn't
    // read.
    let old = "2026-11-27T01:20:34Z\t7e86e3e930b6\t1\t1.100.0\t0.13.2\t5\t1\t11.1\t11.1\t11.1\t5520\t1567\t3064\t246\t0\t0\t0\t0";
    assert_eq!(RunRecord::from_line(old), None);
}

#[test]
fn utc_times() {
    assert_eq!(harness::utc(0), "1970-01-01T00:00:00Z");
    assert_eq!(harness::utc(951_782_400), "2000-02-29T00:00:00Z");
    assert_eq!(harness::utc(1_795_000_000), "2026-11-18T11:06:40Z");
}

#[test]
fn nightly_shards() {
    assert_eq!(harness::shard("1/1"), Some((1, 1)));
    assert_eq!(harness::shard("2/3"), Some((2, 3)));
    assert_eq!(harness::shard("0/3"), None);
    assert_eq!(harness::shard("4/3"), None);
    assert_eq!(harness::shard("1/0"), None);
    assert_eq!(harness::shard("x"), None);
    // At most 8 targets a shard in the nightly's NIGHTLY_SHARDS shards,
    // so each target's share of a shard's 4200 s budget stays at about 8
    // minutes or more (525 s at 8; up to 7 keep the full 600 s). C17a's
    // 13 kernel rows took the table to 28, and the shards from 2 to 5, 6
    // or 5 each; C17b's three loader rows to 31, 7 or 6 each; and C18's
    // three framing rows to 34, 7 or 6 each, and its five runtime rows to
    // 39, 8 or 7 each; and C20a's device row to 40, 8 each. C22's three
    // took it to 43, and the shards to 6, 8 or 7 each; C20b's two rows to
    // 45, C19's boot manifest to 46, 8 or 7 each; C23's two to 48, 8 each;
    // C21's to 49, and the shards to 7, 7 each; C18's `call-reader` to 50,
    // 8 or 7 each; C28's five to 55, 8 or 7 each; C27's three to 58, and
    // the shards to 8, 8 or 7 each; C31's one to 59, 8 or 7 each; C25's one
    // to 60, 8 or 7 each; C75's two to 62, 8 or 7 each; C29's four to 66,
    // and the shards to 9, 8 or 7 each; C30a's one to 67, 8 or 7 each;
    // C75's `net-dhcp` to 68, 8 or 7 each; C85's `crash-copy` to 69, 8 or 7
    // each; C34c's three to 72, 8 each; C29's `rpc-peer` to 73, and the
    // shards to 10, 8 or 7 each; C75's `net-settings` to 74, 8 or 7 each;
    // C26a's `policy-text` to 75, 8 or 7 each; C74a's `log-ring` and
    // `log-kept` to 77, 8 or 7 each; C36's `ca-request` to 78, 8 or 7 each;
    // C32's `authzen-request` to 79, 8 or 7 each; C33's `schema-text` to
    // 80, 8 each, and M6's first took the shards to 11, 8 each now: C37's
    // two to 82, C44's `raster-path` to 83, its `svg-operations` to 84,
    // C45a's `surface-batch` to 85, C86's `input-events` to 86, and C46's
    // `pad-content` to 87 and `words-line` to 88, 8 each. C48's
    // `virtio-gpu-answers` took it to 89, and the shards to 12, C63's
    // `sdcard-answers` to 90, 8 or 7 each, and C44's `font-file` to 91 and
    // `font-calls` to 92.
    // At 97 targets a shard would hold 9 (466 s), and a thirteenth comes (docs/design/call-language.md,
    // "Seams for later", `--shard`).
    let shards = NIGHTLY_SHARDS;
    for i in 1..=shards {
        let n = (0..TARGETS.len())
            .filter(|&k| harness::in_shard(k, (i, shards)))
            .count();
        assert!(
            n <= 8,
            "shard {i}/{shards} holds {n} targets: add a shard (NIGHTLY_SHARDS)"
        );
    }
    // Every target is in exactly one shard, for any count of shards.
    for n in 1..=TARGETS.len() + 1 {
        for k in 0..TARGETS.len() {
            let owners = (1..=n).filter(|&i| harness::in_shard(k, (i, n))).count();
            assert_eq!(owners, 1, "target {k}, {n} shards");
        }
    }
}

/// The nightly's fuzz matrix and both workflows' corpus restores agree
/// with [`NIGHTLY_SHARDS`], the one place the shard count is kept: the
/// matrix lists shards 1 to n and passes `--shard i/n`, and each workflow
/// restores the cache of every shard, and no other.
#[test]
fn workflows_have_every_nightly_shard() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |f: &str| std::fs::read_to_string(root.join(f)).unwrap();
    let nightly = read(".github/workflows/nightly.yml");
    let ci = read(".github/workflows/ci.yml");
    let n = NIGHTLY_SHARDS;
    let matrix = format!(
        "shard: [{}]",
        (1..=n)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    assert!(nightly.contains(&matrix), "nightly.yml: no `{matrix}`");
    // Both fuzz steps (the corpus keep and the run) name this count, and
    // no fuzz step names another. TLC's shards are counted apart.
    let fuzz_shards: Vec<&str> = nightly
        .lines()
        .filter(|l| l.contains("cargo xtask fuzz") && l.contains("--shard"))
        .collect();
    assert_eq!(fuzz_shards.len(), 2, "nightly.yml: {fuzz_shards:?}");
    for l in &fuzz_shards {
        assert!(
            l.contains(&format!("--shard \"$SHARD/{n}\"")),
            "nightly.yml: `{l}` doesn't say --shard \"$SHARD/{n}\""
        );
    }
    assert!(
        nightly.contains(&format!("(shard ${{{{ matrix.shard }}}}/{n})")),
        "nightly.yml: the fuzz job's name"
    );
    for (file, text) in [("nightly.yml", &nightly), ("ci.yml", &ci)] {
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        for i in 1..=n + 1 {
            let key = format!("key: fuzz-corpus-v2-s{i}-none");
            let restore = format!("restore-keys: fuzz-corpus-v2-s{i}-");
            assert_eq!(
                text.matches(&key).count(),
                usize::from(i <= n),
                "{file}: `{key}`"
            );
            assert_eq!(
                lines.iter().filter(|l| **l == restore).count(),
                usize::from(i <= n),
                "{file}: `{restore}`"
            );
            // Each restore key follows its own key, in the same step.
            for (k, l) in lines.iter().enumerate() {
                if *l == restore {
                    assert_eq!(
                        k.checked_sub(1).map(|j| lines[j]),
                        Some(key.as_str()),
                        "{file}: `{restore}` doesn't follow `{key}`"
                    );
                }
            }
        }
    }
}

#[test]
fn coverage_is_counted_on_the_parsers() {
    let dirs = |name: &str| harness::coverage_dirs(fuzz_gate::target(name).unwrap());
    assert_eq!(dirs("abnf-grammar"), ["crates/abnf/src"]);
    assert_eq!(dirs("abnf-constraint"), ["crates/abnf/src"]);
    assert_eq!(dirs("kargs-parse"), ["crates/kargs/src"]);
    assert_eq!(dirs("idl-names"), ["crates/idl-rt/src"]);
    assert_eq!(
        dirs("idl-front-end"),
        ["crates/idl/src", "crates/idl-rt/src"]
    );
    assert_eq!(dirs("idl-decode"), ["crates/idl-rt/src", "crates/idl/src"]);
    assert_eq!(
        dirs("idl-generated"),
        ["crates/idl-rt/src", "crates/idl/src"]
    );
    for name in ["crypto-decode", "crypto-aead", "crypto-differential"] {
        assert_eq!(dirs(name), ["crates/crypto/src"], "{name}");
    }
    assert_eq!(dirs("object-id-text"), ["crates/object-id/src"]);
    assert_eq!(dirs("pci-config"), ["crates/pci/src"]);
    assert_eq!(dirs("virtio-device"), ["crates/virtio/src"]);
    assert_eq!(dirs("names-resolve"), ["crates/names/src"]);
    assert_eq!(dirs("names-stored"), ["crates/names/src"]);
    assert_eq!(dirs("entropy-core"), ["crates/entropy/src"]);
    assert_eq!(
        dirs("surface-batch"),
        [
            "crates/display-svg/src",
            "crates/svg/src",
            "crates/raster/src"
        ]
    );
    assert_eq!(dirs("input-events"), ["crates/input/src"]);
    assert_eq!(dirs("sdcard-answers"), ["crates/sdcard/src"]);
    for name in TARGETS.iter().filter(|t| t.chunk == "C18").map(|t| t.name) {
        assert_eq!(dirs(name), ["crates/call/src"], "{name}");
    }
    for name in TARGETS.iter().filter(|t| t.chunk == "C27").map(|t| t.name) {
        assert_eq!(dirs(name), ["crates/tree/src"], "{name}");
    }
    assert_eq!(dirs("key-record"), ["crates/keys/src"]);
    assert_eq!(dirs("authz-state"), ["crates/authz/src"]);
    assert_eq!(dirs("crash-copy"), ["crates/crash-copy/src"]);
    assert_eq!(dirs("log-ring"), ["crates/log/src"]);
    assert_eq!(dirs("log-kept"), ["crates/log-service/src"]);
    for name in ["net-frame", "net-stack", "net-dhcp", "net-settings"] {
        assert_eq!(dirs(name), ["crates/net/src"], "{name}");
    }
    assert_eq!(
        dirs("quic-datagram"),
        ["third_party/quinn-proto/src", "crates/quic-std/src"]
    );
    assert_eq!(dirs("quic-handshake"), ["crates/quic/src"]);
    assert_eq!(
        dirs("ca-request"),
        ["crates/registry/src", "crates/node-identity/src"]
    );
    for name in ["rpc-frame", "rpc-translate", "rpc-peer"] {
        assert_eq!(dirs(name), ["crates/rpc/src"], "{name}");
    }
    // The one that is no crate of the product's first workspace.
    for name in ["policy-text", "schema-text"] {
        assert_eq!(dirs(name), ["std-programs/policy-load/src"], "{name}");
    }
    assert_eq!(dirs("authzen-answer"), ["crates/authzen/src"]);
    assert_eq!(dirs("authzen-request"), ["crates/policy/src"]);
    for name in ["token-read", "token-check"] {
        assert_eq!(dirs(name), ["crates/token/src"], "{name}");
    }
    assert_eq!(dirs("raster-path"), ["crates/raster/src"]);
    assert_eq!(
        dirs("svg-operations"),
        ["crates/svg/src", "crates/raster/src"]
    );
    assert_eq!(dirs("pad-content"), ["crates/pad/src"]);
    assert_eq!(dirs("words-line"), ["crates/words/src"]);
    assert_eq!(
        dirs("virtio-gpu-answers"),
        [
            "crates/virtio-gpu/src",
            "crates/display/src",
            "crates/driver/src"
        ]
    );
    // C17a's kernel rows: their modules are generated into
    // aspis-interfaces' OUT_DIR, so they count idl-decode's crates.
    let kernel: Vec<_> = TARGETS
        .iter()
        .filter(|t| t.name.starts_with("idl-kernel-"))
        .collect();
    assert!(!kernel.is_empty());
    for t in kernel {
        assert_eq!(
            harness::coverage_dirs(t),
            ["crates/idl-rt/src", "crates/idl/src"],
            "{}",
            t.name
        );
    }
    // The extra paths select a target, but aren't counted in its coverage.
    for t in TARGETS {
        for p in t.extra_paths {
            assert!(
                !harness::coverage_dirs(t).contains(&format!("{p}/src")),
                "{}: {p}",
                t.name
            );
        }
    }
    // Every target reports on at least one crate.
    for t in TARGETS {
        assert!(!harness::coverage_dirs(t).is_empty(), "{}", t.name);
    }
}

/// `llvm-cov report` on kargs-grub's seeds and corpus (llvm-tools of
/// Rust 1.100.0, captured in C71).
const LLVM_COV: &str = "\
Filename                      Regions    Missed Regions     Cover   Functions  Missed Functions  Executed       Lines      Missed Lines     Cover    Branches   Missed Branches     Cover
-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
lib.rs                            219                49    77.63%          24                 5    79.17%         205                37    81.95%           0                 0         -
grub.rs                           101                 3    97.03%          10                 0   100.00%          70                 0   100.00%           0                 0         -
-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
TOTAL                             320                52    83.75%          34                 5    85.29%         275                37    86.55%           0                 0         -
";

#[test]
fn coverage_reports() {
    let c = harness::coverage_totals(LLVM_COV).unwrap();
    assert_eq!(
        c,
        harness::Coverage {
            regions: 320,
            regions_missed: 52,
            functions: 34,
            functions_missed: 5,
            lines: 275,
            lines_missed: 37,
        }
    );
    assert!((c.regions_percent() - 83.75).abs() < 0.01);
    assert!((c.functions_percent() - 85.29).abs() < 0.01);
    assert!((c.lines_percent() - 86.55).abs() < 0.01);
    assert_eq!(harness::coverage_totals("no totals"), None);
}

/// The hang CI saw on 2026-12-04 and 2026-12-08: after the harness's
/// stop, the fork-mode parent says a job ended on the SIGINT and it is
/// exiting, then never exits, and the harness kills it.
const FORK_HUNG: &str = "\
INFO: -fork=4: 1192 seed inputs, starting to fuzz in /tmp/libFuzzerTemp.FuzzWithFork7337.dir
#2784215: cov: 8085 ft: 15248 corp: 1198 exec/s: 1545 oom/timeout/crash: 0/0/0 time: 514s job: 61 dft_time: 0
==7337== libFuzzer: a child was interrupted; exiting
Command terminated by signal 9
real 2250.12
user 2105.40
sys 95.31
";

#[test]
fn a_fork_mode_run_killed_after_it_said_it_was_exiting_is_clean() {
    let log = FORK_HUNG;
    assert_eq!(inner_log(log, Some(0)), InnerLog::Absent);
    assert_eq!(
        log.lines().find_map(harness::fork_temp_dir),
        Some("/tmp/libFuzzerTemp.FuzzWithFork7337.dir")
    );
    // /usr/bin/time outlives the kill: GNU time exits 137 (128 + SIGKILL)
    // and BSD time 1, so the exit status alone never makes it clean.
    for code in [Some(137), Some(1)] {
        assert!(!harness::ended_cleanly(
            code,
            true,
            true,
            InnerLog::Absent,
            log
        ));
    }
    // The hung job's log, left in the parent's temporary directory, says
    // it was stopped, or says nothing yet: clean.
    let stopped = "INFO: Seed: 12\n==7615== libFuzzer: run interrupted; exiting\n".to_string();
    let quiet = "INFO: Seed: 12\n#1024\tpulse  cov: 8085\n".to_string();
    for jobs in [
        vec![],
        vec![stopped.clone()],
        vec![quiet.clone(), stopped.clone()],
    ] {
        assert!(harness::killed_after_stop_cleanly(
            true,
            true,
            InnerLog::Absent,
            log,
            &jobs
        ));
    }
    // A job that hung in its crash handler wrote no artifact, but its log
    // reports the finding.
    let crashed = "==7615== ERROR: libFuzzer: deadly signal\n".to_string();
    assert!(harness::worker_log_is_finding(&crashed));
    assert!(!harness::worker_log_is_finding(&stopped));
    assert!(!harness::killed_after_stop_cleanly(
        true,
        true,
        InnerLog::Absent,
        log,
        &[stopped.clone(), crashed]
    ));
    let summary = "SUMMARY: libFuzzer: timeout\n".to_string();
    assert!(!harness::killed_after_stop_cleanly(
        true,
        true,
        InnerLog::Absent,
        log,
        &[summary]
    ));
    // /usr/bin/time still reports the CPU time.
    assert_eq!(harness::time_p(log), Some((2105.40 + 95.31, 2250.12)));
    // Not without the harness's stop, nor without the parent's line.
    assert!(!harness::killed_after_stop_cleanly(
        false,
        true,
        InnerLog::Absent,
        log,
        &[]
    ));
    assert!(!harness::killed_after_stop_cleanly(
        true,
        true,
        InnerLog::Absent,
        FORK,
        &[]
    ));
    // A finding's inner log before the stop stays a finding.
    assert!(!harness::killed_after_stop_cleanly(
        true,
        true,
        InnerLog::BeforeStop,
        log,
        &[]
    ));
    // The line counts only in the parent's own lines, not a job's log.
    let in_inner = format!("{}\n{}", harness::INNER_LOG, log);
    assert!(!harness::killed_after_stop_cleanly(
        true,
        true,
        InnerLog::Absent,
        &in_inner,
        &[]
    ));
}

/// The hang CI saw on 2026-12-23: idl-generated in the smoke step, with
/// one worker, stopped after its 12 s. The log is the real one, abridged
/// to its first status lines and its last ones, up to where it ended:
/// 17 minutes later the step's time was over.
const WORKER_HUNG: &str = include_str!("data/worker-hung.log");

/// What ends the log when the harness kills libFuzzer: the alarm's
/// handler had begun a line and hung in the middle of it, and GNU time's
/// first line goes on from there. The shape is that of the same hang,
/// killed by the harness in a Linux container.
const KILLED: &str = "MS: 1 ManualDict-real 26.10
user 14.01
sys 0.10
";

/// The line in [`WORKER_HUNG`] with which libFuzzer said that it was
/// exiting on the stop.
const WORKER_EXIT: &str = "==7673== libFuzzer: run interrupted; exiting\n";

/// Whether the harness takes this log of a run with one worker as a clean
/// end after its stop. It says the same of a run that hung in its exit,
/// which it killed, and of one that did exit, with 72: how the exit went
/// says nothing of the input before it.
fn worker_clean(log: &str) -> bool {
    let killed = harness::killed_after_stop_cleanly(true, false, InnerLog::Absent, log, &[]);
    let code = Some(harness::INTERRUPTED);
    let exited = harness::ended_cleanly(code, true, false, InnerLog::Absent, log);
    assert_eq!(killed, exited, "{log}");
    killed
}

#[test]
fn a_run_with_one_worker_killed_after_it_said_it_was_exiting_is_clean() {
    let log = format!("{WORKER_HUNG}{KILLED}");
    // The run had fuzzed, so the harness's timer ran, and the exit line
    // starts the grace: seconds, where a fork-mode parent has minutes.
    assert_eq!(harness::fuzz_execs(&log), 60_020 - 3198);
    let exits: Vec<(usize, u64)> = log
        .lines()
        .enumerate()
        .filter_map(|(i, l)| Some((i, harness::stop_grace_s(l, false)?)))
        .collect();
    let exit = line_of(&log, "==7673== libFuzzer: run interrupted");
    assert_eq!(exits, [(exit, harness::WORKER_STOP_GRACE_S)]);
    const { assert!(harness::WORKER_STOP_GRACE_S * 4 <= harness::STOP_GRACE_S) };
    // The kill leaves no exit status that is clean by itself.
    for code in [Some(137), Some(1), None] {
        assert!(!harness::ended_cleanly(
            code,
            true,
            false,
            InnerLog::Absent,
            &log
        ));
    }
    // The alarm went off after the exit line, for the input that the stop
    // had interrupted: no finding.
    assert!(line_of(&log, "ALARM: working on the last Unit") > exit);
    assert!(worker_clean(&log));
    assert_eq!(harness::time_p(&log), Some((14.01 + 0.10, 26.10)));
    // Nor is its full report there, had libFuzzer got that far. (It would
    // have saved the input first: tests/late_alarm.rs.)
    let reported = format!(
        "{WORKER_HUNG}==7673== ERROR: libFuzzer: timeout after 1 seconds\nSUMMARY: libFuzzer: timeout\n"
    );
    assert!(worker_clean(&reported));
    // A hang with no alarm, as with a longer timeout.
    let (quiet, _) = log.split_once("ALARM:").unwrap();
    assert!(worker_clean(quiet));
}

#[test]
fn a_run_with_one_worker_stopped_with_a_finding_in_its_log_is_a_finding() {
    let exit = WORKER_EXIT;
    let (before, after) = WORKER_HUNG.split_once(exit).unwrap();
    let alarm = "ALARM: working on the last Unit for 1 seconds\n       and the timeout value is 1 (use -timeout=N to change)\n";
    assert!(after.ends_with(alarm));
    // The same alarm before the exit line: an input was over its timeout
    // when the stop came, whether or not libFuzzer had reported it.
    let timeout = "==7673== ERROR: libFuzzer: timeout after 1 seconds\n";
    for early in [
        alarm.to_string(),
        format!("{alarm}MS: 2 CopyPart-EraseBytes-; base unit: 0beec7b5\n{timeout}"),
        "SUMMARY: libFuzzer: timeout\n".into(),
    ] {
        assert!(!worker_clean(&format!("{before}{early}{exit}{after}")));
    }
    // The stop may have cut the alarm's handler short in the middle of a
    // line.
    let glued = format!("{before}{alarm}MS: 1 ManualDict-{exit}{after}");
    assert_eq!(
        glued
            .lines()
            .filter_map(|l| harness::stop_grace_s(l, false))
            .count(),
        1
    );
    assert!(!worker_clean(&glued));
    // A crash is a finding on either side of the exit line, from the
    // first line that tells of it on.
    for crash in [
        "==7673== ERROR: libFuzzer: deadly signal\n",
        "SUMMARY: libFuzzer: deadly signal\n",
        "==7673== ERROR: libFuzzer: out-of-memory (used: 2100Mb; limit: 2048Mb)\n",
        "SUMMARY: libFuzzer: out-of-memory\n",
        "==7673== ERROR: AddressSanitizer: heap-buffer-overflow\n",
        "thread '<unnamed>' (7673) panicked at crates/idl-rt/src/lib.rs:7:5:\nattempt to add with overflow\n",
        "fuzz-alloc: a request of 900 bytes, with 134217000 live, is over the limit of 128 MiB\n",
    ] {
        assert!(!worker_clean(&format!("{before}{crash}{exit}{after}")));
        assert!(!worker_clean(&format!("{before}{exit}{after}{crash}")));
    }
    // A status line only quotes the dictionary, also when the SIGINT cut
    // it short and the exit line stands at its end.
    let quoted = "#59900\tNEW    cov: 12197 ft: 20736 corp: 2292/129Kb lim: 324 exec/s: 4273 rss: 53Mb L: 88/308 MS: 1 CMP- DE: \"ERROR: \"-";
    assert!(worker_clean(&format!("{before}{quoted}\n{exit}{after}")));
    let starts = ["#59900\tNEW", "#59900\tNEW    cov: 12197 ft: 20736", quoted];
    for cut in starts {
        assert!(worker_clean(&format!("{before}{cut}{exit}{after}")));
        // The finding before it, or one that the thread which watches the
        // memory began to report in the middle of it, still counts.
        assert!(!worker_clean(&format!("{before}{alarm}{cut}{exit}{after}")));
        let oom = "==7673== ERROR: libFuzzer: out-of-memory (used: 2100Mb; limit: 2048Mb)";
        assert!(!worker_clean(&format!("{before}{cut}{oom}\n{exit}{after}")));
        assert!(!worker_clean(&format!("{before}{cut}{oom}{exit}{after}")));
    }
    // A killed run isn't clean without the exit line, nor without the
    // harness's stop, which alone makes the line the harness's doing.
    for unsaid in [before.to_string(), format!("{before}{after}")] {
        assert!(!harness::killed_after_stop_cleanly(
            true,
            false,
            InnerLog::Absent,
            &unsaid,
            &[]
        ));
    }
    assert!(!harness::ended_cleanly(
        Some(harness::INTERRUPTED),
        false,
        false,
        InnerLog::Absent,
        WORKER_HUNG
    ));
    assert!(!harness::killed_after_stop_cleanly(
        false,
        false,
        InnerLog::Absent,
        WORKER_HUNG,
        &[]
    ));
    // Each mode has its own line: a single worker's says nothing of a
    // fork-mode parent, nor the other way round.
    assert_eq!(harness::stop_grace_s(exit, true), None);
    let child = "==7337== libFuzzer: a child was interrupted; exiting";
    assert_eq!(
        harness::stop_grace_s(child, true),
        Some(harness::STOP_GRACE_S)
    );
    assert_eq!(harness::stop_grace_s(child, false), None);
    assert!(!harness::killed_after_stop_cleanly(
        true,
        false,
        InnerLog::Absent,
        FORK_HUNG,
        &[]
    ));
    assert!(!harness::killed_after_stop_cleanly(
        true,
        true,
        InnerLog::Absent,
        WORKER_HUNG,
        &[]
    ));
}
