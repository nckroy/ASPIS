// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which timeout artifacts an alarm wrote after its process's exit line,
//! on the logs of the nightly of 2026-12-23 (run 51346997123), and which
//! findings must still count beside them. `tests/verdict.rs` runs the
//! whole verdict on the same logs.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuzz_gate::{
    IDL_GENERATED, Target,
    harness::{self, InnerLog},
    late_alarm::{self, Artifact, Late, Log},
};

/// The fork-mode parent's log, abridged to its first lines, its last
/// status line and what came after it.
const PARENT: &str = include_str!("data/late-alarm.log");

/// The logs of the three jobs that the harness kept, abridged to their
/// first and last lines. Job 67 hung in its exit and its alarm went off
/// there. Jobs 68 and 69 had exited. The fourth job's end is the one the
/// parent tells of, and the parent deleted its log.
const JOB_67: &str = include_str!("data/late-alarm-job-67.log");
const JOB_68: &str = include_str!("data/late-alarm-job-68.log");
const JOB_69: &str = include_str!("data/late-alarm-job-69.log");

/// The artifact, a file of no octets.
const NAME: &str = "timeout-34dcaca7bd1767c7da43475b7a771468fe976a61";

/// Job 67's exit line.
const EXIT: &str = "==7851== libFuzzer: run interrupted; exiting\n";

/// Another input's SHA-1.
const OTHER: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";

fn jobs() -> Vec<String> {
    [JOB_67, JOB_68, JOB_69].map(String::from).to_vec()
}

/// A time, `s` seconds after some start.
fn at(s: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_000_000 + s)
}

/// An artifact written with the log's last line, or a second before it.
fn file(name: &str, octets: &[u8], after: bool) -> Artifact {
    Artifact {
        name: name.into(),
        octets: octets.to_vec(),
        modified: Some(at(1) - Duration::from_secs(u64::from(!after))),
    }
}

fn explain_all(a: &[Artifact], logs: &[String]) -> Vec<Option<Late>> {
    let logs: Vec<Log> = logs
        .iter()
        .map(|text| Log {
            text: text.clone(),
            since: Some(at(1)),
        })
        .collect();
    late_alarm::explain(a, &logs)
}

fn explain(a: &Artifact, logs: &[String]) -> Option<Late> {
    explain_all(std::slice::from_ref(a), logs).remove(0)
}

/// Whether the harness takes the killed fork-mode run as clean, but for
/// its artifacts.
fn clean(jobs: &[String]) -> bool {
    harness::killed_after_stop_cleanly(true, true, InnerLog::Absent, PARENT, jobs)
}

/// Job 67's log as it would be with an input over 256 octets, which
/// libFuzzer doesn't print: it ends at the base unit.
fn job_67_unprinted() -> String {
    let (head, _) = JOB_67.split_once("0x6f,0x72,").unwrap();
    assert!(head.ends_with("; base unit: 31c8e92d256a7350b514f968d55c224232d63379\n"));
    head.to_string()
}

#[test]
fn the_nightlys_artifact_is_a_late_alarms() {
    // The run was stopped, and killed two minutes after it said that it
    // was exiting. No log reports a finding.
    assert!(clean(&jobs()));
    // The artifact alone made it one. It is the input that job 67 printed
    // after its exit line. Neither the empty file nor the time it was
    // written matters, since the name has the input's SHA-1.
    for after in [true, false] {
        let Some(Late::Input(input)) = explain(&file(NAME, b"", after), &jobs()) else {
            panic!("the artifact counts as a finding");
        };
        assert_eq!(input.len(), 170);
        assert!(input.starts_with(b"org.example.kinds/1.2\nP1\xd0\xce"));
        assert!(input.ends_with(b"ds/1.0\n\xdd"));
        assert_eq!(format!("timeout-{}", late_alarm::sha1_hex(&input)), NAME);
        // The input is replayed, not dismissed. Here is what it does: it
        // ends in every debug build too, and `run` panics on a finding.
        (IDL_GENERATED.run)(&input);
    }
}

#[test]
fn an_artifact_that_no_log_explains_counts() {
    let empty = file(NAME, b"", true);
    // The other jobs' logs, or none.
    for logs in [vec![], vec![JOB_68.to_string(), JOB_69.to_string()]] {
        assert_eq!(explain(&empty, &logs), None);
    }
    // Another input's timeout, saved whole or not, beside the late one. The
    // log printed its own input, so it explains no other file.
    let abc = format!("timeout-{OTHER}");
    for other in [file(&abc, b"abc", true), file(&abc, b"", true)] {
        let both = explain_all(&[other, empty.clone()], &jobs());
        assert_eq!(both[0], None);
        assert!(matches!(both[1], Some(Late::Input(_))));
    }
    // A crash or an out-of-memory on the very input, or a name that isn't
    // one of libFuzzer's.
    for name in [
        NAME.replace("timeout-", "crash-"),
        NAME.replace("timeout-", "oom-"),
        NAME.replace("timeout-", "slow-unit-"),
        format!("minimized-{NAME}"),
        "timeout-".into(),
        "timeout-34dcaca7".into(),
    ] {
        let a = file(&name, b"", true);
        assert_eq!(explain(&a, &jobs()), None, "{name}");
        let unprinted = [job_67_unprinted()];
        assert_eq!(explain(&a, &unprinted), None, "{name}");
    }
}

#[test]
fn a_timeout_before_the_exit_line_counts() {
    let (before, after) = JOB_67.split_once(EXIT).unwrap();
    let alarm = &after[after.find("ALARM:").unwrap()..];
    let stats = &after[..after.find("ALARM:").unwrap()];
    let reported = format!(
        "{alarm}artifact_prefix='/a/'; Test unit written to /a/{NAME}\n\
         ==7851== ERROR: libFuzzer: timeout after 1 seconds\nSUMMARY: libFuzzer: timeout\n"
    );
    for early in [
        // The stop came while the alarm's handler ran, or after it.
        format!("{before}{alarm}{EXIT}{stats}"),
        format!("{before}{reported}{EXIT}{stats}"),
        // It then went off again.
        format!("{before}{alarm}{EXIT}{after}"),
        // There was no stop.
        format!("{before}{reported}"),
    ] {
        let mut logs = jobs();
        logs[0] = early;
        assert!(!clean(&logs));
        assert_eq!(explain(&file(NAME, b"", true), &logs), None);
    }
    // A job's alarm before its exit line counts even if it got no further
    // than its first line, which it has no `ERROR: libFuzzer` to show for.
    let hung = format!("{before}ALARM: working on the last Unit for 1 seconds\n");
    assert!(!clean(&[hung]));
}

#[test]
fn a_crash_or_a_memory_error_counts_at_any_time() {
    let (before, after) = JOB_67.split_once(EXIT).unwrap();
    for crash in [
        "==7851== ERROR: libFuzzer: deadly signal\n",
        "==7851== ERROR: libFuzzer: out-of-memory (used: 2100Mb; limit: 2048Mb)\n",
        "==7851== ERROR: AddressSanitizer: heap-buffer-overflow\n",
        "thread '<unnamed>' (7851) panicked at crates/idl-rt/src/lib.rs:7:5:\nattempt to add with overflow\n",
        "fuzz-alloc: a request of 900 bytes, with 134217000 live, is over the limit of 128 MiB\n",
    ] {
        for log in [
            format!("{before}{crash}{EXIT}{after}"),
            format!("{before}{EXIT}{after}{crash}"),
        ] {
            // In the log of the late alarm, or in another job's beside it.
            for logs in [vec![log.clone()], vec![JOB_67.to_string(), log]] {
                assert!(!clean(&logs), "{crash}");
                assert_eq!(explain(&file(NAME, b"", true), &logs), None, "{crash}");
            }
        }
    }
}

#[test]
fn an_input_that_the_log_leaves_out_is_read_from_the_file_or_lost() {
    // The alarm's handler got as far as the file, which holds the input.
    let long = vec![b'a'; 300];
    let name = format!("timeout-{}", late_alarm::sha1_hex(&long));
    let written = format!(
        "{}artifact_prefix='/a/'; Test unit written to /a/{name}\n\
         ==7851== ERROR: libFuzzer: timeout after 1 seconds\nSUMMARY: libFuzzer: timeout\n",
        job_67_unprinted()
    );
    assert!(clean(std::slice::from_ref(&written)));
    let logs = [written];
    assert_eq!(
        explain(&file(&name, &long, true), &logs),
        Some(Late::Input(long.clone()))
    );
    // Not if it holds something else, nor another file.
    assert_eq!(explain(&file(&name, b"", true), &logs), None);
    assert_eq!(explain(&file(&name, &long[1..], true), &logs), None);
    let abc = format!("timeout-{OTHER}");
    assert_eq!(explain(&file(&abc, b"abc", true), &logs), None);

    // It hung with the file empty, as on the nightly.
    let logs = [job_67_unprinted(), JOB_68.into(), JOB_69.into()];
    let empty = file(&name, b"", true);
    assert_eq!(explain(&empty, &logs), Some(Late::Lost));
    // Not if the file is older than the log's last line, or holds anything.
    assert_eq!(explain(&file(&name, b"", false), &logs), None);
    assert_eq!(explain(&file(&name, &long, true), &logs), None);
    // One such alarm wrote one file. Of two, it can't be told which.
    let two = [empty.clone(), file(&abc, b"", true)];
    assert_eq!(explain_all(&two, &logs), [None, None]);
    let twice = [job_67_unprinted(), job_67_unprinted()];
    assert_eq!(
        explain_all(&two, &twice),
        [Some(Late::Lost), Some(Late::Lost)]
    );
    // An input that was printed is never lost: a line cut short, or one
    // that isn't the file's, leaves the file a finding.
    let cut = format!("{}0x6f,0x72", job_67_unprinted());
    assert_eq!(explain(&empty, &[cut]), None);
    assert_eq!(explain(&empty, &jobs()), None);
    // Nor does an alarm explain a file before it says what it works on.
    let (early, _) = JOB_67.split_once("MS: 5 InsertRepeatedBytes").unwrap();
    assert_eq!(explain(&empty, &[early.into()]), None);
}

#[test]
fn each_empty_file_needs_an_alarm_no_later_than_it() {
    let log = |since| Log {
        text: job_67_unprinted(),
        since,
    };
    let empty = |sha1: &str, modified| Artifact {
        name: format!("timeout-{sha1}"),
        octets: vec![],
        modified,
    };
    let (one, two) = ("1".repeat(40), "2".repeat(40));
    let lost = [Some(Late::Lost), Some(Late::Lost)];
    for (files, alarms, all) in [
        // The first file goes with the first alarm, in any order.
        ([Some(9), Some(4)], [Some(3), Some(8)], true),
        ([Some(3), Some(8)], [Some(3), Some(8)], true),
        // Both alarms are no later than one file, but not than the other.
        ([Some(9), Some(2)], [Some(3), Some(8)], false),
        ([Some(9), Some(7)], [Some(8), Some(9)], false),
        // Both files are later than one alarm, but not than the other.
        ([Some(4), Some(5)], [Some(3), Some(8)], false),
        // A log with no time explains none.
        ([Some(9), Some(9)], [Some(3), None], false),
    ] {
        let files = [empty(&one, files[0].map(at)), empty(&two, files[1].map(at))];
        let logs = alarms.map(|s| log(s.map(at)));
        let want = if all { lost.clone() } else { [None, None] };
        assert_eq!(late_alarm::explain(&files, &logs), want, "{alarms:?}");
    }
    // Nor is a file explained whose time isn't known.
    let unread = [empty(&one, None)];
    assert_eq!(late_alarm::explain(&unread, &[log(Some(at(0)))]), [None]);
}

#[test]
fn a_run_with_one_worker_has_a_late_alarm_too() {
    // Its log goes on with what /usr/bin/time prints after the kill.
    let time = "real 26.10\nuser 14.01\nsys 0.10\n";
    let log = format!("{JOB_67}{time}");
    assert!(harness::killed_after_stop_cleanly(
        true,
        false,
        InnerLog::Absent,
        &log,
        &[]
    ));
    let late = explain(&file(NAME, b"", true), &[log]);
    assert!(matches!(late, Some(Late::Input(i)) if i.len() == 170));
    let log = format!("{}{time}", job_67_unprinted());
    assert_eq!(explain(&file(NAME, b"", true), &[log]), Some(Late::Lost));
}

#[test]
fn a_replay_is_clean_only_within_the_targets_timeout() {
    let t: &Target = &IDL_GENERATED;
    assert_eq!(t.timeout_s, 1);
    let log = |ms: u64| format!("Running: /a/in 2 ms\nExecuted /a/in 2 ms in {ms} ms\n***\n");
    assert_eq!(late_alarm::executed_ms(&log(28)), Some(28));
    assert!(late_alarm::replay_is_clean(t, true, &log(28)));
    assert!(late_alarm::replay_is_clean(t, true, &log(999)));
    // libFuzzer's alarm can let an input of nearly 2 s pass.
    assert!(!late_alarm::replay_is_clean(t, true, &log(1000)));
    assert!(!late_alarm::replay_is_clean(t, true, &log(1900)));
    // It crashed, or it says nothing of an end.
    assert!(!late_alarm::replay_is_clean(t, false, &log(28)));
    assert!(!late_alarm::replay_is_clean(t, true, "Running: /a/in\n"));
    // libFuzzer's alarm comes first, and it hangs no longer than this.
    let limit = late_alarm::replay_limit_s(t);
    let alarm = u64::from(t.timeout_s + t.timeout_s / 2 + 1);
    assert!(alarm < limit && limit <= 60, "{limit}");
}
