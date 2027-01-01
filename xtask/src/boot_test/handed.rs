// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The row `job-handed`: the job for programs that the root server makes for an
//! entry and hands over to it (ADR 0113, proposed). `programs/test-entry/src/handed.rs`
//! says what the entry does with it, in a table of its own
//! (`tools/boot-manifest/src/test_programs.rs`).

use super::*;

/// The monitor ends each run in the middle of its work, when one job with a
/// running thread is in the programs' job and another one comes or goes. Each run
/// then finds a new job with all its pages, which it checks itself. The root
/// server has lost no page and no slot by any of them.
///
/// The log has both writers: 4 is the first entry's and 36 its programs', with
/// the run above them.
pub(super) const JOB_HANDED: Run = Run {
    name: "job-handed",
    images: Images::JobHanded,
    config: "max-v3",
    require: &[
        "user:84: job-handed: run 1 has a new job for programs, of 512 pages",
        "user:84: job-handed: reads the initial image, and can't write it",
        "user:a4: a program of run 1 says this",
        "user:124: a program of run 2 says this",
        "user:2a4: a program of run 5 says this",
        "; its programs': ",
    ],
    order: &[
        (
            "ended job-handed run 1: stopped",
            "started job-handed run 2",
        ),
        (
            "ended job-handed run 1: stopped",
            "run 2 has a new job for programs, of 512 pages",
        ),
        ("fault job-handed", "ended job-handed run 4: fault 2 at"),
        (
            "ended job-handed run 4: fault 2 at",
            "run 5 has a new job for programs, of 512 pages",
        ),
    ],
    reject: &["a thread panics: ", "ended job-handed run 5", "PANIC"],
    script: &[
        ("job-handed: run 1 works on", "jobs"),
        ("jobs of job-handed: ", "restart job-handed"),
        ("job-handed: run 2 works on", "jobs"),
        ("jobs of job-handed: ", "restart job-handed"),
        ("job-handed: run 3 works on", "jobs"),
        ("jobs of job-handed: ", "restart job-handed"),
        ("job-handed: run 4 works on", "jobs"),
        ("jobs of job-handed: ", "fault job-handed"),
        ("job-handed: run 5 works on", "jobs"),
        ("jobs of job-handed: ", "reboot"),
    ],
    steady: &["jobs of the root server: ", "jobs of job-handed: "],
    look: Some(|seen| same_slots(seen, "job-handed", 4)),
    end: End::Reset(OPERATOR),
    off_within_s: 60,
    ..EMPTY
};

/// Whether as many of the root server's slots were free after each programs' job
/// of the entry as after the first, and there were `least` of them or more.
pub(super) fn same_slots(seen: &str, entry: &str, least: usize) -> Result<(), String> {
    let ended = format!("{entry}'s programs have ended, and ");
    let free = |l: &str| -> Option<u64> {
        let (_, rest) = l.split_once(&ended)?;
        rest.split_once(" slots are free")?.0.parse().ok()
    };
    let all: Vec<u64> = seen.lines().filter_map(free).collect();
    if all.len() < least {
        return Err(format!(
            "only {} programs' jobs of {entry} ended",
            all.len()
        ));
    }
    match all.iter().find(|n| **n != all[0]) {
        Some(n) => Err(format!("{} slots were free, and later {n}", all[0])),
        None => Ok(()),
    }
}

#[test]
fn slots_that_get_lost_are_found_out() {
    let line = |n: u64| format!("user:1 info: e's programs have ended, and {n} slots are free\r\n");
    let seen = |all: &[u64]| all.iter().map(|n| line(*n)).collect::<String>();
    assert_eq!(same_slots(&seen(&[7, 7, 7]), "e", 3), Ok(()));
    assert!(same_slots(&seen(&[7, 7, 6]), "e", 3).is_err());
    assert!(same_slots(&seen(&[7, 7]), "e", 3).is_err());
    assert!(same_slots(&seen(&[7, 7, 7]), "f", 3).is_err());
}
