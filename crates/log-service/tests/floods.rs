// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Servers that log without end: what they may cost, and whom.

mod common;

use aspis_log::Level;
use aspis_log_service::{
    Service,
    form::{self, Layout},
    limits, view,
    who::{ENTRIES, Who},
};
use common::*;

/// The most commits in any stretch of so many milliseconds, and the most
/// pages of one.
fn busiest(commits: &[Commit], ms: u64) -> (usize, u32) {
    let mut most = 0;
    for (i, first) in commits.iter().enumerate() {
        let within = commits[i..].iter().take_while(|c| c.at < first.at + ms);
        most = most.max(within.count());
    }
    (most, commits.iter().map(|c| c.pages).max().unwrap_or(0))
}

fn flood(rig: &mut Rig<Plain>, name: &str, count: usize, said: &mut u64) {
    for _ in 0..count {
        *said += 1;
        let text = format!("flood {said} of the server that never stops talking");
        rig.node.say(name, Level::ERROR, &text);
    }
}

#[test]
fn a_noisy_server_costs_a_quiet_one_nothing() {
    let mut rig = Rig::new(&["noisy", "quiet"], Plain::new());
    let mut said = 0;
    let mut want = Vec::new();
    for round in 0..7_200 {
        flood(&mut rig, "noisy", 100, &mut said);
        if round % 60 == 0 {
            want.push(format!("quiet {round}"));
            rig.node.say("quiet", Level::INFO, want.last().unwrap());
        }
        rig.run(500);
    }
    rig.run(20_000);
    let kept = all(&mut rig.storage, AUTHORITY);
    let quiet: Vec<_> = kept.iter().filter(|k| k.writer == "quiet").collect();
    assert_eq!(
        quiet.iter().map(|k| &k.text).collect::<Vec<_>>(),
        want.iter().collect::<Vec<_>>()
    );
    assert!(quiet.iter().all(|k| k.lost == 0));
    let (most, pages) = busiest(&rig.storage.seen.commits, 60_000);
    assert!(most <= 9 && pages <= 8, "{most} commits, {pages} pages");
}

/// Ten lines, and then the server that wrote them is taken over. For seven
/// days it says more than is ever kept.
fn ten_lines_and_a_flood(again: impl Fn(&mut Rig<Plain>, u64)) {
    let mut rig = Rig::new(&["names"], Plain::new());
    for i in 0..10 {
        rig.node
            .say("names", Level::WARNING, &format!("before {i}"));
    }
    rig.run(20_000);
    let there = |rig: &mut Rig<Plain>| {
        let texts = texts(&mut rig.storage, "names");
        let before = texts.iter().filter(|t| t.starts_with("before"));
        (before.count(), texts.len())
    };
    let mut said = 0;
    // An hour at the full pace.
    for round in 0..7_200 {
        flood(&mut rig, "names", 64, &mut said);
        rig.run(500);
        if round % 120 == 119 {
            again(&mut rig, round / 120);
        }
    }
    assert_eq!(there(&mut rig).0, 10, "after an hour");
    // Seven days, at a round of rounds each minute.
    for minute in 0..7 * 24 * 60 - 60 {
        for _ in 0..3 {
            flood(&mut rig, "names", 64, &mut said);
            rig.run(500);
        }
        rig.node.now += 58_500;
        again(&mut rig, minute);
    }
    let (before, all) = there(&mut rig);
    assert_eq!(before, 10, "after seven days");
    // Both halves are full.
    assert!(all > 300, "{all}");
}

#[test]
fn a_flood_doesnt_push_out_what_came_before() {
    ten_lines_and_a_flood(|_, _| {});
}

#[test]
fn nor_does_it_when_the_server_starts_again_each_minute() {
    ten_lines_and_a_flood(|rig, _| rig.node.server("names").again());
}

#[test]
fn nor_when_the_log_service_does() {
    ten_lines_and_a_flood(|rig, _| rig.restart());
}

#[test]
fn nor_when_the_node_does() {
    ten_lines_and_a_flood(|rig, _| {
        // What it had to say is committed first, so that the time counts.
        rig.run(12_000);
        rig.reboot();
    });
}

/// The days go on over boots and restarts, by the time that the node ran.
#[test]
fn a_day_goes_on_over_a_restart() {
    let mut rig = Rig::new(&["names"], Plain::new());
    let hours = |rig: &mut Rig<Plain>, hours: u64| {
        for _ in 0..hours * 6 {
            rig.node.now += 600_000 - 20_000;
            rig.run(20_000);
        }
        rig.node
            .say("names", Level::INFO, &format!("at {}", rig.node.now));
        rig.run(20_000);
    };
    let day = |rig: &mut Rig<Plain>| {
        let label = format!("reader {}", rig.node.now);
        rig.service.bound(&label, false, rig.node.now);
        rig.run(20_000);
        let mut who = Who::new();
        let mut of = Of(&mut rig.storage, log_id(AUTHORITY));
        view::who(&mut of, &Layout::SMALL, &mut who).unwrap();
        let all = (0..ENTRIES).filter_map(|i| who.get(i));
        all.map(|r| r.day).max().unwrap()
    };
    hours(&mut rig, 20);
    assert_eq!(day(&mut rig), 0);
    rig.restart();
    hours(&mut rig, 14);
    assert_eq!(day(&mut rig), 1);
    rig.reboot();
    hours(&mut rig, 13);
    assert_eq!(day(&mut rig), 1);
    rig.reboot();
    hours(&mut rig, 2);
    assert_eq!(day(&mut rig), 2);
}

/// 36 servers warn without end for ten minutes.
#[test]
fn warnings_without_end_have_a_limit() {
    let names: Vec<_> = (0..form::PLACES).map(|i| format!("s{i}")).collect();
    let names: Vec<_> = names.iter().map(|n| &n[..]).collect();
    let mut rig = Rig::new(&names, Plain::new());
    rig.run(20_000);
    rig.storage.seen.commits.clear();
    let mut said = 0;
    for _ in 0..1_200 {
        for name in &names {
            flood(&mut rig, name, 2, &mut said);
        }
        rig.run(500);
    }
    let commits = &rig.storage.seen.commits;
    let (most, pages) = busiest(commits, 60_000);
    assert!(commits.len() <= 90, "{}", commits.len());
    assert!(commits.len() >= 60, "{}", commits.len());
    assert!(most <= 9, "{most} in a minute");
    assert!(pages <= limits::COMMIT_PAGES as u32, "{pages} pages");
    let close = commits.windows(2).map(|p| p[1].at - p[0].at).min();
    assert!(close >= Some(limits::SOONER_MS), "{close:?}");
    // Nobody is forgotten.
    let kept = all(&mut rig.storage, AUTHORITY);
    for name in names {
        assert!(kept.iter().filter(|k| k.writer == name).count() > 20);
    }
}

/// A warning is on the disk after a second or so, if they are rare.
#[test]
fn a_warning_comes_sooner() {
    let mut rig = Rig::new(&["names", "storage"], Plain::new());
    rig.node.server("storage").never_sooner = true;
    rig.run(30_000);
    let after = |rig: &mut Rig<Plain>, name: &str, level: Level| {
        let count = rig.storage.seen.commits.len();
        let start = rig.node.now;
        rig.node.say(name, level, &format!("at {start}"));
        rig.run(30_000);
        let commits = &rig.storage.seen.commits[count..];
        assert_eq!(commits.len(), 1);
        commits[0].at - start
    };
    assert_eq!(after(&mut rig, "names", Level::WARNING), 1_000);
    assert_eq!(after(&mut rig, "names", Level::INFO), 10_000);
    // Else a warning about a slow commit would cause the next one.
    assert_eq!(after(&mut rig, "storage", Level::ERROR), 10_000);
}

/// The log service's memory is all there is: no heap, no growth.
#[test]
fn its_memory_is_fixed() {
    let size = size_of::<Service>();
    println!("the log service's state: {size} octets");
    assert!(size < 256 * 1024, "{size}");
}
