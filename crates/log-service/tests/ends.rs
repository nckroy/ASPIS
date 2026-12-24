// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How the last boot ended, crash records, and who read.

mod common;

use aspis_log::{
    Level,
    events::{Event, Next},
};
use aspis_log_service::{
    From, Storage,
    crash::{self, Kind},
    ends::Found,
    form::{Layout, PAGE, RECORDS},
    limits, view,
    who::{ENTRIES, Who},
};
use common::*;

/// Every combination of the table: a report, the root server's words, a mark
/// of that boot, one of another boot, and a log service that was given up.
#[test]
fn how_the_last_boot_ended_in_every_combination() {
    let none = "not stopped in order: a power cut, a reset or a hang";
    let mut seen = std::collections::BTreeSet::new();
    for n in 0..32 {
        let [report, words, mark, other, given_up] = [1, 2, 4, 8, 16].map(|b| n & b != 0);
        let found = Found {
            boot: Some(7),
            report,
            words: words.then_some("storage ended 4 times"),
            mark: match (mark, other) {
                (true, _) => Some((7, "power off, by the power key")),
                (false, true) => Some((6, "power off, by the power key")),
                _ => None,
            },
            given_up,
        };
        let text = found.to_string();
        assert!(text.starts_with("boot 7: "), "{text}");
        assert_eq!(text.contains("a kernel panic"), report, "{text}");
        assert_eq!(text.contains("storage ended 4 times"), words, "{text}");
        let in_order = text.contains("stopped in order: power off");
        assert_eq!(in_order, mark, "{text}");
        let nothing = !report && !words && !mark;
        assert_eq!(text.contains(none), nothing, "{text}");
        assert_eq!(
            text.contains("The log service"),
            nothing && given_up,
            "{text}"
        );
        // In the order in which they can have happened.
        let at = |s: &str| text.find(s);
        if mark && words {
            assert!(at("in order") < at("itself again"), "{text}");
        }
        if words && report {
            assert!(at("itself again") < at("kernel panic"), "{text}");
        }
        assert!(text.len() <= crash::SUMMARY);
        seen.insert(text);
    }
    assert_eq!(seen.len(), 9);
    let first = Found::default().to_string();
    assert_eq!(first, "a boot before this log: nothing is known of it");
}

/// The crash and boot records, printed, by their numbers.
fn records(storage: &mut impl Storage) -> Vec<(u32, String, String, String)> {
    let mut of = Of(storage, log_id(AUTHORITY));
    let mut buf = [0; PAGE];
    let mut all = Vec::new();
    for slot in 0..RECORDS {
        let record = view::record(&mut of, &Layout::SMALL, slot, &mut buf).unwrap();
        let Some(r) = record else { continue };
        assert_eq!(r.kind == Kind::Boot, slot < crash::BOOTS);
        let name = r.name.to_owned();
        all.push((r.number, name, r.summary.to_owned(), r.copied.to_owned()));
    }
    all.sort();
    all
}

fn ends(storage: &mut impl Storage) -> Vec<(String, String, String)> {
    let all = records(storage).into_iter().filter(|r| !r.1.is_empty());
    all.map(|r| (r.1, r.2, r.3)).collect()
}

fn boots(storage: &mut impl Storage) -> Vec<String> {
    let all = records(storage).into_iter().filter(|r| r.1.is_empty());
    all.map(|r| r.2).collect()
}

fn ended<'a>(entry: &'a str, run: u16, what: &'a str) -> Event<'a> {
    Event::Ended {
        entry,
        run,
        next: Next::Again,
        what,
    }
}

#[test]
fn each_boot_says_how_the_one_before_ended() {
    let mut rig = Rig::new(&["names"], Plain::new());
    rig.run(40_000);
    // An orderly end.
    rig.node.event(&Event::Ending {
        what: "power off, by the power key",
    });
    assert!(rig.stop().marked);
    rig.reboot();
    rig.run(40_000);
    // The power goes.
    rig.reboot();
    rig.run(40_000);
    // A panic in the middle of an orderly end.
    rig.node.event(&Event::Ending {
        what: "start again",
    });
    assert!(rig.stop().marked);
    rig.reboot();
    let report: Vec<_> = (0..900).map(|i| format!("panic line {i} of it")).collect();
    for line in &report {
        rig.node.kernel(From::LastReport, Level::PANIC, line);
    }
    rig.node.event(&Event::Boot { unsettled: 0 });
    rig.run(40_000);
    // The root server gave up.
    rig.reboot();
    rig.node.kernel(
        From::LastWords,
        Level::ERROR,
        "storage ended 4 times in 60 s",
    );
    rig.node.event(&Event::Boot { unsettled: 2 });
    rig.run(40_000);
    // A stop before anything was read.
    rig.reboot();
    rig.node.event(&Event::Ending { what: "at once" });
    assert!(rig.stop().commits == 0, "it had no object yet");
    rig.run(500);
    assert!(rig.stop().marked);
    rig.reboot();
    rig.run(40_000);
    let boots = boots(&mut rig.storage);
    let want = [
        "boot 1: stopped in order: power off, by the power key",
        "boot 2: not stopped in order: a power cut, a reset or a hang",
        "boot 3: stopped in order: start again; then a kernel panic, with its report",
        "2 starts in a row did not settle. boot 4: started itself again: \
         storage ended 4 times in 60 s",
        "boot 5: not stopped in order: a power cut, a reset or a hang",
        "boot 6: stopped in order: at once",
    ];
    // Six places: the first one, of a new log, is gone.
    assert_eq!(boots, want);
    // The report, in whole lines, is what it was.
    let mut of = Of(&mut rig.storage, log_id(AUTHORITY));
    let (mut buf, mut page) = ([0; PAGE], [0; PAGE]);
    let mut found = 0;
    for slot in 0..crash::BOOTS {
        let layout = Layout::SMALL;
        let record = view::record(&mut of, &layout, slot, &mut buf)
            .unwrap()
            .unwrap();
        if record.report == 0 {
            continue;
        }
        found += 1;
        let mut octets = vec![0; limits::REPORT];
        let mut len = 0;
        // In pieces of an odd length.
        while len < record.report as usize {
            let into = &mut octets[len..];
            let most = into.len().min(777);
            let into = &mut into[..most];
            let n = view::report(&mut of, &layout, slot, record.number, len, into, &mut page);
            let n = n.unwrap().unwrap();
            assert!(n > 0);
            len += n;
        }
        octets.truncate(len);
        assert!(view::report_is_whole(&record, &octets));
        let text = String::from_utf8(octets).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines, report[..lines.len()]);
        assert!(text.len() > limits::REPORT - 40, "{}", text.len());
    }
    assert_eq!(found, 1);
}

/// The log service couldn't leave a mark, since it was given up.
#[test]
fn a_log_service_that_was_given_up_is_named() {
    let mut rig = Rig::new(&["names"], Plain::new());
    rig.run(40_000);
    for run in 1..=3 {
        rig.node
            .event(&ended("log-service", run, "a panic at x.rs:1"));
        rig.run(12_000);
    }
    rig.reboot();
    rig.run(40_000);
    let boots = boots(&mut rig.storage);
    assert!(boots[1].contains("The log service had ended"), "{boots:?}");
}

#[test]
fn a_crash_loop_pushes_out_only_its_own_records() {
    let mut rig = Rig::new(&["names", "time"], Plain::new());
    rig.run(20_000);
    rig.node.event(&ended("names", 1, "a fault at 0x1234"));
    rig.node.event(&ended("time", 1, "exit 3"));
    for run in 2..60 {
        rig.node.event(&ended("bad", run, &format!("panic {run}")));
        if run % 5 == 0 {
            rig.run(11_000);
        }
    }
    rig.node.event(&Event::Copied {
        entry: "names",
        run: 1,
        what: "copy 5 is kept",
    });
    rig.run(120_000);
    let ends = ends(&mut rig.storage);
    let names: Vec<_> = ends.iter().map(|e| &e.0[..]).collect();
    assert_eq!(names, ["names", "time", "bad", "bad", "bad"]);
    assert!(ends[4].1.contains("panic 59"), "{ends:?}");
    assert_eq!(ends[0].2, "copy 5 is kept");
    assert!(ends[1..].iter().all(|e| e.2.is_empty()));
    // A server that isn't the root server ends nobody.
    let text = ended("time", 2, "exit 3").to_string();
    let mut written = line(rig.node.now, Level::NOTICE, 1, &text);
    written.event = Some(aspis_log::events::ENDED);
    rig.node.server("names").write(&written);
    rig.run(20_000);
    assert_eq!(ends_of(&mut rig), 5);
}

fn ends_of(rig: &mut Rig<Plain>) -> usize {
    ends(&mut rig.storage).len()
}

/// Many ends at once, and a program that ends itself between any two
/// commits: each record is there once.
#[test]
fn a_crash_record_is_neither_lost_nor_doubled() {
    let mut rig = Rig::new(&["names"], Plain::new());
    for i in 0..10u16 {
        rig.node.event(&ended(&format!("s{i}"), 1, "exit 1"));
    }
    for _ in 0..12 {
        rig.run(11_000);
        rig.storage.crash();
        rig.restart();
    }
    rig.run(30_000);
    let ends = ends(&mut rig.storage);
    let names: Vec<_> = ends.iter().map(|e| e.0.clone()).collect();
    let want: Vec<_> = (0..10).map(|i| format!("s{i}")).collect();
    assert_eq!(names, want);
    assert_eq!(boots(&mut rig.storage).len(), 1, "one record for the boot");
}

/// Records go after 30 days, like lines.
#[test]
fn old_records_go() {
    let mut rig = Rig::new(&["names", "time"], Plain::new());
    rig.node.server("time").gives_date = true;
    rig.node.date("time", TODAY);
    rig.node.event(&ended("names", 1, "exit 1"));
    rig.node
        .kernel(From::LastReport, Level::PANIC, "the report's text");
    rig.service.bound("early", false, rig.node.now);
    rig.run(40_000);
    rig.service.bound("a reader", false, rig.node.now);
    rig.run(40_000);
    let readers = |rig: &mut Rig<Plain>| {
        let mut who = Who::new();
        let mut of = Of(&mut rig.storage, log_id(AUTHORITY));
        view::who(&mut of, &Layout::SMALL, &mut who).unwrap();
        (0..ENTRIES).filter(|i| who.get(*i).is_some()).count()
    };
    assert_eq!(readers(&mut rig), 1);
    assert_eq!(records(&mut rig.storage).len(), 2);
    rig.reboot();
    rig.node.date("time", TODAY + 31 * 86_400);
    rig.run(3_600_000);
    assert_eq!(readers(&mut rig), 0);
    assert_eq!(ends(&mut rig.storage).len(), 0);
    // This boot's, which says how the last one ended.
    assert_eq!(boots(&mut rig.storage).len(), 1);
    let (_, object) = rig.storage.durable.iter().next().unwrap();
    for page in object.iter().flatten() {
        assert!(!page.windows(8).any(|w| w == b"report's"));
    }
}

/// Somebody binds while the old ones are erased, for longer and longer, so
/// that both fall into one commit at some time.
#[test]
fn old_readers_go_while_new_ones_come() {
    let mut old = Rig::new(&["names", "time"], Plain::new());
    old.node.server("time").gives_date = true;
    old.node.date("time", TODAY);
    old.run(40_000);
    old.service.bound("an old reader", false, old.node.now);
    old.run(40_000);
    for seconds in 0..120 {
        let mut rig = Rig::new(&["names", "time"], old.storage.clone());
        rig.node.server("time").gives_date = true;
        rig.node.keep = [1; 16];
        rig.node.date("time", TODAY + 31 * 86_400);
        rig.run(1_000);
        for _ in 0..seconds {
            rig.service.bound("a new reader", false, rig.node.now);
            rig.run(1_000);
        }
        rig.run(200_000);
        let mut who = Who::new();
        let mut of = Of(&mut rig.storage, log_id(AUTHORITY));
        view::who(&mut of, &Layout::SMALL, &mut who).unwrap();
        let labels: Vec<_> = (0..ENTRIES).filter_map(|i| who.get(i)).collect();
        assert!(
            labels.iter().all(|r| r.label == "a new reader"),
            "{labels:?}"
        );
        assert_eq!(labels.len(), usize::from(seconds > 0));
    }
}

/// A thousand binds of one reader are one entry, and cost no line.
#[test]
fn a_thousand_binds_are_one_entry() {
    let mut rig = Rig::new(&["names"], Plain::new());
    for i in 0..100 {
        rig.node.say("names", Level::INFO, &format!("line {i}"));
        rig.run(2_000);
    }
    for i in 0..1_000 {
        rig.service.bound("the forwarder", i % 4 == 0, rig.node.now);
        rig.run(1_000);
    }
    for day in 0..20 {
        for r in 0..16 {
            rig.service
                .bound(&format!("reader {r}"), false, rig.node.now);
        }
        rig.run(60_000);
        rig.node.now += DAY;
        assert!(day < 20);
    }
    let mut who = Who::new();
    let mut of = Of(&mut rig.storage, log_id(AUTHORITY));
    view::who(&mut of, &Layout::SMALL, &mut who).unwrap();
    let all: Vec<_> = (0..ENTRIES).filter_map(|i| who.get(i)).collect();
    // 16 readers a day: the pages hold ten days of them.
    assert_eq!(all.len(), ENTRIES);
    const { assert!(ENTRIES >= 160) };
    assert!(all.iter().all(|r| r.day >= 9 || r.label == "the forwarder"));
    assert_eq!(texts(&mut rig.storage, "names").len(), 100);

    let mut who = Who::new();
    for i in 0..1_000 {
        who.count("the forwarder", 3, 1, 50 + i, i % 4 == 0);
    }
    let all: Vec<_> = (0..ENTRIES).filter_map(|i| who.get(i)).collect();
    assert_eq!(all.len(), 1);
    assert_eq!((all[0].bound, all[0].refused, all[0].first), (750, 250, 50));
}
