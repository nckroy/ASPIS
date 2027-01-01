// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The log's object: whose it is, when there is no room, and when it is
//! damaged.

mod common;

use aspis_log::{
    Level,
    events::{Event, Next},
};
use aspis_log_service::{Failed, From, Status, form, form::Half, limits, view};
use common::*;

/// The node has its authority from the start on, or gets it later, or gets
/// another one.
#[test]
fn the_authoritys_three_cases() {
    let mut storage = Plain::new();
    storage.authorities = [None, None];
    let mut rig = Rig::new(&["names", "time"], storage);
    rig.node.server("time").gives_date = true;
    rig.node.say("names", Level::INFO, "one");
    rig.run(60_000);
    assert_eq!(rig.service.status(), Status::Waiting);
    assert_eq!(rig.node.said, ["WaitsForIdentity"]);
    assert!(rig.storage.live.is_empty());
    // It comes later. What the rings have is stored.
    rig.storage.authorities = [Some(AUTHORITY), None];
    rig.node.date("time", TODAY);
    rig.run(30_000);
    assert_eq!(rig.service.status(), Status::Running);
    assert_eq!(texts(&mut rig.storage, "names"), ["one"]);
    // Another one follows, and the log goes over to an object of its own.
    rig.storage.authorities = [Some(SECOND), Some(AUTHORITY)];
    rig.node.say("names", Level::INFO, "two");
    rig.run(90_000);
    rig.node.say("names", Level::INFO, "three");
    rig.run(20_000);
    let of = |rig: &mut Rig<Plain>, a| {
        let all = all(&mut rig.storage, a);
        let names = all.into_iter().filter(|k| k.writer == "names");
        names.map(|k| k.text).collect::<Vec<_>>()
    };
    assert_eq!(of(&mut rig, AUTHORITY), ["one", "two"]);
    assert_eq!(of(&mut rig, SECOND), ["one", "two", "three"]);
    // The old one stays, unread, for 30 days.
    rig.reboot();
    rig.node.date("time", TODAY + 28 * 86_400);
    rig.stands();
    rig.run(3_600_000);
    assert_eq!(rig.storage.durable.len(), 2);
    rig.reboot();
    rig.node.date("time", TODAY + 31 * 86_400);
    rig.stands();
    rig.run(3_600_000);
    assert_eq!(rig.storage.durable.len(), 1);
    assert_eq!(names(&mut rig.storage, SECOND).formers, [None; 4]);
}

/// Without room for both objects, the old one goes at once.
#[test]
fn an_old_object_makes_room() {
    let mut storage = Plain::new();
    // For one of four stretches, 2,183 pages, and little else.
    storage.room = 2_500;
    let mut rig = Rig::new(&["names"], storage);
    rig.run(20_000);
    rig.storage.authorities = [Some(SECOND), Some(AUTHORITY)];
    rig.node.say("names", Level::INFO, "two");
    rig.run(90_000);
    assert_eq!(rig.storage.durable.len(), 1);
    assert_eq!(rig.service.object().unwrap().0, log_id(SECOND));
    assert_eq!(rig.service.status(), Status::Running);
}

#[test]
fn a_full_disk_is_said_once_and_asked_again() {
    let mut storage = Plain::new();
    storage.room = 700;
    let mut rig = Rig::new(&["names"], storage);
    rig.node.say("names", Level::INFO, "one");
    rig.run(3_000_000);
    assert_eq!(rig.service.status(), Status::Degraded);
    assert_eq!(rig.node.said, ["NoRoom"]);
    rig.storage.room = 863;
    rig.run(limits::NO_ROOM_MS + 20_000);
    assert_eq!(rig.service.status(), Status::Running);
    assert_eq!(texts(&mut rig.storage, "names"), ["one"]);
}

/// The first page is damaged, or of a newer form: the log is made anew, and
/// the program goes on.
#[test]
fn an_object_that_doesnt_decode_is_made_anew() {
    for damage in 0..4 {
        let mut rig = Rig::new(&["names"], Plain::new());
        rig.node.say("names", Level::INFO, "one");
        rig.run(20_000);
        let page = rig.storage.page(AUTHORITY, form::FORM_PAGE);
        match damage {
            0 => page[9] ^= 0x40,
            1 => page.fill(0xff),
            2 => page[3000] = 1,
            // It was made, and then the node lost its power.
            _ => page.fill(0),
        }
        rig.restart();
        rig.node.say("names", Level::INFO, "two");
        rig.run(20_000);
        let want = if damage < 3 {
            Status::Degraded
        } else {
            Status::Running
        };
        assert_eq!(rig.service.status(), want);
        assert_eq!(texts(&mut rig.storage, "names"), ["one", "two"]);
        // Only for that run.
        rig.restart();
        rig.run(20_000);
        assert_eq!(rig.service.status(), Status::Running);
    }
}

/// Any page is lost, one at a time: it has other octets, or the storage can't
/// read it. Whatever isn't on it is still there, and the log goes on, with
/// commits, while old lines are looked for.
#[test]
fn damage_in_any_page_costs_that_page() {
    let mut rig = Rig::new(&["names", "noisy"], Plain::new());
    let mut said = 0;
    for i in 0..60 {
        rig.node.say("names", Level::INFO, &format!("line {i}"));
        for _ in 0..40 {
            said += 1;
            rig.node.say("noisy", Level::INFO, &format!("noise {said}"));
        }
        rig.run(60_000);
    }
    let whole = all(&mut rig.storage, AUTHORITY);
    let written: Vec<u32> = {
        let object = &rig.storage.durable[&log_id(AUTHORITY)];
        let pages = object.iter().enumerate();
        pages
            .filter(|(_, p)| p.is_some())
            .map(|(n, _)| n as u32)
            .collect()
    };
    assert!(written.len() > 14, "{written:?}");
    let layout = rig.service.object().unwrap().1;
    for page in written {
        for damage in 0..4 {
            let mut again = Rig::new(&["names", "noisy"], rig.storage.clone());
            let octets = again.storage.page(AUTHORITY, page);
            match damage {
                0 => octets.fill(0xa5),
                1 => octets[2_000..].fill(0),
                2 => octets[7] ^= 1,
                _ => {
                    again.storage.bad.insert(page);
                }
            }
            again.storage.durable = again.storage.live.clone();
            again.node.keep = [1; 16];
            // With a date, all pages are looked at.
            again.node.server("names").gives_date = true;
            again.node.date("names", TODAY);
            again.run(60_000);
            again.node.say("names", Level::INFO, "after");
            again.run(20_000);
            // It is durable.
            again.storage.crash();
            assert_eq!(texts(&mut again.storage, "names").last().unwrap(), "after");
            let kept = all(&mut again.storage, AUTHORITY);
            if page == form::FORM_PAGE {
                continue;
            }
            // Nothing is there that wasn't, and nothing twice.
            let old: Vec<_> = kept.iter().filter(|k| k.boot == 1).collect();
            let mut from = whole.iter();
            for k in &old {
                let same = |w: &&Kept| (w.sequence, &w.text) == (k.sequence, &k.text);
                assert!(from.any(|w| same(&w)), "page {page}, {damage}: {k:?}");
            }
            // At most what the page had is gone.
            let on_it = |writer: usize| {
                let mut halves = Half::ALL.iter();
                halves.any(|h| is_of(&layout, writer, *h, page))
            };
            let lost = whole.len() - old.len();
            if (0..form::WRITERS).any(on_it) {
                // The new line's page may take the place of one more.
                assert!(lost <= 2 * 75, "page {page}, {damage}: {lost}");
            } else {
                assert_eq!(lost, 0, "page {page}, {damage}");
            }
        }
    }
}

/// Finding the newest page looks at few pages, and at each twice at most if
/// they are damaged.
#[test]
fn the_newest_page_is_found_with_few_looks() {
    let mut storage = Plain::new();
    storage.volume = 1 << 30;
    let mut rig = Rig::new(&["names"], storage);
    rig.run(20_000);
    let id = log_id(AUTHORITY);
    let span = form::Layout::LARGE.recent(form::BIG);
    let mut buf = [0; form::PAGE];
    for newest in [1, 2, 127, 128, 129, 200, 255, 256, 1_000, 99_999] {
        let count = u64::from(span.count);
        let newest = newest + count - 1;
        for number in (newest + 1).saturating_sub(count).max(count)..=newest {
            let page = rig.storage.page(AUTHORITY, span.page(number));
            form::Head::new(number, 3).write(page, span.page(number));
        }
        let before = rig.storage.seen.reads;
        let ends = view::find(&mut Of(&mut rig.storage, id), &span, &mut buf).unwrap();
        assert_eq!(ends.newest, newest);
        assert_eq!(ends.oldest, (newest + 1).saturating_sub(count).max(count));
        assert!(rig.storage.seen.reads - before <= 9);
    }
    // Every page of it is damaged but one.
    for at in 0..span.count {
        rig.storage.page(AUTHORITY, span.first + at).fill(9);
    }
    let number = 5 * u64::from(span.count) + 77;
    let page = rig.storage.page(AUTHORITY, span.page(number));
    form::Head::new(number, 3).write(page, span.page(number));
    let before = rig.storage.seen.reads;
    let ends = view::find(&mut Of(&mut rig.storage, id), &span, &mut buf).unwrap();
    assert_eq!(ends.newest, number);
    assert!(rig.storage.seen.reads - before <= 2 * u64::from(span.count));
}

/// Writes that fail lose nothing, whichever call it is.
#[test]
fn writes_that_fail_are_made_again() {
    let mut rig = Rig::new(&["names"], Plain::new());
    rig.run(20_000);
    for i in 0..20 {
        rig.node.say("names", Level::INFO, &format!("line {i}"));
        rig.storage.fail_write = Some(Failed::Refused);
        rig.run(12_000);
        rig.storage.fail_write = None;
        rig.run(12_000);
    }
    let want: Vec<_> = (0..20).map(|i| format!("line {i}")).collect();
    assert_eq!(texts(&mut rig.storage, "names"), want);
}

/// Storage gives no page for some seconds after the start, before any page of
/// a writer is in memory. What is said meanwhile waits in the rings.
#[test]
fn nothing_is_lost_while_no_page_can_be_read() {
    for why in [Failed::Offline, Failed::NoAnswer, Failed::Refused] {
        let mut rig = Rig::new(&["names"], Plain::new());
        rig.node.say("names", Level::INFO, "first");
        rig.node.kernel(From::Kernel, Level::INFO, "kernel, first");
        rig.node.event(&Event::Boot { unsettled: 0 });
        rig.run(20_000);
        rig.reboot();
        rig.node
            .kernel(From::LastReport, Level::PANIC, "the kernel's report");
        rig.opens();
        rig.storage.fail_read = Some(why);
        for i in 0..10 {
            rig.node.say("names", Level::ERROR, &format!("line {i}"));
            rig.node
                .kernel(From::Kernel, Level::ERROR, &format!("kernel {i}"));
            if i == 5 {
                rig.node.event(&Event::Ended {
                    entry: "names",
                    run: 1,
                    next: Next::Again,
                    what: "exit 1",
                });
            }
            rig.run(500);
        }
        rig.storage.fail_read = None;
        rig.run(60_000);
        rig.storage.crash();
        let kept = all(&mut rig.storage, AUTHORITY);
        let of = |name: &str| {
            let of = kept.iter().filter(|k| k.writer == name && k.boot == 2);
            of.map(|k| k.text.clone()).collect::<Vec<_>>()
        };
        let want = |name: &str| (0..10).map(|i| format!("{name} {i}")).collect::<Vec<_>>();
        assert_eq!(of("names"), want("line"), "{why:?}");
        assert_eq!(of("kernel"), want("kernel"), "{why:?}");
        assert_eq!(of("root").len(), 1, "{why:?}");
        assert!(kept.iter().all(|k| k.lost == 0), "{why:?}: {kept:?}");
        // One record of the end, and the report once.
        let mut buf = [0; form::PAGE];
        let mut of = Of(&mut rig.storage, log_id(AUTHORITY));
        let mut ends = 0;
        for slot in 0..form::RECORDS {
            let record = view::record(&mut of, &form::Layout::SMALL, slot, &mut buf);
            let Some(record) = record.unwrap() else {
                continue;
            };
            ends += usize::from(record.name == "names");
            if record.boot == 2 && record.name.is_empty() {
                assert_eq!(record.report as usize, "the kernel's report".len());
            }
        }
        assert_eq!(ends, 1, "{why:?}");
    }
}

/// Storage has no answer for one old page, whenever it is asked. Commits
/// come all the same, and the other old pages are erased.
#[test]
fn a_page_that_never_comes_stops_no_commit() {
    for why in [Failed::NoAnswer, Failed::Offline, Failed::Unreadable] {
        let mut rig = Rig::new(&["names", "other", "time"], Plain::new());
        rig.node.server("time").gives_date = true;
        rig.node.date("time", TODAY);
        let long = "o".repeat(300);
        for i in 0..60 {
            let text = format!("old {i} {long}");
            rig.node.say("names", Level::INFO, &text);
            rig.run(10_000);
        }
        rig.reboot();
        rig.node.date("time", TODAY + 40 * 86_400);
        rig.opens();
        let span = form::Layout::SMALL.recent(form::BIG);
        rig.storage.bad.insert(span.first + 1);
        rig.storage.bad_why = Some(why);
        rig.stands();
        rig.storage.seen.commits.clear();
        for i in 0..60 {
            let text = format!("line {i}");
            rig.node.say("other", Level::ERROR, &text);
            rig.run(60_000);
        }
        rig.run(20_000);
        assert!(rig.storage.seen.commits.len() >= 60, "{why:?}");
        rig.storage.crash();
        rig.storage.bad.clear();
        assert_eq!(texts(&mut rig.storage, "other").len(), 60, "{why:?}");
        let old = texts(&mut rig.storage, "names").len();
        assert!((1..12).contains(&old), "{why:?}: {old} lines");
    }
}

/// The first page can't be read once, and then it can: the log stays.
#[test]
fn a_first_page_is_tried_twice() {
    for heals in [true, false] {
        let mut rig = Rig::new(&["names"], Plain::new());
        rig.node.say("names", Level::INFO, "one");
        rig.run(20_000);
        rig.reboot();
        rig.storage.bad.insert(form::FORM_PAGE);
        rig.run(5_000);
        assert_eq!(rig.service.status(), Status::Degraded);
        if heals {
            rig.storage.bad.clear();
        }
        rig.node.say("names", Level::INFO, "two");
        rig.run(40_000);
        let want: &[&str] = if heals { &["one", "two"] } else { &["two"] };
        assert_eq!(texts(&mut rig.storage, "names"), want);
        let made = rig.node.said.iter().any(|s| s.contains("damaged: true"));
        assert_eq!(made, !heals);
    }
}

/// A commit has no answer while old lines are erased, so it may still copy
/// pages. Until one succeeds, no page is written anew but those in memory.
#[test]
fn no_old_page_is_written_while_a_commit_may_be_under_way() {
    let mut rig = Rig::new(&["names", "time"], Plain::new());
    rig.node.server("time").gives_date = true;
    rig.node.date("time", TODAY);
    let long = "o".repeat(300);
    for i in 0..60 {
        rig.node
            .say("names", Level::INFO, &format!("old {i} {long}"));
        rig.run(10_000);
    }
    let layout = rig.service.object().unwrap().1;
    // The place of `names`, which says nothing more. So none of its pages is
    // in memory.
    let of = |page: u32, half| is_of(&layout, form::BIG, half, page);
    let lines = |page: &u32| Half::ALL.iter().any(|half| of(*page, *half));
    rig.reboot();
    rig.node.date("time", TODAY + 40 * 86_400);
    rig.stands();
    // The sweep begins with a commit that has no answer.
    rig.storage.fail = vec![Failed::NoAnswer; 4];
    let mut wrote = false;
    for _ in 0..200 {
        rig.storage.seen.pages.clear();
        let failed = rig.storage.fail.len();
        rig.round();
        let left = rig.storage.fail.len();
        // The first one that fails may have written some, and no other.
        if (1..4).contains(&failed) && left < failed {
            wrote |= rig.storage.seen.pages.iter().any(lines);
        }
        if left == 0 {
            break;
        }
    }
    assert!(rig.storage.fail.is_empty() && !wrote);
    // The next hour's sweep makes up for it.
    rig.run(4_000_000);
    let old = texts(&mut rig.storage, "names");
    assert!(old.is_empty(), "{old:?}");
}
