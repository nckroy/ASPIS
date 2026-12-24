// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The log's object: whose it is, when there is no room, and when it is
//! damaged.

mod common;

use aspis_log::Level;
use aspis_log_service::{Failed, Status, form, form::Half, limits, view};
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
    rig.node.date("time", TODAY + 29 * 86_400);
    rig.run(3_600_000);
    assert_eq!(rig.storage.durable.len(), 2);
    rig.reboot();
    rig.node.date("time", TODAY + 31 * 86_400);
    rig.run(3_600_000);
    assert_eq!(rig.storage.durable.len(), 1);
    assert_eq!(names(&mut rig.storage, SECOND).former, None);
}

/// Without room for both objects, the old one goes at once.
#[test]
fn an_old_object_makes_room() {
    let mut storage = Plain::new();
    storage.room = 1_000;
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
    rig.storage.room = 775;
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

/// Any page is lost, one at a time. Whatever isn't on it is still there, and
/// the log goes on.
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
    let layout = form::Layout::SMALL;
    for page in written {
        for damage in 0..3 {
            let mut again = Rig::new(&["names", "noisy"], rig.storage.clone());
            let octets = again.storage.page(AUTHORITY, page);
            match damage {
                0 => octets.fill(0xa5),
                1 => octets[2_000..].fill(0),
                _ => octets[7] ^= 1,
            }
            again.storage.durable = again.storage.live.clone();
            again.node.keep = [1; 16];
            again.node.say("names", Level::INFO, "after");
            again.run(20_000);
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
                Half::ALL.iter().any(|h| {
                    let span = layout.span(writer, *h);
                    (span.first..span.first + span.count).contains(&page)
                })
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
    let span = form::Layout::LARGE.span(form::BIG, Half::Recent);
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
