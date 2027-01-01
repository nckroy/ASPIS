// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Boots, dates, and the 30 days.

mod common;

use aspis_log::Level;
use aspis_log_service::{
    boots::{Anchor, BOOTS, Boot, Boots, Bound},
    form::{BOOTS_PAGE, Layout, PAGE},
};
use common::*;

fn boot(number: u32, date: Option<i64>) -> Boot {
    Boot {
        number,
        start: 1_000,
        last: 61_000,
        frequency: FREQUENCY,
        ran_before: u64::from(number) * 60_000,
        anchor: date.map(|seconds| Anchor { at: 1_000, seconds }),
    }
}

#[test]
fn the_newest_possible_date() {
    let mut boots = Boots::new();
    for (number, date) in [
        (1, Some(100)),
        (2, None),
        (3, None),
        (4, Some(500)),
        (5, None),
    ] {
        boots.push(boot(number, date));
    }
    // By its own anchor.
    assert_eq!(boots.newest_date(1, 3_500), Some(102));
    assert_eq!(boots.newest_date(1, 0), Some(99));
    // By the start of the next boot that has one.
    assert_eq!(boots.newest_date(2, 50_000), Some(500));
    assert_eq!(boots.newest_date(3, u64::MAX), Some(500));
    // Nobody knows.
    assert_eq!(boots.newest_date(5, 1_000), None);
    assert!(!boots.expired(5, 1_000, i64::MAX, 30));
    for days in [7, 30, 365, 3_650] {
        let day = 500 + i64::from(days) * 86_400;
        assert!(!boots.expired(2, 1_000, day, days));
        assert!(boots.expired(2, 1_000, day + 1, days));
    }
}

/// A boot that leaves the table leaves a bound, which only rises.
#[test]
fn the_bound_only_rises() {
    let mut boots = Boots::new();
    for number in 1..=300 {
        // Every seventh boot knows the date, a tenth of them a wrong one.
        let date = i64::from(number) * 1_000;
        let date = (number % 7 == 0).then_some(if number % 70 == 0 { 5 } else { date });
        let before = boots.bound;
        boots.push(boot(number, date));
        assert!(boots.bound.below >= before.below);
        assert!(boots.bound.before >= before.before, "{number}");
        assert_eq!(boots.iter().count(), BOOTS.min(number as usize));
    }
    assert_eq!(boots.bound.below, 300 - BOOTS as u32 + 1);
    // Every one that left has a date that is no earlier than its own.
    for number in 1..boots.bound.below {
        let newest = boots.newest_date(number, 61_000).unwrap();
        assert!(newest >= i64::from(number) * 1_000, "{number}: {newest}");
    }
}

#[test]
fn the_table_reads_back() {
    let mut boots = Boots::new();
    for number in 1..=70 {
        boots.push(boot(number, (number % 3 == 0).then_some(TODAY)));
    }
    let mut page = [0; PAGE];
    boots.write(&mut page);
    let mut read = Boots::read(&page);
    assert_eq!(read.bound, Bound::default(), "it is on another page");
    read.bound = boots.bound;
    assert_eq!(read, boots);
    // Damage costs the entry that it hits.
    page[60 * 10 + 7] ^= 0x10;
    let read = Boots::read(&page);
    assert_eq!(read.iter().count(), BOOTS - 1);
    assert_eq!(read.get(17), None);
    assert_eq!(Boots::read(&[0; PAGE]).iter().count(), 0);
    assert_eq!(Boots::read(&[0xff; PAGE]).iter().count(), 0);
}

/// 100 boots of ten minutes each. In some of them the date gets known.
fn hundred(dated: impl Fn(u32) -> bool) -> Rig<Plain> {
    let mut rig = Rig::new(&["names", "time"], Plain::new());
    rig.node.server("time").gives_date = true;
    let mut today = TODAY;
    for number in 1..=100 {
        rig.node
            .say("names", Level::INFO, &format!("boot {number}"));
        rig.run(60_000);
        if dated(number) {
            rig.node.date("time", today + 60);
        }
        rig.run(540_000);
        today += 600;
        rig.reboot();
    }
    rig
}

fn boots_of(rig: &mut Rig<Plain>) -> usize {
    let texts = texts(&mut rig.storage, "names");
    texts.iter().filter(|t| t.starts_with("boot")).count()
}

#[test]
fn a_hundred_boots_and_then_31_days() {
    // Boots 1 to 9, 11 to 19 and so on have no date.
    let mut rig = hundred(|number| number % 10 == 0);
    assert_eq!(boots_of(&mut rig), 100);
    let end = TODAY + 100 * 600;
    // 29 days later, one of which the node ran, all of them are there.
    rig.node.say("names", Level::INFO, "now");
    rig.node.date("time", end + 28 * 86_400);
    rig.stands();
    rig.run(3_600_000);
    assert_eq!(boots_of(&mut rig), 100);
    // 31 days later none is.
    rig.reboot();
    rig.node.date("time", end + 31 * 86_400);
    rig.stands();
    rig.run(3_600_000);
    let kept = all(&mut rig.storage, AUTHORITY);
    let old: Vec<_> = kept.iter().filter(|k| k.boot <= 100).collect();
    assert!(old.is_empty(), "{old:?}");
    assert_eq!(texts(&mut rig.storage, "names"), ["now"]);
    // Nor are their octets.
    let (_, object) = rig.storage.durable.iter().next().unwrap();
    for (n, page) in object.iter().enumerate() {
        let small = Layout::SMALL;
        let n = n as u32;
        let lines = n < small.record(0) || n >= small.day(0, 0, None).first;
        let Some(page) = page.as_ref().filter(|_| lines) else {
            continue;
        };
        assert!(!page.windows(5).any(|w| w == b"boot "), "page {n}");
    }
}

#[test]
fn without_a_date_nothing_is_erased() {
    let mut rig = hundred(|_| false);
    // A server that isn't believed says that it is much later.
    for _ in 0..31 {
        rig.node.date("names", TODAY + 400 * 86_400);
        rig.run(1_000);
        rig.node.now += DAY;
    }
    rig.run(60_000);
    assert_eq!(boots_of(&mut rig), 100);
}

/// The date moves back or forth: only what is old by the new one goes.
#[test]
fn a_clock_that_goes_back_erases_nothing_early() {
    let mut rig = Rig::new(&["names", "time"], Plain::new());
    rig.node.server("time").gives_date = true;
    rig.node.date("time", TODAY + 10 * 86_400);
    rig.node.say("names", Level::INFO, "boot, ten days ahead");
    rig.run(20_000);
    rig.reboot();
    rig.node
        .say("names", Level::INFO, "boot, at the right date");
    rig.node.date("time", TODAY);
    rig.run(3_700_000);
    assert_eq!(boots_of(&mut rig), 2);
    rig.reboot();
    rig.node.date("time", TODAY + 31 * 86_400);
    rig.stands();
    rig.run(3_700_000);
    // The first one's date says that it is 22 days old.
    assert_eq!(texts(&mut rig.storage, "names"), ["boot, ten days ahead"]);
}

/// One long boot: each line goes when it is 30 days old, and no later than an
/// hour after.
#[test]
fn a_line_lives_for_thirty_days() {
    let mut rig = Rig::new(&["names", "time"], Plain::new());
    rig.node.server("time").gives_date = true;
    let start = rig.node.now;
    rig.node.date("time", TODAY);
    let day_of = |now: u64| (now - start) / DAY;
    let mut seen = 0;
    for hour in 0..40 * 24 {
        if hour % 24 == 0 {
            let text = format!("day {}", hour / 24);
            rig.node.say("names", Level::INFO, &text);
        }
        rig.run(60_000);
        rig.node.now += 3_600_000 - 60_000;
        if hour % 24 != 12 {
            continue;
        }
        let kept: Vec<_> = texts(&mut rig.storage, "names");
        let today = day_of(rig.node.now);
        let oldest = today.saturating_sub(29);
        let want: Vec<_> = (oldest..=today).map(|d| format!("day {d}")).collect();
        // In its 31st day a line is older than 30 days, by half a day.
        assert_eq!(kept, want, "day {today}");
        seen += 1;
    }
    assert_eq!(seen, 40);
}

/// What the program remembers over its own restart is damaged: one boot
/// becomes two, and nothing else happens.
#[test]
fn a_wrong_memory_only_makes_a_new_boot() {
    let mut rig = Rig::new(&["names"], Plain::new());
    rig.node.say("names", Level::INFO, "one");
    rig.run(20_000);
    rig.node.keep[5] ^= 1;
    rig.restart();
    rig.node.say("names", Level::INFO, "two");
    rig.run(20_000);
    let kept = all(&mut rig.storage, AUTHORITY);
    let boots: Vec<_> = kept.iter().map(|k| (k.boot, &k.text[..])).collect();
    // The ring is read anew, since its numbers are another boot's now.
    assert_eq!(boots, [(1, "one"), (2, "one"), (2, "two")]);
}

/// The boots' page is lost. The lines' numbers go on all the same.
#[test]
fn a_lost_table_makes_no_boot_twice() {
    let mut rig = Rig::new(&["names"], Plain::new());
    for i in 0..5 {
        rig.node.say("names", Level::INFO, &format!("boot {i}"));
        rig.run(20_000);
        rig.reboot();
    }
    rig.storage.page(AUTHORITY, BOOTS_PAGE).fill(0x77);
    rig.node.say("names", Level::INFO, "after");
    rig.run(20_000);
    let kept = all(&mut rig.storage, AUTHORITY);
    assert_eq!(kept.last().unwrap().boot, 6);
    assert_eq!(boots_of(&mut rig), 5);
}

/// The one server that is believed about the date says one that is a month
/// ahead, and says so again and again, whoever starts again meanwhile. What
/// the boots before left stays, for a day of running time.
#[test]
fn a_date_that_jumps_erases_nothing_for_a_day() {
    let there = |rig: &mut Rig<Plain>| {
        let texts = texts(&mut rig.storage, "names");
        texts.contains(&"evidence".to_owned())
    };
    let old = || {
        let mut rig = Rig::new(&["names", "time"], Plain::new());
        rig.node.server("time").gives_date = true;
        rig.node.date("time", TODAY);
        rig.node.say("names", Level::ERROR, "evidence");
        rig.run(3_700_000);
        rig.reboot();
        rig
    };
    // For two minutes only.
    let mut rig = old();
    rig.node.date("time", TODAY + 3_700);
    rig.run(20_000);
    rig.node.date("time", TODAY + 31 * 86_400);
    rig.run(120_000);
    rig.node.date("time", TODAY + 3_900);
    rig.run(DAY + 7_200_000);
    assert!(there(&mut rig));
    let said = rig.node.said.iter().filter(|s| s.contains("DateJumped"));
    assert_eq!(said.collect::<Vec<_>>(), ["DateJumped { days: 30 }"]);
    // It claims that its line is older than it is.
    let mut rig = old();
    rig.run(12 * 3_600_000);
    let mut written = line(6_000, Level::INFO, 1, "the date is sure");
    written.date = Some(aspis_log::Date {
        seconds: TODAY + 31 * 86_400,
        nanos: 0,
    });
    rig.node.server("time").write(&written);
    rig.run(14 * 3_600_000);
    assert!(there(&mut rig));
    // In each of many boots, and with the log service starting again.
    // A boot is known to have run until its last line.
    let an_hour = |rig: &mut Rig<Plain>, hour: i64| {
        rig.node.date("time", TODAY + 40 * 86_400 + hour * 3_600);
        rig.run(3_580_000);
        rig.node.say("names", Level::INFO, "still here");
        rig.run(20_000);
    };
    let mut rig = old();
    for hour in 0..22 {
        an_hour(&mut rig, hour);
        if hour % 2 == 0 {
            rig.reboot();
        } else {
            rig.restart();
        }
        assert!(there(&mut rig), "hour {hour}");
    }
    // Then it has stood for a day, as after a month in which the node was off.
    for hour in 22..27 {
        an_hour(&mut rig, hour);
        rig.reboot();
    }
    assert!(!there(&mut rig));
}

/// Jumps that are each small add up, and boots without a date don't hide one.
#[test]
fn the_date_is_held_against_every_boot_of_the_last_day() {
    let day = 86_400;
    let sure = |dates: &[Option<i64>], bound: Option<i64>| {
        let mut boots = Boots::new();
        for (i, date) in dates.iter().enumerate() {
            // Each runs for a minute.
            boots.push(boot(i as u32 + 1, *date));
        }
        boots.bound.before = bound;
        boots.sure_date(61_000).map(|d| d.is_ok())
    };
    let d = |days: i64| Some(TODAY + days * day);
    assert_eq!(sure(&[], None), None);
    assert_eq!(sure(&[d(0), None], None), None);
    assert_eq!(sure(&[None, d(0)], None), Some(true));
    assert_eq!(sure(&[d(0), d(6)], None), Some(true));
    assert_eq!(sure(&[d(0), d(8)], None), Some(false));
    assert_eq!(sure(&[d(0), None, None, d(8)], None), Some(false));
    assert_eq!(sure(&[d(0), d(6), d(12)], None), Some(false));
    // Back is no jump.
    assert_eq!(sure(&[d(50), d(0)], None), Some(true));
    // Those that left the table.
    assert_eq!(sure(&[None, d(8)], d(0)), Some(false));
    assert_eq!(sure(&[None, d(6)], d(0)), Some(true));
    // What the node ran meanwhile is no jump.
    let mut boots = Boots::new();
    let mut first = boot(1, d(0));
    first.last = 1_000 + 20 * DAY;
    boots.push(first);
    let mut second = boot(2, d(21));
    second.ran_before = first.ran_at(first.last);
    boots.push(second);
    assert_eq!(boots.sure_date(1_000), Some(Ok(TODAY + 21 * day)));
}
