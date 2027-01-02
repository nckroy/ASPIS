// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node that gets another authority again and again, as a restored one does:
//! how much of the volume its logs take together, and when each of them goes.

mod common;

use aspis_log::Level;
use aspis_log_service::{Failed, Status, form::Layout, form::STRETCH_DAYS, limits};
use common::*;

/// A volume of so many MiB.
fn volume(mib: u64) -> Plain {
    Plain {
        volume: mib << 20,
        room: 2_000_000,
        ..Plain::new()
    }
}

/// A node with a time service, which says the date at each start.
struct Node {
    rig: Rig<Plain>,
    /// The seconds since the first day that the count doesn't have.
    before: i64,
}

impl Node {
    fn new(storage: Plain, days: u32) -> Node {
        let mut rig = Rig::with_days(&["names", "time"], storage, Some(days));
        rig.node.server("time").gives_date = true;
        let mut node = Node { rig, before: 0 };
        node.date();
        node
    }

    fn now(&self) -> i64 {
        self.before + (self.rig.node.now / 1_000) as i64
    }

    fn date(&mut self) {
        let now = TODAY + self.now();
        self.rig.node.date("time", now);
    }

    /// The node is off until this day, and then it starts again.
    fn starts_on(&mut self, day: i64) {
        self.rig.reboot();
        self.before = day * 86_400;
        self.date();
        self.rig.run(40_000);
    }

    /// The node starts on this day with another authority.
    fn restored_on(&mut self, day: i64, authority: u8) {
        let before = self.rig.storage.authorities[0];
        self.rig.storage.authorities = [Some(uuid(authority)), before];
        self.starts_on(day);
        assert_eq!(self.rig.service.status(), Status::Running);
        let id = self.rig.service.object().unwrap().0;
        assert_eq!(id, log_id(uuid(authority)));
        self.within_its_part();
    }

    fn say(&mut self, text: &str) {
        self.rig.node.say("names", Level::INFO, text);
        self.rig.run(20_000);
    }

    /// The date has stood for a day, so that what is old goes.
    fn sweeps(&mut self) {
        self.rig.stands();
        for _ in 0..3 {
            self.rig.run(400_000);
            self.rig.node.now += 3_600_000;
        }
    }

    /// What all logs have set aside together.
    fn aside(&self) -> u64 {
        let logs = self.rig.storage.durable.values();
        logs.map(|o| limits::set_aside(o.len() as u32)).sum()
    }

    fn within_its_part(&self) {
        let most = self.rig.storage.volume / limits::PART_OF_VOLUME;
        assert!(self.aside() <= most, "{} of {most}", self.aside());
    }

    /// Whose logs are there, and each is either open or named by the open one.
    fn logs(&mut self) -> Vec<u8> {
        let open = self.rig.service.object().unwrap().0;
        let newest = self.rig.storage.authorities[0].unwrap();
        let formers = names(&mut self.rig.storage, newest).formers;
        let named: Vec<_> = formers.iter().flatten().map(|f| f.authority).collect();
        let there = (1..100).filter(|n| {
            let id = log_id(uuid(*n));
            let there = self.rig.storage.durable.contains_key(&id);
            assert!(!there || id == open || named.contains(&uuid(*n)), "{n}");
            there
        });
        there.collect()
    }
}

/// Three restores, 20 days apart. Each log goes when its last line is as old
/// as the realm's days, and not later because another one came after it.
#[test]
fn every_earlier_log_goes_when_its_time_is_over() {
    let mut node = Node::new(volume(4_096), 30);
    node.say("alice was refused");
    node.restored_on(20, 2);
    node.say("bob was refused");
    assert_eq!(node.logs(), [1, 2]);
    node.starts_on(25);
    node.restored_on(40, 3);
    assert_eq!(node.logs(), [1, 2, 3]);
    node.restored_on(45, 4);
    assert_eq!(node.logs(), [1, 2, 3, 4]);
    // The first one ended on day 20, and the second on day 40.
    for (day, left) in [
        (47, &[1, 2, 3, 4][..]),
        (52, &[2, 3, 4]),
        (67, &[2, 3, 4]),
        (73, &[3, 4]),
        (78, &[4]),
    ] {
        node.starts_on(day);
        node.sweeps();
        assert_eq!(node.logs(), left, "day {day}");
        node.within_its_part();
    }
}

/// The day before its time, a log is still there, whole.
#[test]
fn an_earlier_log_stays_for_its_time() {
    let mut node = Node::new(volume(16_384), 365);
    node.say("alice was refused");
    node.restored_on(20, 2);
    node.restored_on(30, 3);
    for (day, there) in [(200, true), (380, true), (390, false)] {
        node.starts_on(day);
        node.sweeps();
        assert_eq!(node.logs().contains(&1), there, "day {day}");
        if there {
            let kept = all(&mut node.rig.storage, AUTHORITY);
            assert!(kept.iter().any(|k| k.text == "alice was refused"));
        }
    }
}

/// On 1 GiB a log for 365 days takes all of its part. The next one begins
/// with the whole part, and so never with two logs on half of the volume.
#[test]
fn all_logs_together_take_a_quarter() {
    for (mib, days) in [(1_024, 365), (1_024, 30), (512, 3_650), (64, 30), (16, 30)] {
        let mut node = Node::new(volume(mib), days);
        node.say("one");
        for n in 0..8 {
            node.rig.storage.authorities[1] = None;
            let before = node.rig.storage.authorities[0];
            node.rig.storage.authorities = [Some(uuid(n + 2)), before];
            node.starts_on(i64::from(n) + 1);
            node.say("another");
            assert!(node.logs().len() <= 5);
            if mib >= 32 {
                node.within_its_part();
            } else {
                // One stretch is more than a quarter. Then only one log stays.
                assert_eq!(node.logs(), [n + 2]);
            }
        }
    }
}

/// More than four earlier logs there never are: the oldest goes.
#[test]
fn four_earlier_logs_at_most() {
    let mut node = Node::new(volume(16_384), 30);
    for n in 2..9 {
        node.restored_on(i64::from(n), n);
    }
    assert_eq!(node.logs(), [4, 5, 6, 7, 8]);
}

/// An earlier log goes before its time rather than that this one uses its own
/// stretches again, whose lines are newer. Not sooner.
#[test]
fn an_earlier_log_makes_room_when_it_has_to() {
    let mut node = Node::new(volume(1_024), 60);
    node.say("the first log");
    node.restored_on(1, 2);
    node.rig.keep_for(365);
    node.rig.run(60_000);
    let has = |node: &Node| node.rig.service.object().unwrap().1;
    // The first one has 7 stretches, 154 MiB. So there is room for 2 here.
    let stretches = has(&node).stretches();
    assert!((2..4).contains(&stretches), "{stretches}");
    let full = Layout::LARGE.fitting(1 << 30, 0, 365);
    for day in 0..60u32 {
        let now = u64::from(day) * DAY + 3_600_000;
        node.rig.node.now = node.rig.node.now.max(now);
        let text = format!("day {day}.");
        node.say(&text);
        node.rig.run(60_000);
        node.within_its_part();
        let used = day / STRETCH_DAYS < stretches;
        assert_eq!(node.logs().contains(&1), used, "day {day}");
        let want = if used { stretches } else { full.stretches() };
        assert_eq!(has(&node).stretches(), want, "day {day}");
        // All days are there, and each in the day's half.
        let kept = all(&mut node.rig.storage, SECOND);
        for of in 0..=day {
            let text = format!("day {of}.");
            assert!(kept.iter().any(|k| k.text == text), "{of} on {day}");
        }
    }
}

/// The disk is full, so that the log gets no longer although its part has
/// room. The earlier log goes when this one's stretches are used up.
#[test]
fn an_earlier_log_makes_room_on_a_full_disk() {
    let mut node = Node::new(volume(2_048), 30);
    node.say("the first log");
    node.restored_on(1, 2);
    let used = node.rig.storage.live.values().map(Vec::len).sum::<usize>();
    node.rig.storage.room = used as u32;
    node.rig.keep_for(60);
    for day in 0..45 {
        node.rig.node.now = node.rig.node.now.max(day * DAY + 3_600_000);
        node.say(&format!("day {day}."));
        node.rig.run(700_000);
        assert_eq!(node.logs().contains(&1), day < 40, "day {day}");
    }
    assert_eq!(node.rig.service.object().unwrap().1.stretches(), 7);
    let kept = all(&mut node.rig.storage, SECOND);
    assert!(kept.iter().any(|k| k.text == "day 0."));
}

/// The storage fails while an earlier log has to go. Then that waits, and no
/// stretch is used again for it.
#[test]
fn an_earlier_log_goes_although_the_storage_fails_at_first() {
    let mut node = Node::new(volume(1_024), 60);
    node.say("the first log");
    node.restored_on(1, 2);
    node.rig.keep_for(365);
    node.rig.run(60_000);
    let stretches = node.rig.service.object().unwrap().1.stretches();
    assert_eq!(node.logs(), [1, 2]);
    for n in 0..stretches {
        let day = u64::from(n * STRETCH_DAYS);
        node.rig.node.now = node.rig.node.now.max(day * DAY + 3_600_000);
        node.say(&format!("stretch {n}."));
    }
    node.rig.node.now = u64::from(stretches * STRETCH_DAYS) * DAY + 3_600_000;
    node.rig.storage.fail = vec![Failed::NoAnswer; 5];
    node.say("the next.");
    node.rig.run(200_000);
    assert!(node.rig.storage.fail.is_empty());
    assert_eq!(node.logs(), [2]);
    let kept = all(&mut node.rig.storage, SECOND);
    for n in 0..stretches {
        let text = format!("stretch {n}.");
        assert!(kept.iter().any(|k| k.text == text), "{text}");
    }
    assert!(kept.iter().any(|k| k.text == "the next."));
}

/// An earlier log goes at once, for want of room, and that commit fails. It
/// isn't forgotten before it is gone for good.
#[test]
fn a_log_that_has_to_go_at_once_is_not_forgotten() {
    for fails in 0..6 {
        let mut node = Node::new(volume(1_024), 365);
        node.say("the first log");
        node.rig.storage.authorities = [Some(SECOND), Some(AUTHORITY)];
        node.rig.storage.fail = vec![Failed::NoAnswer; fails];
        node.starts_on(1);
        node.rig.run(100_000);
        assert!(node.rig.storage.fail.is_empty());
        // What wasn't committed is lost, such as a log that was only deleted.
        node.rig.storage.crash();
        node.starts_on(2);
        assert_eq!(node.logs(), [2], "{fails}");
        node.within_its_part();
    }
}

/// The log before can't be read, or is no log. The new one is made all the
/// same, and the one before goes in its time.
#[test]
fn a_damaged_log_before_stops_nobody() {
    for damage in 0..4 {
        let mut node = Node::new(volume(4_096), 30);
        node.say("one");
        node.restored_on(5, 2);
        for page in 0..3 {
            let octets = node.rig.storage.page(SECOND, page);
            match damage {
                0 => octets.fill(0),
                1 => octets.fill(0xa5),
                2 => octets[1_465] ^= 1,
                _ => {}
            }
        }
        if damage == 3 {
            node.rig.storage.live.insert(log_id(SECOND), vec![None; 2]);
        }
        node.rig.storage.durable = node.rig.storage.live.clone();
        node.restored_on(10, 3);
        node.starts_on(45);
        node.sweeps();
        let newest = log_id(uuid(3));
        let there = &node.rig.storage.durable;
        assert!(there.contains_key(&newest), "{damage}");
        assert!(!there.contains_key(&log_id(SECOND)), "{damage}");
    }
}

/// An object that is shorter than its first page says costs the stretches
/// that aren't there, and not the whole log.
#[test]
fn an_object_that_is_too_short_keeps_what_it_has() {
    for lost in [1, 440, 441, 1_320, 1_321] {
        let mut rig = Rig::with_days(&["names"], Plain::new(), Some(30));
        for n in 0..4 {
            rig.node.now = rig.node.now.max(n * 10 * DAY + 3_600_000);
            rig.node.say("names", Level::INFO, &format!("stretch {n}."));
            rig.run(60_000);
        }
        let whole = rig.service.object().unwrap().1;
        assert_eq!(whole.stretches(), 4);
        let object = rig.storage.live.get_mut(&log_id(AUTHORITY)).unwrap();
        object.truncate(object.len() - lost);
        rig.storage.durable = rig.storage.live.clone();
        rig.reboot();
        rig.opens();
        let left = 4 - lost.div_ceil(440) as u32;
        let made = rig.node.said.iter().any(|s| s.contains("damaged: true"));
        assert_eq!(made, left == 0, "{lost}: {:?}", rig.node.said);
        rig.node.say("names", Level::INFO, "after");
        rig.run(60_000);
        // It is as long again as the days want, and a reader can read it.
        assert_eq!(rig.service.object().unwrap().1, whole, "{lost}");
        assert_eq!(rig.service.status(), Status::Degraded);
        let there = texts(&mut rig.storage, "names");
        assert_eq!(there.last().unwrap(), "after");
        // The newest lines are in the ring of them all.
        if left > 0 {
            for n in 0..left {
                let text = format!("stretch {n}.");
                assert!(there.contains(&text), "{lost}: {there:?}");
            }
        }
        rig.reboot();
        rig.run(20_000);
        assert_eq!(rig.service.status(), Status::Running, "{lost}");
        assert_eq!(texts(&mut rig.storage, "names"), there, "{lost}");
    }
}
