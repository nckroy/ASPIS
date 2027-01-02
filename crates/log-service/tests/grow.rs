// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A log that grows, and a stretch that is used again: over the object store
//! on a disk that loses its power at any write, over a storage that says no
//! at any call, and on a full disk beside the authorization service.

mod common;
mod realm;

use std::{cell::RefCell, rc::Rc};

use aspis_log::Level;
use aspis_log_service::{
    Failed, Room as HasRoom, Status, Storage,
    form::{Layout, Page},
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_store::{
    memory::MIN_FRAMES,
    testing::{Image, Loss, Room, objects::device},
};
use common::{
    disk::{Disk, formatted},
    *,
};

/// A disk with room for the log of a volume of 64 MiB, which is what the log
/// is told that it has.
const BLOCKS: u64 = 8_192;
const VOLUME: u64 = 64 << 20;

fn mounted(image: Image, room: &mut Room) -> Disk<'_> {
    let mut disk = Disk::mount(image, room);
    disk.volume = VOLUME;
    disk
}

/// The lines of one server that are there: once each, in order.
fn kept<S: Storage>(storage: &mut S) -> Vec<String> {
    let mut all = all(storage, AUTHORITY);
    all.retain(|k| k.writer == "names");
    let keys: Vec<_> = all.iter().map(|k| (k.boot, k.sequence)).collect();
    assert!(keys.is_sorted_by(|a, b| a < b), "{keys:?}");
    all.into_iter().map(|k| k.text).collect()
}

/// So many of a server's lines on a day, which are more than its ring and the
/// rate let through at once.
fn day<S: Told>(rig: &mut Rig<S>, day: u64, lines: u64) {
    rig.node.now = rig.node.now.max(day * DAY + 3_600_000);
    for n in 0..lines {
        let text = format!("day {day}, line {n}, of a length as lines have it.");
        rig.node.say("names", Level::INFO, &text);
    }
    rig.run(25_000);
}

fn stretches<S: Told>(rig: &Rig<S>) -> u32 {
    rig.service.object().unwrap().1.stretches()
}

/// The day that a line names.
fn day_of(text: &str) -> u64 {
    let text = text.strip_prefix("day ").unwrap();
    text.split(',').next().unwrap().parse().unwrap()
}

// ---- Losses of power ---------------------------------------------------------

/// Every line that a commit made durable, but for those of a day before
/// `from`, is there after a loss of power at each write to the disk from
/// `first` on. Then the node starts, and gets to `want` stretches.
#[allow(clippy::too_many_arguments)]
fn check_each_write(
    disk: &aspis_store::testing::SimDisk,
    done: &[(usize, Vec<String>)],
    first: usize,
    from: u64,
    now: u64,
    want: u32,
    days: u32,
    room: &mut Room,
) -> (usize, [usize; 4]) {
    let mut crashes = disk.crashes();
    let (mut points, mut seen) = (0, [0; 4]);
    loop {
        let point = crashes.point();
        for loss in [Loss::All, Loss::None, Loss::Random(point as u64)] {
            if point < first {
                break;
            }
            points += 1;
            let mut storage = mounted(crashes.image(loss), room);
            let before = done.iter().rev().find(|(events, _)| *events <= point);
            let there = kept(&mut storage);
            let must = before.map_or(&[][..], |(_, lines)| lines);
            for line in must.iter().filter(|l| day_of(l) >= from) {
                assert!(there.contains(line), "{point}: {line}");
            }
            let mut rig = Rig::with_days(&["names"], storage, Some(days));
            rig.opens();
            seen[stretches(&rig) as usize] += 1;
            rig.node.now += now;
            rig.node
                .say("names", Level::INFO, "day 99, after the crash");
            rig.run(40_000);
            assert_eq!(rig.service.status(), Status::Running, "{point}");
            assert_eq!(stretches(&rig), want, "{point}");
            let after = kept(&mut rig.storage);
            assert_eq!(after.last().unwrap(), "day 99, after the crash");
            for line in there.iter().filter(|l| day_of(l) >= from) {
                assert!(after.contains(line), "{point}: {line}");
            }
        }
        if !crashes.advance() {
            return (points, seen);
        }
    }
}

/// The log is told more days, and grows while a server logs. The node loses
/// its power at each write.
#[test]
fn a_crash_at_each_step_of_growing() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let image = formatted(&mut room, BLOCKS);
    let mut rig = Rig::with_days(&["names"], mounted(image, &mut room), Some(7));
    day(&mut rig, 0, 60);
    assert_eq!(stretches(&rig), 2);
    let size = rig.service.object().unwrap().1;
    let mut done = vec![(
        device(&mut rig.storage.store).events(),
        kept(&mut rig.storage),
    )];
    let first = done[0].0;
    rig.keep_for(3_650);
    for n in 0..40 {
        rig.node
            .say("names", Level::INFO, &format!("day 0, and later {n}"));
        let commits = rig.storage.seen.commits.len();
        rig.round();
        if rig.storage.seen.commits.len() > commits {
            let events = device(&mut rig.storage.store).events();
            done.push((events, kept(&mut rig.storage)));
        }
    }
    assert_eq!(stretches(&rig), 3);
    let room_now = rig.service.room();
    let want = HasRoom {
        days: Some(3_650),
        room: 20,
    };
    assert_eq!(room_now, Some(want));
    // Nothing of what was there has moved.
    let layout = rig.service.object().unwrap().1;
    for writer in 0..aspis_log_service::form::WRITERS {
        assert_eq!(layout.recent(writer), size.recent(writer));
        for place in 0..2 {
            assert_eq!(
                layout.day(writer, place, None),
                size.day(writer, place, None)
            );
        }
    }
    let disk = rig.storage.store.into_device();
    let (points, seen) = check_each_write(&disk, &done, first, 0, 0, 3, 3_650, &mut room);
    println!("{points} crashes, {seen:?} with so many stretches");
    assert!(points > 20 && seen[2] > 5 && seen[3] > 5, "{seen:?}");
}

/// A new stretch takes the place of the oldest one. The node loses its power
/// at each write. Only what that one had may be gone.
#[test]
fn a_crash_at_each_step_of_using_a_stretch_again() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let image = formatted(&mut room, BLOCKS);
    let mut rig = Rig::with_days(&["names"], mounted(image, &mut room), Some(365));
    for n in (0..30).step_by(2) {
        day(&mut rig, n, 50);
    }
    rig.run(20_000);
    let mut done = vec![(
        device(&mut rig.storage.store).events(),
        kept(&mut rig.storage),
    )];
    let first = done[0].0;
    assert!(done[0].1.iter().any(|l| day_of(l) == 0));
    rig.node.now = 30 * DAY + 3_600_000;
    for n in 0..120 {
        if n < 50 {
            let text = format!("day 30, line {n}, of a length as lines have it.");
            rig.node.say("names", Level::INFO, &text);
        }
        let commits = rig.storage.seen.commits.len();
        rig.round();
        if rig.storage.seen.commits.len() > commits {
            let events = device(&mut rig.storage.store).events();
            done.push((events, kept(&mut rig.storage)));
        }
    }
    let last = &done.last().unwrap().1;
    // Its last lines are in the ring of the newest ones.
    assert!(!last.iter().any(|l| l.starts_with("day 0, line 0,")));
    assert!(last.iter().any(|l| day_of(l) == 30));
    let disk = rig.storage.store.into_device();
    // The next boot goes on where the running time was, and gets past day 30.
    let now = 2 * DAY;
    let (points, _) = check_each_write(&disk, &done, first, 10, now, 3, 365, &mut room);
    println!("{points} crashes");
    assert!(points > 20);
}

/// A node with a log gets another authority twice, on a volume whose quarter
/// has room for two small logs. It loses its power at each write. Then each
/// log that is there is the open one's, or named by it, and all of them are
/// within the quarter.
#[test]
fn a_crash_at_each_step_of_another_authority() {
    let (second, third) = (SECOND, uuid(3));
    let blocks = 2 * BLOCKS;
    for days in [7, 365] {
        let mut room = Room::new(blocks, MIN_FRAMES);
        let image = formatted(&mut room, blocks);
        let mut rig = Rig::with_days(&["names"], mounted(image, &mut room), Some(days));
        day(&mut rig, 0, 10);
        rig.storage.authorities = [Some(second), Some(AUTHORITY)];
        rig.reboot();
        rig.run(30_000);
        let first = device(&mut rig.storage.store).events();
        rig.storage.authorities = [Some(third), Some(second)];
        rig.reboot();
        rig.run(60_000);
        let disk = rig.storage.store.into_device();
        let mut crashes = disk.crashes();
        let mut points = 0;
        loop {
            let point = crashes.point();
            for loss in [Loss::All, Loss::None, Loss::Random(point as u64)] {
                if point < first {
                    break;
                }
                points += 1;
                let mut storage = mounted(crashes.image(loss), &mut room);
                storage.authorities = [Some(third), Some(second)];
                let mut rig = Rig::with_days(&["names"], storage, Some(days));
                rig.node.say("names", Level::INFO, "after");
                rig.run(40_000);
                assert_eq!(rig.service.status(), Status::Running, "{point}");
                let open = rig.service.object().unwrap().0;
                assert_eq!(open, log_id(third));
                let kept = all(&mut rig.storage, third);
                assert_eq!(kept.last().unwrap().text, "after");
                let formers = names(&mut rig.storage, third).formers;
                let named: Vec<_> = formers.iter().flatten().map(|f| f.authority).collect();
                let mut aside = 0;
                for authority in [AUTHORITY, second, third] {
                    let pages = rig.storage.open(log_id(authority)).unwrap();
                    let is_known = authority == third || named.contains(&authority);
                    assert!(pages.is_none() || is_known, "{point}: {authority:?}");
                    aside += pages.map_or(0, aspis_log_service::limits::set_aside);
                }
                assert!(aside <= VOLUME / 4, "{point}: {aside}");
            }
            if !crashes.advance() {
                break;
            }
        }
        println!("{points} crashes, {days} days");
        assert!(points > 20);
    }
}

// ---- A storage that says no ----------------------------------------------------

/// Which of the calls that change something fails, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum No {
    /// It wasn't done.
    Not(Failed),
    /// It was done, and nobody said so.
    Silent,
    /// The storage server ended, with all that wasn't committed, and its next
    /// run takes the calls that follow. The log service goes on.
    Ended,
}

/// A storage whose `n`th change from now on fails.
struct Stubborn {
    plain: Plain,
    fails: Option<(usize, No)>,
    /// What failed.
    failed: Option<&'static str>,
}

impl Stubborn {
    fn call(
        &mut self,
        what: &'static str,
        act: impl FnOnce(&mut Plain) -> Result<(), Failed>,
    ) -> Result<(), Failed> {
        match &mut self.fails {
            Some((0, no)) => {
                let no = *no;
                (self.fails, self.failed) = (None, Some(what));
                match no {
                    No::Not(why) => Err(why),
                    No::Silent => act(&mut self.plain).and(Err(Failed::NoAnswer)),
                    No::Ended => {
                        self.plain.crash();
                        Err(Failed::NoAnswer)
                    }
                }
            }
            left => {
                if let Some((left, _)) = left {
                    *left -= 1;
                }
                act(&mut self.plain)
            }
        }
    }
}

impl Told for Stubborn {
    fn tell(&mut self, now: u64) {
        self.plain.tell(now);
    }
}

impl Storage for Stubborn {
    fn authorities(&mut self) -> Result<[Option<Uuid>; 2], Failed> {
        self.plain.authorities()
    }
    fn volume(&mut self) -> Result<u64, Failed> {
        self.plain.volume()
    }
    fn open(&mut self, object: ObjectId) -> Result<Option<u32>, Failed> {
        self.plain.open(object)
    }
    fn create(&mut self, object: ObjectId, pages: u32) -> Result<(), Failed> {
        self.plain.create(object, pages)
    }
    fn resize(&mut self, object: ObjectId, pages: u32) -> Result<(), Failed> {
        self.call("resize", |plain| plain.resize(object, pages))
    }
    fn delete(&mut self, object: ObjectId) -> Result<(), Failed> {
        self.plain.delete(object)
    }
    fn gone(&mut self, object: ObjectId, ms: u32) -> Result<(), Failed> {
        self.call("gone", |plain| plain.gone(object, ms))
    }
    fn read(&mut self, object: ObjectId, page: u32, into: &mut Page) -> Result<(), Failed> {
        self.plain.read(object, page, into)
    }
    fn write(&mut self, object: ObjectId, page: u32, from: &Page) -> Result<(), Failed> {
        self.call("write", |plain| plain.write(object, page, from))
    }
    fn commit(&mut self, objects: &[ObjectId], ms: u32) -> Result<(), Failed> {
        self.call("commit", |plain| plain.commit(objects, ms))
    }
}

/// The days before, and what must come of it, with each change failing once
/// in each way. Every time the power goes at the end, or doesn't.
fn says_no_at_each_step(
    before: impl Fn(&mut Rig<Stubborn>),
    after: impl Fn(&mut Rig<Stubborn>),
    check: impl Fn(&[String], &str),
) -> Vec<&'static str> {
    let ways = [
        No::Not(Failed::NoRoom),
        No::Not(Failed::Refused),
        No::Not(Failed::Offline),
        No::Not(Failed::NoAnswer),
        No::Silent,
        No::Ended,
    ];
    let mut met = Vec::new();
    for no in ways {
        for n in 0..200 {
            assert!(n < 199, "it has no end");
            let plain = Plain {
                volume: VOLUME,
                ..Plain::new()
            };
            let storage = Stubborn {
                plain,
                fails: None,
                failed: None,
            };
            let mut rig = Rig::with_days(&["names"], storage, Some(7));
            before(&mut rig);
            rig.storage.fails = Some((n, no));
            after(&mut rig);
            let what = format!("{no:?} at {n}: {:?}", rig.storage.failed);
            check(&kept(&mut rig.storage), &what);
            // Later all of it is done.
            rig.run(1_300_000);
            assert_eq!(stretches(&rig), 3, "{what}");
            assert_eq!(rig.service.status(), Status::Running, "{what}");
            let length = rig.storage.plain.live[&log_id(AUTHORITY)].len();
            assert_eq!(length, Layout::SMALL.with(3).pages() as usize, "{what}");
            if n % 2 == 0 {
                rig.storage.plain.crash();
                rig.reboot();
                rig.run(40_000);
                let made = rig.node.said.iter().any(|s| s.starts_with("Made"));
                assert!(!made, "{what}: {:?}", rig.node.said);
            }
            let lines = kept(&mut rig.storage);
            check(&lines, &what);
            let Some(failed) = rig.storage.failed else {
                break;
            };
            met.push(failed);
        }
    }
    met
}

#[test]
fn a_storage_that_says_no_at_each_step_of_growing() {
    let met = says_no_at_each_step(
        |rig| {
            day(rig, 0, 40);
            assert_eq!(stretches(rig), 2);
        },
        |rig| {
            rig.keep_for(365);
            day(rig, 1, 20);
        },
        |lines, what| {
            for (day, count) in [(0, 40), (1, 20)] {
                let there = lines.iter().filter(|l| day_of(l) == day).count();
                // The second day's may still wait.
                assert!(
                    there == count || day == 1 && there < count,
                    "{what}: {there}"
                );
            }
        },
    );
    for what in ["resize", "write", "commit"] {
        assert!(met.iter().filter(|m| **m == what).count() >= 3, "{met:?}");
    }
}

#[test]
fn a_storage_that_says_no_at_each_step_of_using_a_stretch_again() {
    let met = says_no_at_each_step(
        |rig| {
            rig.keep_for(365);
            for n in (0..30).step_by(3) {
                day(rig, n, 40);
            }
            assert_eq!(stretches(rig), 3);
        },
        |rig| day(rig, 30, 40),
        |lines, what| {
            for day in (12..30).step_by(3) {
                let there = lines.iter().filter(|l| day_of(l) == day).count();
                assert_eq!(there, 40, "{what}: day {day}");
            }
            let first = |day: u64| {
                let start = format!("day {day}, line 0,");
                lines.iter().any(|l| l.starts_with(&start))
            };
            assert!(
                !first(0) || !first(30),
                "{what}: two stretches in one place"
            );
        },
    );
    for what in ["write", "commit"] {
        assert!(met.iter().filter(|m| **m == what).count() >= 5, "{met:?}");
    }
}

// ---- A full disk -----------------------------------------------------------------

/// The same store for the log service and for the authorization service.
#[derive(Clone)]
struct Both<'m>(Rc<RefCell<Disk<'m>>>);

impl Told for Both<'_> {
    fn tell(&mut self, now: u64) {
        self.0.borrow_mut().tell(now);
    }
}

impl Storage for Both<'_> {
    fn authorities(&mut self) -> Result<[Option<Uuid>; 2], Failed> {
        self.0.borrow_mut().authorities()
    }
    fn volume(&mut self) -> Result<u64, Failed> {
        self.0.borrow_mut().volume()
    }
    fn open(&mut self, object: ObjectId) -> Result<Option<u32>, Failed> {
        self.0.borrow_mut().open(object)
    }
    fn create(&mut self, object: ObjectId, pages: u32) -> Result<(), Failed> {
        self.0.borrow_mut().create(object, pages)
    }
    fn resize(&mut self, object: ObjectId, pages: u32) -> Result<(), Failed> {
        self.0.borrow_mut().resize(object, pages)
    }
    fn delete(&mut self, object: ObjectId) -> Result<(), Failed> {
        self.0.borrow_mut().delete(object)
    }
    fn gone(&mut self, object: ObjectId, ms: u32) -> Result<(), Failed> {
        self.0.borrow_mut().gone(object, ms)
    }
    fn read(&mut self, object: ObjectId, page: u32, into: &mut Page) -> Result<(), Failed> {
        self.0.borrow_mut().read(object, page, into)
    }
    fn write(&mut self, object: ObjectId, page: u32, from: &Page) -> Result<(), Failed> {
        self.0.borrow_mut().write(object, page, from)
    }
    fn commit(&mut self, objects: &[ObjectId], ms: u32) -> Result<(), Failed> {
        self.0.borrow_mut().commit(objects, ms)
    }
}

/// Somebody takes all that is left, to the last page.
fn fill(disk: &Rc<RefCell<Disk<'_>>>, first: u8) {
    let mut disk = disk.borrow_mut();
    for n in 0..8 {
        let left = disk.store.info().available as u32;
        if left == 0 {
            return;
        }
        let id = log_id(uuid(first + n));
        disk.create(id, left).unwrap();
        disk.commit(&[id], 1_000).unwrap();
    }
    panic!("it never gets full");
}

/// The disk is full, either before the log could grow or after it took all of
/// its quarter. The administrators set fewer days all the same, in the real
/// authorization service over the same store, and add a person.
#[test]
fn a_full_disk_takes_fewer_days_and_another_person() {
    for grows_first in [false, true] {
        let blocks = 16_384;
        let mut room = Room::new(blocks, MIN_FRAMES);
        let image = formatted(&mut room, blocks);
        let disk = Rc::new(RefCell::new(mounted(image, &mut room)));
        let mut realm = realm::founded(disk.clone());
        let mut rig = Rig::with_days(&["names"], Both(disk.clone()), Some(7));
        day(&mut rig, 0, 30);
        assert_eq!(stretches(&rig), 2);
        realm.keep_logs_for(30);
        if !grows_first {
            fill(&disk, 100);
        }
        let days = realm.keep_logs_for(3_650);
        assert_eq!(days, 3_650);
        rig.keep_for(days);
        day(&mut rig, 1, 30);
        let want = if grows_first { 3 } else { 2 };
        assert_eq!(stretches(&rig), want, "all of it or nothing");
        if grows_first {
            fill(&disk, 100);
        }
        // It says so once, and is no failure: all lines are kept.
        rig.run(2_000_000);
        let short = (want - 1) * 10;
        let said = format!("RoomFor {{ days: 3650, room: {short} }}");
        let rooms = rig.node.said.iter().filter(|s| s.starts_with("RoomFor"));
        assert_eq!(rooms.collect::<Vec<_>>(), [&said]);
        assert_eq!(rig.service.status(), Status::Running);
        let room = rig.service.room().unwrap().to_string();
        let answer = format!("kept for 3650 days; this node has room for {short}");
        assert_eq!(room, answer);
        assert_eq!(disk.borrow().store.info().available, 0);
        // Fewer days, and a person, without a free page.
        let days = realm.keep_logs_for(7);
        assert_eq!(days, 7);
        rig.keep_for(days);
        for n in 1..=20 {
            realm.add_person(n);
        }
        day(&mut rig, 2, 30);
        assert_eq!(rig.service.days(), Some(7));
        assert_eq!(rig.service.room().unwrap().to_string(), "kept for 7 days");
        assert_eq!(kept(&mut rig.storage).len(), 90);
        realm.starts_again();
        rig.reboot();
        rig.run(30_000);
        assert_eq!(kept(&mut rig.storage).len(), 90);
        assert_eq!(rig.service.days(), Some(7));
    }
}
