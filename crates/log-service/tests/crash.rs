// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The log service over the object store, on a simulated disk that loses its
//! power at any write, fills up, or fails.

mod common;

use std::collections::BTreeMap;

use aspis_log::{
    Level,
    events::{Event, Next},
};
use aspis_log_service::{
    Failed, Status, Storage,
    form::{Layout, PAGE, RECORDS},
    limits, view,
};
use aspis_store::memory::MIN_FRAMES;
use aspis_store::testing::{Image, Loss, Rng, Room, SimDisk, objects::device, runs};
use common::{
    disk::{BLOCKS, Disk, formatted},
    *,
};

/// A line of a server, as the model has it.
type Said = BTreeMap<(String, u32, u64), String>;

/// A run, with the writes to the disk that it made.
struct Run {
    disk: SimDisk,
    said: Said,
    /// How many of the disk's events there were when a commit was done, and
    /// the lines that were durable then.
    done: Vec<(usize, Vec<Kept>)>,
}

/// Two servers log for some commits, on this image, whose lines are known.
fn run(seed: u64, image: Image, room: &mut Room, commits: usize, mut said: Said) -> Run {
    let mut rng = Rng::new(seed);
    let mut rig = Rig::new(&["names", "noisy"], Disk::mount(image, room));
    let mut done = Vec::new();
    let boot_of = |rig: &Rig<Disk<'_>>| rig.service.boots().newest().map(|b| b.number);
    // The lines whose boot isn't known yet.
    let mut early: Vec<(String, u64, String)> = Vec::new();
    let mut numbers = BTreeMap::new();
    for step in 0..100_000 {
        assert!(step < 90_000, "it makes no commits");
        for name in ["names", "noisy"] {
            let count = if name == "noisy" {
                rng.below(6)
            } else {
                u64::from(rng.one_in(9))
            };
            for _ in 0..count {
                let number = numbers.entry(name).or_insert(0);
                *number += 1;
                let text = format!("{name} {number} {}", "z".repeat(rng.below(200) as usize));
                let level = if rng.one_in(20) {
                    Level::WARNING
                } else {
                    Level::INFO
                };
                rig.node.say(name, level, &text);
                early.push((name.to_owned(), *number, text));
            }
        }
        if rng.one_in(60) {
            rig.service.bound("a reader", false, rig.node.now);
        }
        let before = rig.storage.seen.commits.len();
        rig.run(500);
        if let Some(boot) = boot_of(&rig) {
            for (name, number, text) in early.drain(..) {
                said.insert((name, boot, number), text);
            }
        }
        if rig.storage.seen.commits.len() > before {
            let kept = all(&mut rig.storage, AUTHORITY);
            done.push((device(&mut rig.storage.store).events(), kept));
        }
        if done.len() >= commits {
            break;
        }
    }
    Run {
        disk: rig.storage.store.into_device(),
        said,
        done,
    }
}

fn key(k: &Kept) -> (u32, u64, u64) {
    (k.boot, k.sequence, k.observed)
}

/// What is on the disk after a crash: every line that a commit made durable,
/// each as it was said, none twice, in order. Then the node starts, and goes
/// on.
fn check(run: &Run, image: Image, point: usize, room: &mut Room, goes_on: bool) {
    let mut storage = Disk::mount(image, room);
    let before = run.done.iter().rev().find(|(events, _)| *events <= point);
    let there = storage.open(log_id(AUTHORITY)).unwrap().is_some();
    let Some((_, before)) = before else {
        // The object may be there or not, but never half.
        if there {
            assert!(all(&mut storage, AUTHORITY).len() <= run.done[0].1.len());
        }
        return;
    };
    assert!(there, "{point}");
    let after = all(&mut storage, AUTHORITY);
    let mut found = after
        .iter()
        .map(|k| (&k.writer, key(k)))
        .collect::<Vec<_>>();
    for k in before {
        // It may have been repeated since, but never lost. Only a page that
        // the ring reused can be gone, and there are too few lines for that.
        assert!(found.contains(&(&k.writer, key(k))), "{point}: {k:?}");
    }
    let count = found.len();
    found.dedup();
    assert_eq!(found.len(), count, "{point}: a line is there twice");
    for pair in after.windows(2) {
        assert!(pair[0].writer != pair[1].writer || key(&pair[0]) < key(&pair[1]));
    }
    for k in &after {
        let said = &run.said.get(&(k.writer.clone(), k.boot, k.sequence));
        assert_eq!(said.map(|t| &t[..]), Some(&k.text[..]), "{point}");
    }
    if !goes_on {
        return;
    }
    let mut rig = Rig::new(&["names", "noisy"], storage);
    rig.node.say("names", Level::INFO, "after the crash");
    rig.run(15_000);
    assert_eq!(rig.service.status(), Status::Running, "{point}");
    let last = all(&mut rig.storage, AUTHORITY);
    assert_eq!(last.len(), count + 1, "{point}");
    let new = last.iter().find(|k| k.text == "after the crash").unwrap();
    let highest = after.iter().map(|k| k.boot).max().unwrap_or(0);
    assert!(new.boot > highest);
}

/// The threads that share the seeds.
const THREADS: usize = 4;

/// The crashes of every fourth seed from this one on.
fn crashes_from(first: u64) -> usize {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let new = formatted(&mut room, BLOCKS);
    let mut points = 0;
    for seed in (first..runs(60)).step_by(THREADS) {
        // A new disk first, and then one that has a log.
        let (mut image, mut said) = (new.clone(), Said::new());
        for (boot, commits) in [(0, 3), (1, 9)] {
            let run = run(seed * 10 + boot, image, &mut room, commits, said);
            let mut crashes = run.disk.crashes();
            loop {
                let point = crashes.point();
                points += 1;
                let loss = [Loss::All, Loss::None, Loss::Random(seed)][point % 3];
                let goes_on = point % 5 == 0;
                check(&run, crashes.image(loss), point, &mut room, goes_on);
                if !crashes.advance() {
                    break;
                }
            }
            image = run.disk.image().clone();
            said = run.said;
        }
    }
    points
}

/// The node loses its power at each write of the disk's.
#[test]
fn a_crash_at_each_write_loses_no_stored_line() {
    let points: usize = std::thread::scope(|s| {
        let threads: Vec<_> = (0..THREADS as u64)
            .map(|first| s.spawn(move || crashes_from(first)))
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    println!("{points} crashes");
    assert!(points > 100);
}

/// A node with a server that knows the date.
fn start(storage: Disk<'_>) -> Rig<Disk<'_>> {
    let mut rig = Rig::new(&["names", "time"], storage);
    rig.node.server("time").gives_date = true;
    rig
}

/// The node loses its power at each write while old lines and records are
/// erased. What is new stays, and in the end all that is old is gone.
#[test]
fn a_crash_while_old_lines_are_erased() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let new = formatted(&mut room, BLOCKS);
    for seed in 0..runs(4) {
        let old = run(seed, new.clone(), &mut room, 12, Said::new());
        // The old boot gets its date late.
        let mut rig = start(Disk::mount(old.disk.image().clone(), &mut room));
        rig.node.date("time", TODAY);
        for i in 0..8 {
            rig.node.event(&Event::Ended {
                entry: &format!("s{i}"),
                run: 1,
                next: Next::Again,
                what: "an old end",
            });
        }
        rig.run(60_000);
        let mut disk = rig.storage.store.into_device();
        disk.settle();
        let mut rig = start(Disk::mount(disk.image().clone(), &mut room));
        rig.node.date("time", TODAY + 31 * 86_400);
        rig.stands();
        rig.node.say("names", Level::INFO, "new");
        rig.run(20_000);
        let first = device(&mut rig.storage.store).events();
        rig.run(200_000);
        let disk = rig.storage.store.into_device();
        let mut crashes = disk.crashes();
        let mut points = 0;
        loop {
            let point = crashes.point();
            let loss = [Loss::All, Loss::None, Loss::Random(seed)][point % 3];
            let mut storage = Disk::mount(crashes.image(loss), &mut room);
            let kept = all(&mut storage, AUTHORITY);
            let is_there = kept.iter().any(|k| k.text == "new");
            assert!(is_there || point < first, "{point}");
            if point % 4 == 0 {
                let mut again = start(storage);
                again.node.date("time", TODAY + 31 * 86_400);
                again.stands();
                again.run(400_000);
                let kept = all(&mut again.storage, AUTHORITY);
                let old: Vec<_> = kept.iter().filter(|k| k.boot < 3).collect();
                assert!(old.is_empty(), "{point}: {old:?}");
                let ends = records(&mut again.storage);
                assert!(!ends.iter().any(|r| r.contains("old end")), "{ends:?}");
                points += 1;
            }
            if !crashes.advance() {
                break;
            }
        }
        assert!(points > 5, "{points}");
    }
}

/// The summaries of the crash and boot records.
fn records(storage: &mut Disk<'_>) -> Vec<String> {
    let mut of = Of(storage, log_id(AUTHORITY));
    let mut buf = [0; PAGE];
    let mut all = Vec::new();
    for slot in 0..RECORDS {
        let record = view::record(&mut of, &Layout::SMALL, slot, &mut buf).unwrap();
        all.extend(record.map(|r| r.summary.to_owned()));
    }
    all
}

/// The disk is full but for a little: the log says so once, and is made once
/// there is room.
#[test]
fn a_full_volume() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let image = formatted(&mut room, BLOCKS);
    let mut storage = Disk::mount(image, &mut room);
    let other = log_id(uuid(200));
    storage.create(other, 1_100).unwrap();
    storage.commit(&[other], limits::ANSWER_MS).unwrap();
    storage.seen.commits.clear();
    let mut rig = Rig::new(&["names"], storage);
    rig.node.say("names", Level::INFO, "one");
    rig.run(30_000);
    assert_eq!(rig.service.status(), Status::Degraded);
    assert_eq!(rig.node.said, ["NoRoom"]);
    assert_eq!(rig.storage.open(log_id(AUTHORITY)), Ok(None));
    rig.storage.delete(other).unwrap();
    rig.storage.commit(&[other], limits::ANSWER_MS).unwrap();
    rig.run(limits::NO_ROOM_MS + 20_000);
    assert_eq!(rig.service.status(), Status::Running);
    assert_eq!(texts(&mut rig.storage, "names"), ["one"]);
    // Then somebody takes all that is left. The log has its space.
    let mut pages = 1_024;
    let mut taken = 0u8;
    while pages > 0 && taken < 100 {
        match rig.storage.create(log_id(uuid(100 + taken)), pages) {
            Ok(()) => taken += 1,
            Err(Failed::NoRoom) => pages /= 2,
            Err(other) => panic!("{other:?}"),
        }
    }
    let ids: Vec<_> = (0..taken).map(|i| log_id(uuid(100 + i))).collect();
    for ids in ids.chunks(16) {
        rig.storage.commit(ids, limits::ANSWER_MS).unwrap();
    }
    for i in 0..200 {
        rig.node.say("names", Level::INFO, &format!("line {i}"));
        rig.run(3_000);
    }
    rig.run(20_000);
    assert_eq!(rig.service.status(), Status::Running, "{:?}", rig.node.said);
    assert_eq!(texts(&mut rig.storage, "names").len(), 201);
}

/// The disk fails a write or a flush, and the volume goes offline. Nothing
/// counts as stored that isn't, and the next start goes on.
#[test]
fn a_disk_that_fails() {
    let mut room = Room::new(BLOCKS, MIN_FRAMES);
    let new = formatted(&mut room, BLOCKS);
    for n in 0..runs(60) {
        let first = run(n, new.clone(), &mut room, 3, Said::new());
        let image = first.disk.image().clone();
        let mut storage = Disk::mount(image, &mut room);
        let disk = device(&mut storage.store);
        if n % 2 == 0 {
            disk.fail_write(n % 12, false);
        } else {
            disk.fail_flush(n % 7, false);
        }
        let mut rig = Rig::new(&["names"], storage);
        let mut stored = Vec::new();
        for i in 0..40 {
            rig.node.say("names", Level::INFO, &format!("line {i}"));
            let commits = rig.storage.seen.commits.len();
            rig.run(3_000);
            if rig.storage.seen.commits.len() > commits {
                stored = all(&mut rig.storage, AUTHORITY);
            }
        }
        assert_eq!(rig.service.status(), Status::Degraded, "{n}");
        let mut disk = rig.storage.store.into_device();
        disk.mend();
        // The power goes too.
        let image = disk.crash(disk.events(), Loss::All);
        let mut again = Rig::new(&["names"], Disk::mount(image, &mut room));
        let kept = all(&mut again.storage, AUTHORITY);
        for k in &stored {
            assert!(kept.iter().any(|o| key(o) == key(k)), "{n}: {k:?}");
        }
        again.node.say("names", Level::INFO, "after");
        again.run(20_000);
        assert_eq!(texts(&mut again.storage, "names").last().unwrap(), "after");
    }
}
