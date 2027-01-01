// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! For how many days lines are kept, and the stretches of 10 days that give
//! them room: years of a node, a day or more at a time.

mod common;

use std::collections::BTreeMap;

use aspis_interfaces::aspis::log::v1::{
    methods::{info, read},
    types::Level as Least,
};
use aspis_log::Level;
use aspis_log_service::{
    Room, Service,
    form::{self, Half, Layout, STRETCHES, Stretches, stretches_for},
    limits,
    serve::RECORDS,
    view::{self, Index},
    world::From,
};
use common::{client::client, *};
use idl_rt::{
    channel::{CallOptions, Deadline},
    view::{Str, Unknown},
};

const OPTS: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

/// The storage of a large node.
fn large() -> Plain {
    Plain {
        volume: 64 << 30,
        room: 2_000_000,
        ..Plain::new()
    }
}

// ---- Sizes -----------------------------------------------------------------

/// The bounds are those of the realm's settings. This library doesn't link
/// the tree, so that only a test can say so.
#[test]
fn the_days_are_those_that_administrators_may_set() {
    let row = aspis_tree::settings::KEEP_DAYS;
    assert_eq!(row.start, limits::KEEP_DAYS);
    for days in [0, 1, 6, 7, 8, 30, 3_649, 3_650, 3_651, u32::MAX] {
        let mut service = Box::new(Service::new(SETUP));
        assert_eq!(service.keep_for(days), row.allows(days), "{days}");
        let told = (7..=3_650).contains(&days).then_some(days);
        assert_eq!(service.days(), told);
    }
}

/// What the log counts as set aside for it is what the store reserves.
#[test]
fn the_quarter_counts_what_the_store_sets_aside() {
    use aspis_store::{BLOCK_SIZE, reserve::Reservation};
    for pages in [1, 100, 863, 1_303, 7_463, 74_343, 649_863, u32::MAX] {
        let blocks = Reservation::object(pages.into()).blocks();
        assert_eq!(
            limits::set_aside(pages),
            blocks * BLOCK_SIZE as u64,
            "{pages}"
        );
    }
}

#[test]
fn how_far_the_room_goes() {
    let of = |mib: u64, days| {
        let volume = mib << 20;
        Layout::of(volume).fitting(volume, 0, days)
    };
    // (A volume in MiB, the days that are asked for, and for how many there
    // is room.)
    for (mib, days, room) in [
        (16, 3_650, 0),
        (31, 3_650, 0),
        (32, 3_650, 0),
        (64, 30, 20),
        (64, 7, 10),
        (1_024, 30, 30),
        (1_024, 365, 120),
        (2_048, 90, 90),
        (16_384, 365, 370),
        (65_536, 3_650, 3_650),
    ] {
        let layout = of(mib, days);
        assert_eq!(layout.room(), room, "{mib} MiB, {days} days");
        let aside = limits::set_aside(layout.pages());
        assert!(aside <= (mib << 20) / 4 || layout.stretches() == 1);
        // One more wouldn't fit, or isn't needed.
        let more = layout.with(layout.stretches() + 1);
        let fits = limits::set_aside(more.pages()) <= (mib << 20) / 4;
        assert!(!fits || layout.stretches() == stretches_for(days));
    }
    assert_eq!(of(65_536, 3_650).stretches() as usize, STRETCHES);
    // What the logs of earlier authorities have counts too.
    let (volume, large) = (1 << 30, Layout::LARGE);
    for (beside, room) in [(0, 120), (100, 60), (200, 0), (255, 0)] {
        let layout = large.fitting(volume, beside << 20, 365);
        assert_eq!(layout.room(), room, "{beside} MiB beside it");
        let all = limits::set_aside(layout.pages()) + (beside << 20);
        assert_eq!(layout.is_within(volume, beside << 20), all <= volume / 4);
    }
    let room = |days, room| Room { days, room }.to_string();
    let want = "kept for 365 days; this node has room for 120";
    assert_eq!(room(Some(365), 120), want);
    assert_eq!(room(Some(30), 30), "kept for 30 days");
    let none = "kept until there is no room, since nobody set a number of days; \
                this node has room for 30 days";
    assert_eq!(room(None, 30), none);
}

/// A node with a small disk says once how far its room goes, and so does the
/// answer of `info`.
#[test]
fn a_node_says_how_far_its_room_goes() {
    let storage = Plain {
        volume: 1 << 30,
        ..Plain::new()
    };
    let mut rig = Rig::with_days(&["names"], storage, Some(365));
    let told = |rig: &mut Rig<Plain>| {
        let unknown_ = Unknown::default();
        let mut client = client(rig, "a reader", RECORDS);
        let info = client.info(&OPTS, info::Request { unknown_ });
        let keeping = info.unwrap().keeping;
        keeping.map(|k| (k.days, k.room))
    };
    assert_eq!(told(&mut rig), None);
    rig.run(100_000);
    let rooms = |rig: &Rig<Plain>| {
        let said = rig.node.said.iter().filter(|s| s.starts_with("Room"));
        said.cloned().collect::<Vec<_>>()
    };
    assert_eq!(rooms(&rig), ["RoomFor { days: 365, room: 120 }"]);
    assert_eq!(told(&mut rig), Some((Some(365), 120)));
    rig.keep_for(90);
    rig.run(4_000_000);
    assert_eq!(told(&mut rig), Some((Some(90), 120)));
    assert_eq!(rooms(&rig).len(), 1, "{:?}", rig.node.said);
}

// ---- Years -----------------------------------------------------------------

/// A node over years, and every line that one of its servers said.
struct Years {
    rig: Rig<Plain>,
    /// The days since the start.
    days: u64,
    /// The time since then that the node's count began at.
    began: u64,
    /// The day of each line, and whether it must still be there.
    said: BTreeMap<u64, (u64, bool)>,
}

impl Years {
    fn new(storage: Plain, days: Option<u32>) -> Years {
        let mut rig = Rig::with_days(&["names", "time"], storage, days);
        rig.node.server("time").gives_date = true;
        let mut years = Years {
            rig,
            days: 0,
            began: 0,
            said: BTreeMap::new(),
        };
        years.date();
        years
    }

    /// The time service says the date.
    fn date(&mut self) {
        let ms = self.began + self.rig.node.now;
        self.rig.node.date("time", TODAY + (ms / 1_000) as i64);
    }

    fn reboot(&mut self) {
        self.rig.run(20_000);
        self.began += self.rig.node.now;
        self.rig.reboot();
        self.began -= self.rig.node.now;
        self.date();
    }

    /// The server says a line each `step` days, `count` times.
    fn go(&mut self, step: u64, count: u64) {
        for _ in 0..count {
            let n = self.said.len() as u64;
            let text = format!("line {n}.");
            self.rig.node.say("names", Level::INFO, &text);
            self.said.insert(n, (self.days, true));
            self.rig.run(40_000);
            self.days += step;
            let now = self.days * DAY;
            self.rig.node.now = now - self.began;
            self.rig.run(40_000);
            self.forget();
        }
    }

    /// What is older than the days that hold may be gone from now on.
    fn forget(&mut self) {
        let Some(days) = self.rig.days else { return };
        for (day, must) in self.said.values_mut() {
            *must &= self.days - *day < u64::from(days);
        }
    }

    /// The lines that are there, from a start of the log service's too.
    fn there(&mut self) -> Vec<u64> {
        if self.rig.storage.live.is_empty() {
            return Vec::new();
        }
        let texts = texts(&mut self.rig.storage, "names");
        let number = |t: &String| {
            let t = t.strip_prefix("line ").unwrap();
            t.strip_suffix('.').unwrap().parse().unwrap()
        };
        texts.iter().map(number).collect()
    }

    /// Each line that must be there is, once and in order, and none that is
    /// older than the days by more than `late`.
    fn check(&mut self, late: u64) {
        let there = self.there();
        assert!(there.is_sorted_by(|a, b| a < b), "{there:?}");
        for (n, (day, must)) in &self.said {
            let found = there.binary_search(n).is_ok();
            let (age, days) = (self.days - day, self.rig.days);
            assert!(found || !must, "line {n}, {age} days old, of {days:?}");
            let old = days.is_some_and(|days| age > u64::from(days) + late);
            assert!(!found || !old, "line {n}, {age} days old, of {days:?}");
        }
    }

    /// An hour or so at the end, so that all that is old goes.
    fn rests(&mut self) {
        self.rig.run(600_000);
        self.rig.node.now += 3_000_000;
        self.rig.run(600_000);
        self.forget();
    }
}

/// Each number of days, for longer than it is, with a start now and then.
#[test]
fn lines_are_kept_for_as_long_as_somebody_set() {
    for (days, step) in [(7, 1), (30, 1), (31, 1), (90, 2), (365, 5), (3_650, 30)] {
        let mut years = Years::new(large(), Some(days));
        let count = u64::from(days) * 3 / 2 / step + 4;
        for n in 0..count {
            years.go(step, 1);
            match n % 11 {
                3 => years.rig.restart(),
                7 => years.reboot(),
                _ => {}
            }
            if n % 16 == 0 {
                // Steps of a month leave no time to erase everything.
                years.check(if step < 5 { 3 * step + 2 } else { u64::MAX / 2 });
            }
        }
        years.rests();
        years.check(1);
        let kept = years.there().len() as u64;
        assert!(kept + 1 >= u64::from(days) / step, "{days}: {kept}");
        assert!(kept < count, "{days}: none was erased");
    }
}

/// Up and down. Lines that were kept stay with more days, and go with fewer.
#[test]
fn the_days_go_up_and_down() {
    let mut years = Years::new(large(), Some(30));
    let mut most = 0;
    for (n, days) in [30, 365, 90, 3_650, 7, 31, 365, 7, 30]
        .into_iter()
        .enumerate()
    {
        let before = years.there();
        years.rig.keep_for(days);
        years.forget();
        years.rig.run(100_000);
        let layout = years.rig.service.object().unwrap().1;
        most = most.max(stretches_for(days));
        assert_eq!(layout.stretches(), most, "{days}");
        let id = log_id(AUTHORITY);
        assert_eq!(years.rig.storage.live[&id].len() as u32, layout.pages());
        years.check(u64::MAX / 2);
        if n % 2 == 1 {
            years.rig.restart();
        }
        years.go(3, 14);
        years.rests();
        years.check(4);
        assert!(years.there().last() > before.last());
    }
}

/// Nobody ever said a number, as on a node that can't read its realm's
/// settings: nothing goes by its age, but the room ends it.
#[test]
fn without_a_number_nothing_goes_by_age() {
    let mut years = Years::new(large(), None);
    years.go(1, 30);
    years.reboot();
    // A year passes, and the node hardly ran.
    years.began += 365 * DAY;
    years.days += 365;
    years.rig.reboot();
    years.date();
    years.go(1, 8);
    years.rests();
    years.check(0);
    assert_eq!(years.rig.service.room().unwrap().days, None);
    assert_eq!(years.there().len(), 38, "none is gone");
    // A flood, and then the first stretch is used again.
    let mut said = 0;
    for _ in 0..12 {
        for _ in 0..40 {
            said += 1;
            let text = format!("line {}.", 1_000 + said);
            years.rig.node.say("names", Level::INFO, &text);
        }
        years.rig.run(20_000);
        years.rig.node.now += DAY;
    }
    years.rig.run(100_000);
    let there = years.there();
    assert!(!there.contains(&0), "{there:?}");
    assert!(there.iter().any(|n| (30..38).contains(n)), "{there:?}");
}

/// The last number that the service was told holds until it is told another.
#[test]
fn the_last_number_is_remembered() {
    let mut years = Years::new(large(), Some(7));
    years.go(1, 5);
    years.rig.days = None;
    years.reboot();
    years.rig.run(20_000);
    assert_eq!(years.rig.service.days(), Some(7));
    years.rig.days = Some(7);
    years.go(1, 9);
    years.rests();
    years.check(1);
    assert!(!years.there().contains(&2));
}

/// The table has 64 boots. A line of one that left it has no date any more,
/// and never looks older than it is.
#[test]
fn a_boot_that_left_the_table_makes_no_line_older() {
    for days in [30, 90, 365] {
        let mut years = Years::new(large(), Some(days));
        for n in 0..150 {
            years.go(1, 1);
            years.reboot();
            if n % 20 == 0 {
                years.check(u64::MAX / 2);
            }
        }
        years.rests();
        years.check(u64::MAX / 2);
    }
}

// ---- Floods ----------------------------------------------------------------

/// A server that was taken over floods its log on every day. The first page
/// of each day stays, in every stretch.
#[test]
fn a_flood_leaves_each_days_first_page_alone() {
    let mut rig = Rig::with_days(&["names"], Plain::new(), Some(90));
    let mut rig_day = |day: u64| {
        // An hour into the day, whose count began with the boot.
        rig.node.now = rig.node.now.max(day * DAY + 3_600_000);
        let text = format!("first of day {day}.");
        rig.node.say("names", Level::WARNING, &text);
        rig.run(12_000);
        for n in 0..60 {
            for i in 0..64 {
                let text = format!("flood {n}, {i} of a server that never stops talking");
                rig.node.say("names", Level::ERROR, &text);
            }
            rig.run(500);
            rig.node.now += 600_000;
        }
        // What its ring still has is read, or it would be the next day's first.
        rig.node.now += 3_600_000;
        rig.run(60_000);
        if day % 7 == 3 {
            rig.run(12_000);
            rig.restart();
        }
        let of = texts(&mut rig.storage, "names");
        let firsts = of.iter().filter(|t| t.starts_with("first")).count();
        (firsts as u64, of.len())
    };
    for day in 0..95 {
        let (firsts, all) = rig_day(day);
        assert_eq!(firsts, day + 1, "day {day} of {all} lines");
    }
}

// ---- A stretch that is used again --------------------------------------------

/// What the room ended isn't on the disk for long, and nothing of it is ever
/// read as if it were new.
#[test]
fn nothing_is_left_of_a_stretch_that_is_used_again() {
    // Room for 20 days, and none of them counts as old.
    let storage = Plain {
        volume: 64 << 20,
        ..Plain::new()
    };
    let mut rig = Rig::with_days(&["names", "quiet"], storage, Some(3_650));
    rig.node
        .say("quiet", Level::INFO, "the quiet server's line.");
    for day in 0..75u64 {
        rig.node.now = rig.node.now.max(day * DAY + 3_600_000);
        if day == 47 {
            rig.node.say("quiet", Level::INFO, "its next line.");
        }
        for n in 0..60 {
            let text = format!("day {day}, line {n}, of a length as lines have it.");
            rig.node.say("names", Level::INFO, &text);
        }
        rig.run(30_000);
        if day % 4 == 1 {
            rig.restart();
        }
        rig.run(600_000);
        let kept = all(&mut rig.storage, AUTHORITY);
        let of = |name: &str| {
            let of = kept.iter().filter(|k| k.writer == name);
            of.map(|k| (k.boot, k.sequence)).collect::<Vec<_>>()
        };
        for name in ["names", "quiet"] {
            assert!(of(name).is_sorted_by(|a, b| a < b), "day {day}: {name}");
        }
        // Its line was in the first stretch. It is still in its ring too, but a
        // restart doesn't take it from there as if it were new.
        let want = usize::from(day < 30 || (47..70).contains(&day));
        assert_eq!(of("quiet").len(), want, "day {day}");
        // Every stretch is full of days that its first page names.
        let first = day / 10 * 10;
        let oldest = first.saturating_sub(20);
        let id = log_id(AUTHORITY);
        let layout = rig.service.object().unwrap().1;
        for (n, page) in rig.storage.live[&id].iter().enumerate() {
            let Some(page) = page else { continue };
            if !is_of(&layout, form::BIG, Half::Day, n as u32) {
                continue;
            }
            let text = String::from_utf8_lossy(&page[..]);
            for part in text.split("day ").skip(1) {
                let of: u64 = part.split(',').next().unwrap().parse().unwrap();
                assert!((oldest..=day).contains(&of), "day {of} on day {day}");
            }
        }
        // Each of the days that there is room for has lines.
        for of in oldest..=day {
            let start = format!("day {of}, line 0,");
            let there = kept.iter().any(|k| k.text.starts_with(&start));
            assert!(there, "day {of} on day {day}");
        }
    }
}

/// More days that are set just when a new stretch begins: the log grows first,
/// so the oldest stretch isn't used again.
#[test]
fn more_days_come_before_a_stretch_is_used_again() {
    // Nobody set any days, so nothing went by age. There is room for 30.
    let mut years = Years::new(large(), None);
    years.go(1, 39);
    assert_eq!(years.rig.service.object().unwrap().1.stretches(), 4);
    years.rig.node.now = 40 * DAY + 3_600_000;
    years.days = 40;
    years.rig.keep_for(90);
    years.rig.run(100_000);
    assert_eq!(years.rig.service.object().unwrap().1.stretches(), 10);
    years.go(1, 1);
    years.check(0);
    assert_eq!(years.there().len(), 40);
}

/// On a disk with room for one stretch, its last lines still wait to be stored
/// when the next ten days begin. They go into no page of the new ones.
#[test]
fn what_waits_goes_into_no_other_stretch() {
    let storage = Plain {
        volume: 32 << 20,
        ..Plain::new()
    };
    let mut rig = Rig::with_days(&["names"], storage, Some(30));
    rig.run(20_000);
    assert_eq!(rig.service.object().unwrap().1.stretches(), 1);
    for turn in 1..5 {
        // (A boot's count begins with 5 s.)
        rig.node.now = turn * 10 * DAY + 4_000;
        let text = format!("the last of {turn}.");
        rig.node.kernel(From::Kernel, Level::INFO, &text);
        rig.node.say("names", Level::INFO, &text);
        rig.round();
        let stretches = |rig: &mut Rig<Plain>| form_of(&mut rig.storage).newest();
        assert_eq!(stretches(&mut rig), Some((0, turn as u32 - 1)));
        rig.node.now = turn * 10 * DAY + 6_000;
        rig.run(60_000);
        assert_eq!(stretches(&mut rig), Some((0, turn as u32)));
        // Nothing is left of the days before, and the new ones have their own.
        for writer in ["kernel", "names"] {
            let there = texts(&mut rig.storage, writer);
            assert!(!there.contains(&text), "{turn}: {writer}: {there:?}");
        }
        let text = format!("the first after {turn}.");
        rig.node.kernel(From::Kernel, Level::INFO, &text);
        rig.node.say("names", Level::INFO, &text);
        rig.run(20_000);
        rig.restart();
        rig.run(20_000);
        assert_eq!(stretches(&mut rig), Some((0, turn as u32)));
        for writer in ["kernel", "names"] {
            let there = texts(&mut rig.storage, writer);
            assert_eq!(there.last(), Some(&text), "{turn}: {writer}");
        }
    }
}

/// The stretches that the object has, from its pages alone.
fn form_of(storage: &mut Plain) -> Stretches {
    let mut pages = Of(storage, log_id(AUTHORITY));
    let mut buf = [0; form::PAGE];
    let index = Index::read(&mut pages, &mut buf).unwrap().unwrap();
    view::stretches(&mut pages, &index.layout, &mut buf).unwrap()
}

/// A server that left gives up its place in every stretch.
#[test]
fn a_place_is_emptied_in_every_stretch() {
    let names: Vec<_> = (0..form::PLACES).map(|i| format!("s{i}")).collect();
    let names: Vec<_> = names.iter().map(|n| &n[..]).collect();
    let mut rig = Rig::with_days(&names, Plain::new(), Some(90));
    for day in 0..64 {
        rig.node.now = rig.node.now.max(day * DAY);
        // s7 says the last of its lines sooner than any other.
        let to = if day < 50 { 0 } else { 8 };
        for i in to..form::PLACES {
            let text = format!("the line of s{i}'s day {day}");
            rig.node.say(&format!("s{i}"), Level::INFO, &text);
        }
        rig.run(70_000);
    }
    assert_eq!(texts(&mut rig.storage, "s7").len(), 50);
    rig.reboot();
    let all_names = |rig: &Rig<Plain>| {
        let all = rig.node.servers.iter();
        all.map(|s| s.name.clone()).collect::<Vec<_>>()
    };
    let place = |rig: &Rig<Plain>, name: &str| all_names(rig).iter().position(|s| s == name);
    let at = place(&rig, "s0").unwrap();
    // The one that says nothing for the longest time goes.
    for gone in ["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7"] {
        let at = place(&rig, gone).unwrap();
        rig.node.servers.remove(at);
    }
    rig.node.servers.insert(at, Server::new("new"));
    rig.run(5_000);
    rig.node.say("new", Level::INFO, "a new line");
    rig.run(900_000);
    assert_eq!(texts(&mut rig.storage, "new"), ["a new line"]);
    let gone: Vec<_> = (0..8)
        .filter(|i| texts(&mut rig.storage, &format!("s{i}")).is_empty())
        .collect();
    assert_eq!(gone.len(), 1, "{gone:?}");
    let word = format!("the line of s{}'s", gone[0]);
    for page in rig.storage.durable[&log_id(AUTHORITY)].iter().flatten() {
        let text = String::from_utf8_lossy(&page[..]);
        assert!(!text.contains(&word), "{word} {text}");
    }
    assert_eq!(texts(&mut rig.storage, "s20").len(), 64);
}

// ---- The largest log ---------------------------------------------------------

/// Ten years of lines: how much a start reads, in all and in a round, and a
/// call.
///
/// Measured on 2026-12-31: a start reads 526 pages, 32 in a round at most,
/// and to read the 365 lines of a server takes 46 calls with 16 pages each at
/// most. The constants have some room.
#[test]
fn a_start_and_a_call_read_a_bounded_number_of_pages() {
    /// A start of the largest log, with 366 stretches. Each of them costs its
    /// first page, and the 38 writers cost about 4 each.
    const START: u64 = 600;
    /// A round of a start.
    const ROUND: u64 = 40;
    /// `read`, whose own bound is 16 looks.
    const CALL: u64 = limits::READ_LOOKS as u64;
    let mut years = Years::new(large(), Some(3_650));
    years.go(10, 380);
    let layout = years.rig.service.object().unwrap().1;
    assert_eq!(layout, Layout::LARGE.with(STRETCHES as u32));
    years.reboot();
    let rig = &mut years.rig;
    rig.storage.seen.reads = 0;
    let mut most = 0;
    for _ in 0..200 {
        let before = rig.storage.seen.reads;
        rig.round();
        most = most.max(rig.storage.seen.reads - before);
        if rig.service.object().is_some() {
            break;
        }
    }
    let start = rig.storage.seen.reads;
    assert!(rig.service.object().is_some());
    assert!(start >= STRETCHES as u64, "{start}");
    println!("a start reads {start} pages, {most} in a round at most");
    assert!(start <= START && most <= ROUND, "{start}, {most}");
    // Reading all lines of a server, call by call.
    let mut client = client(rig, "a reader", RECORDS);
    let (mut after, mut calls, mut found, mut most) = (None, 0, 0, 0);
    loop {
        let before = client.channel.storage.seen.reads;
        let request = read::Request {
            writer: Str::Borrowed("names"),
            after,
            least: Least::DEBUG,
            unknown_: Unknown::default(),
        };
        let (next, more) = {
            let reply = client.read(&OPTS, request).unwrap();
            found += reply.records.iter().count();
            (reply.next, reply.more)
        };
        most = most.max(client.channel.storage.seen.reads - before);
        calls += 1;
        assert!(calls < 2_000, "the reader comes to no end");
        if !more {
            break;
        }
        after = Some(next);
    }
    println!("{calls} calls for {found} lines, {most} pages each at most");
    assert!(most <= CALL, "{most}");
    assert!(found >= 365, "{found}");
}
