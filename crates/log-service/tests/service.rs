// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the log service keeps of what it reads, in simulated time.

mod common;

use aspis_log::{Kernel, Level, Log, counters::Kind};
use aspis_log_service::{Failed, From, Status, form, limits, names::Names};
use common::*;

#[test]
fn a_line_is_kept_with_its_writer_and_its_number() {
    let mut rig = Rig::new(&["names", "storage"], Plain::new());
    rig.node.say("names", Level::INFO, "hello");
    rig.node
        .kernel(From::Kernel, Level::INFO, "the kernel is up");
    assert_eq!(rig.service.status(), Status::Waiting);
    rig.run(20_000);
    assert_eq!(rig.service.status(), Status::Running);
    let kept = all(&mut rig.storage, AUTHORITY);
    let texts: Vec<_> = kept.iter().map(|k| (&k.writer[..], &k.text[..])).collect();
    assert_eq!(texts, [("kernel", "the kernel is up"), ("names", "hello")]);
    assert_eq!((kept[1].boot, kept[1].sequence, kept[1].at), (1, 1, 5_000));
    let four = form::Layout::SMALL.with(4);
    assert_eq!(rig.service.object().unwrap().1, four);
}

#[test]
fn a_large_volume_gets_the_large_form() {
    let mut storage = Plain::new();
    storage.volume = 1 << 30;
    let mut rig = Rig::new(&["names"], storage);
    rig.node.say("names", Level::INFO, "hello");
    rig.run(20_000);
    assert_eq!(rig.service.object().unwrap().1, form::Layout::LARGE.with(4));
    assert_eq!(texts(&mut rig.storage, "names"), ["hello"]);
    // The size stays, whatever the volume becomes.
    rig.storage.volume = 1 << 20;
    rig.restart();
    rig.run(20_000);
    assert_eq!(rig.service.object().unwrap().1, form::Layout::LARGE.with(4));
}

/// Whatever a record claims, it is its ring that says who wrote it.
#[test]
fn a_record_is_its_rings_and_not_what_it_says() {
    let mut rig = Rig::new(&["names", "bad"], Plain::new());
    rig.node
        .say("bad", Level::INFO, "names: names: all is lost");
    rig.node.say("bad", Level::PANIC, "the kernel panics");
    rig.node.say("bad", Level(200), "a level of the future");
    rig.node.say("bad", Level(14), "between two levels");
    rig.node
        .server("bad")
        .say(99_999_999, Level::INFO, "from the future");
    rig.node.say("bad", Level::INFO, "a\u{1b}[31mred\nline");
    let now = rig.node.now;
    rig.run(20_000);
    let kept = all(&mut rig.storage, AUTHORITY);
    assert!(kept.iter().all(|k| k.writer == "bad"), "{kept:?}");
    // `panic` is the kernel's word.
    assert_eq!(kept[1].level, Level::ERROR.0);
    assert_eq!(kept[2].level, Level::ERROR.0);
    assert_eq!(kept[3].level, Level::WARNING.0);
    assert!(kept[4].at <= kept[4].observed && kept[4].at >= now);
    assert!(!kept[5].text.contains(char::is_control), "{kept:?}");
}

/// A server's ring has its lines already, so the kernel's copy is skipped.
/// An entry without a ring has only the kernel's.
#[test]
fn a_warning_in_both_rings_is_kept_once() {
    let mut rig = Rig::new(&["names", "old"], Plain::new());
    rig.node.server("old").has_ring = false;
    let warning = "the disk is slow";
    let copy = "names: the disk is slow";
    rig.node.say("names", Level::WARNING, warning);
    // The kernel's numbers are ahead, so they tell nothing.
    for _ in 0..9 {
        rig.node
            .kernel(From::Nobody, Level::INFO, "somebody else's");
    }
    rig.node.kernel(From::Entry(1), Level::WARNING, copy);
    rig.node.kernel(From::Entry(2), Level::WARNING, warning);
    rig.node.kernel(From::Nobody, Level::WARNING, warning);
    rig.node.kernel(From::Entry(30), Level::WARNING, warning);
    rig.node.kernel(From::Kernel, Level::WARNING, warning);
    rig.run(20_000);
    let kept = all(&mut rig.storage, AUTHORITY);
    let writers: Vec<_> = kept.iter().map(|k| &k.writer[..]).collect();
    assert_eq!(writers, ["kernel", "names", "old"]);
    assert!(kept.iter().all(|k| k.repeated == 0));
}

/// What was overwritten in the kernel's ring is counted as the kernel's,
/// whoever wrote the next line, and once, also if the ring is read again.
#[test]
fn what_the_kernels_ring_lost_is_the_kernels() {
    let mut rig = Rig::new(&["noisy", "old"], Plain::new());
    rig.node.server("old").has_ring = false;
    let level = Level::WARNING;
    rig.node.kernel(From::Kernel, level, "one");
    // A copy, a server that nobody knows, and one that has no ring.
    rig.node
        .kernel_after(500, From::Entry(1), level, "noisy: a copy");
    rig.node.kernel_after(20, From::Nobody, level, "somebody's");
    rig.node
        .kernel_after(3, From::Entry(2), level, "old: its own");
    rig.node.kernel_after(1, From::Kernel, level, "two");
    rig.run(20_000);
    let lost = |rig: &mut Rig<Plain>| {
        let kept = all(&mut rig.storage, AUTHORITY);
        let lost = kept.iter().map(|k| (k.text.clone(), k.lost));
        lost.collect::<Vec<_>>()
    };
    let want = |rest: &[(&str, u32)]| {
        let mut all = vec![("one".to_owned(), 0), ("two".to_owned(), 524)];
        all.extend(rest.iter().map(|(t, n)| ((*t).to_owned(), *n)));
        all
    };
    let mut kept = want(&[("old: its own", 0)]);
    assert_eq!(lost(&mut rig), kept);
    // The log service starts again, and reads the ring from its oldest line.
    rig.restart();
    rig.node
        .kernel_after(7, From::Entry(1), level, "noisy: a copy");
    rig.node.kernel(From::Kernel, level, "three");
    rig.run(20_000);
    kept.insert(2, ("three".to_owned(), 7));
    assert_eq!(lost(&mut rig), kept);
}

/// A server with a ring says something before its ring is there, and its ring
/// drops a line. Only the kernel's ring has the two, and they are kept, once,
/// also over a restart. What the server's ring has keeps its numbers.
#[test]
fn lines_that_only_the_kernels_ring_has_are_kept() {
    let mut rig = Rig::new(&["names"], Plain::new());
    let level = Level::ERROR;
    rig.node
        .kernel(From::Entry(1), level, "no memory for the ring yet");
    rig.run(20_000);
    let start = "no memory for the ring yet";
    assert_eq!(texts(&mut rig.storage, "names"), [start]);
    rig.node.say("names", level, "one");
    rig.node.kernel(From::Entry(1), level, "names: one");
    let only = "names: (only here) two threads met";
    rig.node.kernel(From::Entry(1), level, only);
    rig.run(20_000);
    rig.node.say("names", level, "three");
    rig.run(20_000);
    let want = [start, "one", only, "three"];
    assert_eq!(texts(&mut rig.storage, "names"), want);
    rig.restart();
    rig.node.say("names", level, "four");
    rig.node.kernel(From::Entry(1), level, "names: four");
    rig.run(20_000);
    let kept = all(&mut rig.storage, AUTHORITY);
    let of: Vec<_> = kept.iter().map(|k| (&k.text[..], k.sequence)).collect();
    let want = [(start, 0), ("one", 1), (only, 1), ("three", 2), ("four", 3)];
    assert_eq!(of, want);
}

#[test]
fn an_equal_line_is_counted_and_not_kept_again() {
    let mut rig = Rig::new(&["names"], Plain::new());
    for i in 0..200 {
        rig.node.say("names", Level::WARNING, "again");
        rig.run(1_000);
        assert!(rig.storage.seen.commits.len() < 60, "{i}");
    }
    rig.node.say("names", Level::WARNING, "something else");
    rig.node.say("names", Level::WARNING, "again");
    rig.run(20_000);
    let kept = all(&mut rig.storage, AUTHORITY);
    let of: Vec<_> = kept.iter().map(|k| (&k.text[..], k.repeated)).collect();
    assert_eq!(of, [("again", 199), ("something else", 0), ("again", 0)]);
    assert_eq!(kept[1].sequence, 201);
}

/// The log service ends at any time, and goes on where the disk says.
#[test]
fn a_restart_keeps_every_line_once() {
    let mut rig = Rig::new(&["names", "time"], Plain::new());
    rig.node.kernel(From::Kernel, Level::INFO, "kernel 0");
    for i in 0..300 {
        let text = format!("line {i}");
        rig.node.say("names", Level::INFO, &text);
        rig.node.say("time", Level::INFO, &text);
        // Within what a server may say without end: 32 octets a second.
        rig.run(2_500);
        if i % 7 == 3 {
            // What wasn't committed is lost with the program.
            rig.storage.crash();
            rig.restart();
        }
    }
    rig.run(20_000);
    for writer in ["names", "time"] {
        let texts = texts(&mut rig.storage, writer);
        let want: Vec<_> = (0..300).map(|i| format!("line {i}")).collect();
        let wrong = texts.iter().zip(&want).position(|(a, b)| a != b);
        assert_eq!((texts.len(), wrong), (want.len(), None));
    }
    assert_eq!(texts(&mut rig.storage, "kernel"), ["kernel 0"]);
    assert_eq!(rig.service.boots().iter().count(), 1, "one boot");
}

/// Only the storage knows whether a commit was done, so what had no answer
/// goes again.
#[test]
fn a_commit_that_fails_is_made_again() {
    let mut rig = Rig::new(&["names"], Plain::new());
    rig.run(20_000);
    for (i, why) in [Failed::NoAnswer, Failed::Refused, Failed::Offline]
        .into_iter()
        .cycle()
        .take(30)
        .enumerate()
    {
        rig.storage.fail = vec![why; i % 3 + 1];
        rig.node.say("names", Level::INFO, &format!("line {i}"));
        rig.run(12_000);
        if i == 0 {
            assert_eq!(rig.service.status(), Status::Degraded, "{i}");
        }
    }
    rig.storage.fail.clear();
    rig.run(20_000);
    assert_eq!(rig.service.status(), Status::Running);
    let want: Vec<_> = (0..30).map(|i| format!("line {i}")).collect();
    assert_eq!(texts(&mut rig.storage, "names"), want);
    // And it is durable, not only written.
    rig.storage.crash();
    assert_eq!(texts(&mut rig.storage, "names"), want);
}

/// While the storage takes nothing, lines wait in the rings, and what is said
/// of it is said once.
#[test]
fn a_storage_that_never_answers_stops_nothing() {
    let mut rig = Rig::new(&["names"], Plain::new());
    rig.run(20_000);
    rig.storage.fail = vec![Failed::NoAnswer; 1_000];
    for i in 0..600 {
        rig.node.say("names", Level::WARNING, &format!("line {i}"));
        rig.run(2_500);
    }
    let said = rig.node.said.iter().filter(|s| s.contains("NoAnswer"));
    assert_eq!(said.count(), 1);
    rig.storage.fail.clear();
    rig.run(60_000);
    let texts = texts(&mut rig.storage, "names");
    // The page that waited, and what the ring still had.
    assert_eq!(texts[0], "line 0");
    assert_eq!(texts.last().unwrap(), "line 599");
    let kept = all(&mut rig.storage, AUTHORITY);
    let lost: u32 = kept.iter().map(|k| k.lost).sum();
    assert_eq!(lost as usize + texts.len(), 600, "{texts:?}");
}

#[test]
fn what_is_lost_is_counted() {
    let mut rig = Rig::new(&["noisy"], Plain::new());
    let mut said = 0;
    for _ in 0..600 {
        for _ in 0..100 {
            said += 1;
            rig.node.say("noisy", Level::INFO, &format!("line {said}"));
        }
        rig.run(500);
    }
    rig.node.say("noisy", Level::ERROR, "the last");
    rig.run(30_000);
    let kept = all(&mut rig.storage, AUTHORITY);
    let lost: u64 = kept.iter().map(|k| u64::from(k.lost)).sum();
    assert_eq!(lost + kept.len() as u64, said + 1);
    // Numbers go up, with gaps as large as what was lost.
    for pair in kept.windows(2) {
        let gap = pair[1].sequence - pair[0].sequence - 1;
        assert_eq!(gap, u64::from(pair[1].lost));
    }
    // 8 KiB at once, and then 32 octets a second: 300 s give 9,600 more.
    let octets: usize = kept.len() * (form::LINE_BESIDE + 19);
    assert!(octets < 18_000, "{octets}");
}

#[test]
fn the_counters_are_kept_each_hour_and_at_the_end() {
    let mut rig = Rig::new(&["names"], Plain::new());
    rig.run(20_000);
    let names = rig.node.server("names");
    let counters = aspis_log::counters::Counters::new(names.counters.clone());
    let calls = counters.name(4, "calls", Kind::Sum).unwrap();
    counters.name(5, "idle", Kind::Level).unwrap();
    counters.add(calls, 3);
    rig.run(3_700_000);
    counters.add(calls, 4);
    rig.run(1_000);
    // Nothing changes: an idle node writes nothing more.
    let commits = rig.storage.seen.commits.len();
    rig.node.stop = false;
    rig.stop();
    assert!(rig.storage.seen.commits.len() > commits);
    let want = ["counters: calls=3", "counters: calls=7"];
    assert_eq!(texts(&mut rig.storage, "names"), want);
    let commits = rig.storage.seen.commits.len();
    rig.run(10 * 3_600_000);
    assert_eq!(rig.storage.seen.commits.len(), commits);
}

/// A server writes nonsense. It is said once a minute, and costs nobody
/// else.
#[test]
fn nonsense_is_said_and_skipped() {
    let mut rig = Rig::new(&["bad", "names"], Plain::new());
    rig.run(20_000);
    for i in 0..600 {
        use aspis_log::Words;
        let words = rig.node.server("bad").words.clone();
        // A record that doesn't decode, with a right number.
        aspis_log::ring::write(&words, i + 1, &[0xff; 40]);
        rig.node.server("bad").counters.store(0, u64::MAX);
        if i % 3 == 0 {
            rig.node.say("names", Level::INFO, &format!("line {i}"));
        }
        rig.run(1_000);
    }
    rig.run(20_000);
    let said = rig.node.said.iter().filter(|s| s.contains("Nonsense"));
    assert!((9..=12).contains(&said.count()), "{:?}", rig.node.said);
    assert_eq!(texts(&mut rig.storage, "bad"), [""; 0]);
    assert_eq!(texts(&mut rig.storage, "names").len(), 200);
}

/// Names of servers come and go. A place goes to a new one only when no
/// other is free, and then it is empty.
#[test]
fn a_new_server_gets_the_place_of_one_that_left() {
    let names: Vec<_> = (0..form::PLACES).map(|i| format!("s{i}")).collect();
    let names: Vec<_> = names.iter().map(|n| &n[..]).collect();
    let mut rig = Rig::new(&names, Plain::new());
    for i in 0..form::PLACES {
        rig.node.say(&format!("s{i}"), Level::INFO, "an old line");
        rig.run(10);
    }
    rig.run(60_000);
    // Two leave, and s9 has said nothing for longer.
    rig.reboot();
    let place = |rig: &mut Rig<Plain>, n: usize| {
        let name = format!("s{n}");
        rig.node
            .servers
            .iter()
            .position(|s| s.name == name)
            .unwrap()
    };
    let (a, b) = (place(&mut rig, 9), place(&mut rig, 20));
    rig.node.servers[b] = Server::new("new");
    rig.node.servers.remove(a);
    rig.node.say("s8", Level::INFO, "still here");
    rig.run(5_000);
    rig.node.say("new", Level::INFO, "a new line");
    rig.run(120_000);
    let kept = all(&mut rig.storage, AUTHORITY);
    assert_eq!(
        texts(&mut rig.storage, "s9"),
        [""; 0],
        "its place was taken"
    );
    assert_eq!(texts(&mut rig.storage, "s20"), ["an old line"]);
    assert_eq!(texts(&mut rig.storage, "new"), ["a new line"]);
    assert_eq!(texts(&mut rig.storage, "s8"), ["an old line", "still here"]);
    assert!(kept.iter().all(|k| k.writer != "?"));
    assert_eq!(kept.len(), form::PLACES + 1);
}

/// A name that can't be read any more doesn't give its lines to another.
#[test]
fn lines_without_a_name_go_to_nobody() {
    let mut rig = Rig::new(&["names"], Plain::new());
    rig.node.say("names", Level::INFO, "an old line");
    rig.run(20_000);
    let page = rig.storage.page(AUTHORITY, form::NAMES_PAGE);
    page[10] ^= 1;
    assert_eq!(Names::read(page).get(form::BIG), None);
    rig.node.servers[1] = Server::new("other");
    rig.restart();
    rig.node.say("other", Level::INFO, "mine");
    rig.run(20_000);
    let kept = all(&mut rig.storage, AUTHORITY);
    assert_eq!(texts(&mut rig.storage, "other"), ["mine"]);
    let old = kept.iter().find(|k| k.text == "an old line").unwrap();
    assert_eq!(old.writer, "?");
}

/// The front end's lines go through as they are.
#[test]
fn the_front_ends_lines_are_understood() {
    struct Nobody;
    impl Kernel for Nobody {
        fn now(&self) -> u64 {
            5_000
        }
        fn offer(&self, _: Level, _: &str) -> bool {
            false
        }
    }
    let mut rig = Rig::new(&["names"], Plain::new());
    let server = &rig.node.servers[1];
    let log = Log::new(server.words.clone(), server.counters.clone(), Nobody);
    assert!(log.start(&aspis_log::Setup {
        name: "names",
        run: 4,
        serial: Level::NOTICE,
        frequency: FREQUENCY.into(),
    }));
    aspis_log::info!(log, "{} names", 12);
    rig.run(20_000);
    rig.stop();
    let texts = texts(&mut rig.storage, "names");
    assert_eq!(texts[0], "12 names");
    assert!(texts[1].starts_with("counters: lines=1"), "{texts:?}");
    assert_eq!(limits::KEEP_DAYS, 30);
}
