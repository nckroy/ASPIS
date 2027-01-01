// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Each command, from a table so that none can be forgotten, on servers that do
//! as they should, and with every call of its going wrong in every way.
//!
//! **What a command says is held to what happened.** The names, the clock and
//! the node are looked at before and after, behind the person's back.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use aspis_commands::{commands::TERMS, run::Ended};
use aspis_interfaces::aspis::{
    base::v1 as base, collection::v1 as collection, directory::v1 as directory, node::v1 as node,
    people::v1 as people,
};
use aspis_session::testing::Fault;
use aspis_words::{
    ending::{Changed, Severity},
    shell::SHELL,
    table::Place,
};
use common::{
    Rng, runs,
    stand_in::{self, Instead},
    town::{Event, Town},
};
use idl_rt::{json::JsonWriter, meta::InterfaceMeta};

/// Lines whose commands do together all that their rows allow. Each runs on a
/// node that [`town`] has laid out.
const LINES: &[&str] = &[
    "ld",
    "ld lab services",
    "ld -lt lab",
    "ld -ent lab/link",
    "ld lab/link/ | srf",
    "crd lab/new",
    "crd one two three",
    "chn lab/a z",
    "dlt lab/a",
    "dlt -l lab/a lab/b lab/c",
    "crl lab/other /services",
    "crl lab/own '/$(NODE)'",
    "dll lab/link",
    "dll lab/link lab/second",
    "obty services",
    "obty -a services services/names",
    "date",
    "date -a",
    "calendar 2026-12-24 14:05",
    "calendar 2020-01-01 00:00",
    "netstat",
    "pst",
    "pst -s | srf",
    "pst -r 5",
    "logs",
    "logs -since 14:00 | flen -l",
    "lusr",
    "lusr -me",
    "lusr -all",
    "lfont",
    "lfont -disk",
    "fl courier.ttf",
    "stfont",
    "dlfont 'Courier Prime'",
    "shut",
    "shut -r -nq",
];

/// Commands that are the shell's own (step 2 of this chunk).
const OF_THE_SHELL: [&str; 4] = ["wd", "help", "stcode", "lo"];

fn metas() -> [&'static InterfaceMeta; 5] {
    [
        &base::META,
        &collection::META,
        &directory::META,
        &node::META,
        &people::META,
    ]
}

/// A town in which each line finds what it needs, and a person who says yes.
fn town() -> Town {
    let mut town = Town::new();
    town.maker.make_directory(&"lab").unwrap();
    let mut lab = town.maker.open("lab").unwrap();
    for name in ["a", "b", "c"] {
        lab.make_directory(&name).unwrap();
    }
    lab.link_symbolic(&"link", &"/services").unwrap();
    lab.link_symbolic(&"second", &"a").unwrap();
    drop(lab);
    town.hands.answers = ["y"; 4].map(String::from).into();
    town.hands.rounds = 2;
    town
}

/// The town for this line: a font is there and chosen, unless the line loads it.
fn town_of(line: &str) -> Town {
    let town = town();
    let is_there = !line.starts_with("fl ");
    let mut stand = town.stand.borrow_mut();
    (stand.fonts.loaded, stand.fonts.chosen) = (is_there, is_there);
    drop(stand);
    town
}

/// Whether a command begins a task, and then asks how it goes.
fn has_task(line: &str) -> bool {
    ["fl", "stfont", "dlfont"].contains(&name_of(line))
}

fn name_of(line: &str) -> &str {
    line.split(' ').next().unwrap()
}

fn row_of(line: &str) -> &'static aspis_words::table::Command {
    let mut all = SHELL.commands.iter();
    all.find(|c| c.name == name_of(line)).unwrap()
}

/// How a line went, as anybody could check it.
struct Went {
    ended: Ended,
    before: Vec<String>,
    after: Vec<String>,
    events: Vec<Event>,
    said: Vec<String>,
    looks: usize,
    /// How many sessions have to be closed again.
    left: usize,
}

/// Runs a line, and holds what it says to what happened.
fn go(town: &mut Town, line: &str) -> Went {
    go_and_lose(town, line, 0)
}

/// The same where so many sessions may be lost to the person.
fn go_and_lose(town: &mut Town, line: &str, lost: u64) -> Went {
    let before = town.truth();
    let ended = town.enter(line);
    let looks = town.hands.looks.get();
    let after = town.truth();
    let (events, said) = (town.events(), town.said());
    let what = format!("{line}: {ended:?}\n{events:#?}\n{before:#?}\n{after:#?}");

    let row = row_of(line);
    let first = &ended.each[0];
    assert_eq!(first.command.name, row.name, "{what}");
    assert!(ended.whole.severity >= first.ending.severity, "{what}");
    assert_ne!(first.ending.severity, Severity::InternalFatal, "{what}");
    match first.ending.changed {
        Changed::No => assert_eq!(before, after, "{what}"),
        Changed::Yes => assert_ne!(before, after, "{what}"),
        Changed::Unknown => assert!(first.ending.severity >= Severity::Error, "{what}"),
    }
    if !row.changes {
        assert_eq!(first.ending.changed, Changed::No, "{what}");
        assert_ne!(first.ending.severity, Severity::Unknown, "{what}");
    }
    // What went wrong is said, and nothing else is.
    let told = said
        .iter()
        .any(|line| line.contains(&format!("({})", row.name)));
    assert_eq!(told, first.ending.severity.is_told(), "{what}");

    // Whoever was told of a change was told first, hears of its end once, and
    // only when the pad has all there is to say of it.
    let mut open = None;
    let mut last = 0;
    for (n, event) in events.iter().enumerate() {
        match event {
            Event::Changing(number, text) => {
                assert_eq!(open.replace(*number), None, "{what}");
                assert_eq!(*number, last + 1, "{what}");
                last = *number;
                assert!(text.starts_with(row.name), "{what}");
            }
            Event::Changed(number) => {
                assert_eq!(open.take(), Some(*number), "{what}");
                let next = events.get(n + 1);
                assert!(
                    !matches!(next, Some(Event::Shown(text)) if text.starts_with("    ")),
                    "{what}"
                );
            }
            Event::Call(interface, method) => {
                if *method == "font_task" {
                    // It asks how the change goes that is open.
                    assert!(open.is_some(), "{what}");
                    continue;
                }
                assert_eq!(is_change(interface, method), open.is_some(), "{what}");
                if open.is_some() {
                    let one = matches!(events[n - 1], Event::Changing(..));
                    assert!(one, "a second change for one number: {what}");
                }
            }
            _ => {}
        }
    }
    assert_eq!(open, None, "{what}");
    let left = town.left(lost).unwrap_or_else(|e| panic!("{e}: {what}"));
    Went {
        ended,
        before,
        after,
        events,
        said,
        looks,
        left,
    }
}

/// Whether a method changes something, by its interface.
fn is_change(interface: &str, method: &str) -> bool {
    let metas = metas();
    let meta = metas.iter().find(|meta| meta.name == interface).unwrap();
    let method = meta.methods.iter().find(|m| m.name == method).unwrap();
    let is_looking = matches!(
        (interface, method.name),
        ("aspis.directory", "walk" | "open" | "open_collection")
            | ("aspis.node", "logs" | "font_disk")
    );
    !is_looking && !method.readonly
}

/// How many calls a line makes, those for a session and for its end included.
fn calls_of(line: &str) -> usize {
    let mut n = 0;
    // The first that a line doesn't make is the count.
    loop {
        assert!(n < 100, "{line}: no end of calls");
        let mut town = town_of(line);
        let hit = std::rc::Rc::new(std::cell::Cell::new(false));
        let seen = hit.clone();
        town.at_call(n, move || {
            seen.set(true);
            None
        });
        town.enter(line);
        if !hit.get() {
            return n;
        }
        n += 1;
    }
}

#[test]
fn each_command_is_here() {
    let mut missing: BTreeSet<&str> = SHELL
        .commands
        .iter()
        .filter(|c| c.place == Place::First && !OF_THE_SHELL.contains(&c.name))
        .map(|c| c.name)
        .collect();
    for line in LINES {
        missing.remove(name_of(line));
    }
    assert!(missing.is_empty(), "{missing:?}");
}

/// A command asks for the action groups of the methods that it calls, and calls
/// just the methods that its row names: all its lines together no fewer.
#[test]
fn a_command_calls_what_its_row_names() {
    let mut called: BTreeMap<&str, BTreeSet<(&str, &str)>> = BTreeMap::new();
    for line in LINES {
        let mut town = town_of(line);
        let went = go(&mut town, line);
        let severity = went.ended.each[0].ending.severity;
        // The one that goes round and round was stopped.
        let want = if line.contains("-r 5") {
            Severity::Warning
        } else {
            Severity::Ok
        };
        assert_eq!(severity, want, "{line}: {:?}", went.said);
        let row = row_of(line);
        let mut needed = BTreeSet::new();
        for event in &went.events {
            if let Event::Call(interface, method) = event {
                called
                    .entry(row.name)
                    .or_default()
                    .insert((interface, method));
                let metas = metas();
                let meta = metas.iter().find(|meta| meta.name == *interface).unwrap();
                let method = meta.methods.iter().find(|m| m.name == *method).unwrap();
                needed.extend(method.groups.first().map(|group| (*interface, *group)));
            }
        }
        // A directory's session gives the one that lists it.
        needed.retain(|(interface, _)| *interface != "aspis.collection");
        let asked: BTreeSet<(&str, &str)> = town
            .hands
            .asks
            .iter()
            .flat_map(|(interface, groups, _)| groups.iter().map(|group| (*interface, *group)))
            .collect();
        assert_eq!(asked, needed, "{line}");
        assert_eq!(went.left, 0, "{line}");
    }
    for command in SHELL.commands {
        let Some(called) = called.get(command.name) else {
            continue;
        };
        let named: BTreeSet<(&str, &str)> = command
            .calls
            .iter()
            .flat_map(|call| {
                let interface = call.interface.split('/').next().unwrap();
                call.methods.iter().map(move |method| (interface, *method))
            })
            .collect();
        assert_eq!(*called, named, "{}", command.name);
    }
}

/// Every call of every line goes wrong in every way that the fake kernel knows.
/// `go` holds what the command says to what happened.
#[test]
fn whatever_goes_wrong_with_a_call() {
    let (mut unknown, mut runs) = (BTreeSet::new(), 0);
    for line in LINES {
        let good = go(&mut town_of(line), line);
        for n in 0..calls_of(line) {
            for fault in Fault::ALL {
                let mut town = town_of(line);
                town.at_call(n, move || Some(fault));
                // An answer with a session that can't be read, or a kernel that
                // says there is no session where there is one.
                let is_strange = matches!(
                    fault,
                    Fault::Unreadable | Fault::Refuse | Fault::Gone | Fault::Unknown
                );
                let lost = u64::from(is_strange);
                let went = go_and_lose(&mut town, line, lost);
                runs += 1;
                assert!(went.left <= 1, "{line}: {n} {fault:?}");
                // A command that hears of its failure closes what it has.
                let severity = |went: &Went| went.ended.each[0].ending.severity;
                let closes = severity(&went) != severity(&good);
                assert!(!closes || went.left == 0, "{line}: {n} {fault:?}");
                let ending = went.ended.each[0].ending;
                if ending.severity == Severity::Ok {
                    // It was the end of a session, which nobody waits for.
                    assert_eq!(went.said, good.said, "{line}: {n} {fault:?}");
                    assert_eq!(went.after, good.after, "{line}: {n} {fault:?}");
                }
                if ending.changed == Changed::Unknown {
                    unknown.insert(row_of(line).name);
                    let is_told = |e: &Event| matches!(e, Event::Changing(..));
                    assert!(went.events.iter().any(is_told), "{line}: {n} {fault:?}");
                }
            }
        }
    }
    assert!(runs > 1_000, "{runs}");
    let changes = SHELL
        .commands
        .iter()
        .filter(|c| c.changes && c.name != "lo");
    let changes: BTreeSet<&str> = changes.map(|c| c.name).collect();
    assert_eq!(unknown, changes);
}

/// Somebody stops a line at each moment at which it looks.
#[test]
fn stopped_at_every_look() {
    for line in LINES {
        let looks = go(&mut town_of(line), line).looks;
        assert!(looks > 0 && looks < 200, "{line}: {looks}");
        for n in 0..looks {
            let mut town = town_of(line);
            town.hands.stop_at_look.set(Some(n));
            let went = go(&mut town, line);
            let ending = went.ended.each[0].ending;
            let done = ending.severity == Severity::Ok;
            assert!(
                done || ending.severity == Severity::Warning
                    || ending.severity == Severity::Unknown && has_task(line),
                "{line} at {n}: {ending:?}"
            );
            assert_eq!(went.left, 0, "{line} at {n}");
            // It was told between two calls, so the outcome of each is known, but
            // not what becomes of a task.
            if ending.changed == Changed::Unknown {
                assert!(has_task(line), "{line} at {n}");
            }
        }
    }
}

/// Somebody stops a line while it waits for an answer: before the server has the
/// call, and after.
#[test]
fn stopped_in_every_call() {
    for line in LINES {
        for n in 0..calls_of(line) {
            for fault in [Fault::CancelBefore, Fault::CancelAfter] {
                let mut town = town_of(line);
                let stopped = town.hands.stopped.clone();
                town.at_call(n, move || {
                    stopped.set(true);
                    Some(fault)
                });
                let went = go(&mut town, line);
                let ending = went.ended.each[0].ending;
                let what = format!("{line} in call {n}: {ending:?} {:?}", went.said);
                let sent = went.before != went.after && ending.changed == Changed::Unknown;
                match ending.severity {
                    Severity::Ok => {}
                    Severity::Warning => assert!(!sent, "{what}"),
                    Severity::Unknown => {
                        assert_eq!(ending.changed, Changed::Unknown, "{what}");
                        // The call before may have begun a task.
                        let is_begun = has_task(line) && went.before != went.after;
                        assert!(fault == Fault::CancelAfter || is_begun, "{what}");
                    }
                    _ => panic!("{what}"),
                }
                if ending.severity != Severity::Ok {
                    let said = went
                        .said
                        .iter()
                        .any(|line| line.contains("You stopped it."));
                    assert!(said, "{what}");
                }
            }
        }
    }
}

/// A font disk that is never read to its end is given up after a while, and a
/// task is waited for as long as it takes.
#[test]
fn how_long_fonts_are_waited_for() {
    let mut town = town();
    town.hands.rounds = 0;
    let pauses = |went: &Went| {
        let is_pause = |e: &&Event| matches!(e, Event::Paused(_));
        went.events.iter().filter(is_pause).count()
    };
    town.stand.borrow_mut().fonts.waits = 200;
    let went = go(&mut town, "lfont -disk");
    assert_eq!(went.ended.whole.severity, Severity::Error);
    let said = &went.said[0];
    assert!(said.contains("The font disk can't be read."), "{said}");
    assert_eq!(pauses(&went), 50);

    town.stand.borrow_mut().fonts.waits = 200;
    let went = go(&mut town, "fl courier.ttf");
    assert_eq!(went.ended.whole.severity, Severity::Ok, "{:?}", went.said);
    assert_eq!(pauses(&went), 200);
}

/// The server refuses every call, fails at it, or gives pages in a circle.
#[test]
fn a_server_that_refuses_or_fails() {
    for line in LINES {
        for instead in [
            Instead::Forbids,
            Instead::Fails,
            Instead::Circles,
            Instead::NoAnswer,
        ] {
            let mut town = town_of(line);
            town.stand.borrow_mut().instead = Some(instead);
            town.hands.may_no_names = instead == Instead::Forbids;
            let went = go(&mut town, line);
            let ending = went.ended.each[0].ending;
            let of_names = row_of(line).calls[0].interface == "aspis.directory/1";
            let is_paged =
                matches!(name_of(line), "pst" | "logs" | "lusr" | "lfont") && *line != "lusr -me";
            let goes_wrong = match instead {
                Instead::Forbids => true,
                Instead::Fails => !of_names,
                Instead::Circles => is_paged,
                Instead::NoAnswer => row_of(line).calls[0].interface == "aspis.node/1",
            };
            let is_senseless = instead == Instead::Circles && has_task(line);
            let is_silent = instead == Instead::NoAnswer && goes_wrong;
            if is_senseless || is_silent && row_of(line).changes {
                // It was sent, and has happened. The person hears to look.
                assert!(ending.is_unknown(), "{line}: {:?}", went.said);
                assert_eq!(ending.changed, Changed::Unknown, "{line}");
                assert_ne!(went.before, went.after, "{line}");
                continue;
            }
            let severity = if goes_wrong {
                Severity::Error
            } else if line.contains("-r 5") {
                Severity::Warning
            } else {
                Severity::Ok
            };
            assert_eq!(
                ending.severity, severity,
                "{line} {instead:?}: {:?}",
                went.said
            );
            assert_eq!(
                went.before == went.after,
                goes_wrong || !row_of(line).changes
            );
        }
    }
}

/// Changes of three names, with a call that goes wrong and a stop somewhere, in
/// any order: at each of them the ending is held to what happened, and so is
/// which names it says are done.
#[test]
fn changes_of_three_names_seeded() {
    let lines = [
        "crd one two three",
        "dlt lab/a lab/b lab/c",
        "dlt -l lab/c lab/a lab/b",
        "dll lab/link lab/second lab/third",
    ];
    let mut unknown = 0;
    for seed in 0..runs(1_500) {
        let mut rng = Rng(seed);
        let line = *rng.of(&lines);
        let mut town = town_of(line);
        let mut lab = town.maker.open("lab").unwrap();
        lab.link_symbolic(&"third", &"b").unwrap();
        drop(lab);
        let fault = *rng.of(&Fault::ALL);
        let stops = rng.below(3);
        let stopped = town.hands.stopped.clone();
        town.at_call(rng.below(16), move || {
            stopped.set(stops == 1);
            Some(fault)
        });
        if stops == 2 {
            town.hands.stop_at_look.set(Some(rng.below(20)));
        }
        let went = go_and_lose(&mut town, line, 1);
        let ending = went.ended.each[0].ending;
        let what = format!("seed {seed}, {line}: {:#?}", went.said);
        let differs = went
            .before
            .iter()
            .filter(|e| !went.after.contains(e))
            .count()
            + went
                .after
                .iter()
                .filter(|e| !went.before.contains(e))
                .count();
        let names = |title: &str| {
            let of = went
                .said
                .iter()
                .find_map(|l| l.trim_start().strip_prefix(title));
            of.map_or(0, |names| names.split(' ').count())
        };
        let (done, left) = (names("done: "), names("not tried: "));
        if ending.severity == Severity::Ok {
            assert_eq!(differs, 3, "{what}");
            continue;
        }
        match ending.changed {
            Changed::Unknown => {
                unknown += 1;
                assert!(differs == done || differs == done + 1, "{what}");
                assert_eq!(done + left, 2, "{what}");
            }
            // The names that are done are gone, or there.
            _ => assert_eq!(differs, done, "{what}"),
        }
    }
    assert!(unknown > 100, "{unknown}");
}

/// Somebody else leads a link on the path elsewhere, before each call of `dll`.
/// It takes away the link that it has looked at, or nothing: never the object
/// that has the same name there.
#[test]
fn dll_takes_no_objects_name_whatever_the_path_leads_to_by_then() {
    let mut reached = [0; 2];
    for n in 0..calls_of("dll lab/link") {
        let mut town = Town::new();
        for name in ["ours", "real", "victim"] {
            town.maker.make_directory(&name).unwrap();
        }
        let mut dir = town.maker.open("ours").unwrap();
        dir.link_symbolic(&"sub", &"/real").unwrap();
        let mut real = town.maker.open("real").unwrap();
        real.link_symbolic(&"x", &"/services").unwrap();
        let mut victim = town.maker.open("victim").unwrap();
        victim.link(&"x", stand_in::person(8)).unwrap();
        town.at_call(n, move || {
            dir.unlink(&"sub", false).unwrap();
            dir.link_symbolic(&"sub", &"/victim").unwrap();
            None
        });
        let ended = town.enter("dll ours/sub/x");
        let said = town.said();
        let has = |town: &mut Town, path: &[u8]| {
            let mut all = town.entries(path).into_iter();
            all.any(|(name, _)| name == b"x")
        };
        assert!(has(&mut town, b"/victim"), "{n}: {said:?}");
        let is_done = ended.whole.severity == Severity::Ok;
        assert_eq!(has(&mut town, b"/real"), !is_done, "{n}: {said:?}");
        reached[usize::from(is_done)] += 1;
    }
    assert!(reached.iter().all(|n| *n > 0), "{reached:?}");
}

/// What `dll` says of a name with a `/` behind it, which means what the link
/// leads to, and of a path that names no entry.
#[test]
fn dll_takes_a_links_own_name_alone() {
    for line in ["dll lab/link/", "dll /", "dll .", "dll lab/.."] {
        let mut town = town_of(line);
        let went = go(&mut town, line);
        let ending = went.ended.each[0].ending;
        assert_eq!(ending.severity, Severity::Error, "{line}");
        assert_eq!(ending.changed, Changed::No, "{line}");
    }
}

/// If nobody knows when the line was entered, `calendar` can't say of which
/// moment its time is.
#[test]
fn a_calendar_that_nobody_saw_come_sets_nothing() {
    let mut town = town();
    town.unseen = true;
    let went = go(&mut town, "calendar 2026-12-24 14:05");
    let ending = went.ended.each[0].ending;
    assert_eq!(ending.severity, Severity::Error);
    assert_eq!(went.before, went.after);
    let (last, says) = went.said.split_last().unwrap();
    assert_eq!(last, "  nothing happened");
    assert!(says.concat().ends_with("Type it again."), "{:?}", went.said);
}

/// Nobody takes the news of a change, so it isn't sent.
#[test]
fn nothing_is_sent_that_nobody_was_told_of() {
    for line in LINES.iter().filter(|line| row_of(line).changes) {
        let mut town = town_of(line);
        town.hands.deaf = true;
        let went = go(&mut town, line);
        assert_eq!(
            went.ended.each[0].ending.severity,
            Severity::Error,
            "{line}"
        );
        assert_eq!(went.before, went.after, "{line}");
    }
}

/// Somebody stops the line while the news of a change is taken. The command looks
/// once more before it sends anything.
#[test]
fn a_stop_beside_the_news_of_a_change() {
    for line in LINES.iter().filter(|line| row_of(line).changes) {
        let mut town = town_of(line);
        town.hands.stop_at_news = true;
        let went = go(&mut town, line);
        let ending = went.ended.each[0].ending;
        let want = (Severity::Warning, Changed::No);
        assert_eq!((ending.severity, ending.changed), want, "{line}");
        let calls = went.events.iter();
        let mut changes =
            calls.filter(|e| matches!(e, Event::Call(of, method) if is_change(of, method)));
        assert_eq!(changes.next(), None, "{line}");
    }
}

/// The pad is closed at each point. The change that is open then is closed if
/// anybody knows how it ended, and is left for others to tell of if not.
#[test]
fn a_pad_that_is_closed() {
    for line in LINES {
        for shows in 0..3 {
            let mut town = town_of(line);
            town.hands.shows_left = Some(shows);
            let ended = town.enter(line);
            let events = town.events();
            let of = |f: fn(&Event) -> bool| events.iter().filter(|e| f(e)).count();
            let told = of(|e| matches!(e, Event::Changing(..)));
            let closed = of(|e| matches!(e, Event::Changed(_)));
            assert_eq!(told, closed, "{line}: {ended:?}");
            assert_eq!(town.left(0), Ok(0), "{line}");
        }
    }
    let mut town = town();
    town.hands.shows_left = Some(0);
    town.at_call(2, || Some(Fault::TimeOutAfter));
    let ended = town.enter("crd new");
    assert!(ended.gone && ended.each[0].ending.is_unknown(), "{ended:?}");
    let events = town.events();
    assert!(!events.iter().any(|e| matches!(e, Event::Changed(_))));
}

/// The columns that a command shows are those of `columns.lock`, by their names
/// and in their order.
#[test]
fn the_tables_have_the_columns_of_the_lock() {
    let lock = include_str!("../../words/columns.lock");
    let mut lines = lock.lines().filter(|l| !l.starts_with('#')).peekable();
    let mut seen = 0;
    while let Some(command) = lines.next() {
        let mut columns = [const { Vec::<&str>::new() }; 3];
        while let Some((title, names)) = lines
            .peek()
            .and_then(|l| l.strip_prefix("  ")?.split_once(": "))
        {
            let place = ["always", "with -a", "by name"]
                .iter()
                .position(|t| *t == title);
            columns[place.unwrap()] = names.split(' ').collect();
            lines.next();
        }
        let path = if command == "obty" { " services" } else { "" };
        let [always, with_all, by_name] = &columns;
        let header = |line: &str| -> Vec<String> {
            let mut town = town_of(line);
            town.enter(line);
            let said = town.said();
            said[0].split_whitespace().map(String::from).collect()
        };
        assert_eq!(header(&format!("{command}{path}")), *always);
        if !with_all.is_empty() {
            let all = [&always[..], with_all].concat();
            assert_eq!(header(&format!("{command}{path} -a")), all);
        }
        let every = [&always[..], with_all, by_name].concat();
        let line = format!("{command}{path} -col {}", every.join(","));
        assert_eq!(header(&line), every);
        seen += 1;
    }
    assert_eq!(seen, 9);
}

/// The words of a table are those that the interface's own text form has, and
/// each value that has one is there.
#[test]
fn the_words_are_the_interfaces_own() {
    type Write = fn(u8, &mut JsonWriter<'_>);
    let own: [(&str, Write); 6] = [
        ("aspis.collection/1.member_kind", |v, j| {
            collection::types::MemberKind(v).to_json(j, 0)
        }),
        ("aspis.status/1.server_state", |v, j| {
            node::types::ServerState(v).to_json(j, 0)
        }),
        ("aspis.status/1.server_kind", |v, j| {
            node::types::ServerKind(v).to_json(j, 0)
        }),
        ("aspis.net.udp/1.address_state", |v, j| {
            node::types::u3::AddressState(v).to_json(j, 0)
        }),
        ("aspis.log/1.level", |v, j| {
            node::types::Level(v).to_json(j, 0)
        }),
        ("aspis.people/1.account_state", |v, j| {
            people::types::AccountState(v).to_json(j, 0)
        }),
    ];
    assert_eq!(TERMS.len(), own.len());
    for ((name, terms), (of, write)) in TERMS.iter().zip(own) {
        assert_eq!(*name, of);
        for value in 0..=u8::MAX {
            let mut buf = [0; 64];
            let mut j = JsonWriter::new(&mut buf);
            write(value, &mut j);
            let word = String::from_utf8(j.finish().unwrap().to_vec()).unwrap();
            let term = terms.iter().find(|(v, _)| *v == value);
            let ours = term.map_or(value.to_string(), |(_, word)| format!("\"{word}\""));
            assert_eq!(ours, word, "{name}");
        }
    }
}
