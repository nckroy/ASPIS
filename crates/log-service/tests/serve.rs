// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.log/1`, through a client in the process.

mod common;

use aspis_interfaces::aspis::log::v1::{
    errors::Error,
    methods::{changed, crash_text, crashes, info, read, readers, writers},
    types::{Cursor, Kept, Level, State},
};
use aspis_log::events::{Event, Next};
use aspis_log_service::{
    From, form, limits,
    serve::{ENDS, RECORDS, may_bind},
};
use common::{
    client::{Cap, client},
    *,
};
use idl_rt::{
    channel::{CallOptions, Deadline},
    error::{CallError, RpcError},
    view::{Str, Unknown},
};

const OPTS: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn read<'a>(writer: &'a str, after: Option<Cursor>, least: Level) -> read::Request<'a> {
    read::Request {
        writer: Str::Borrowed(writer),
        after,
        least,
        unknown_: u(),
    }
}

/// Everything of one writer, call by call, and how many calls it took.
fn whole(rig: &mut Rig<Plain>, writer: &str, least: Level) -> (Vec<String>, usize) {
    let mut texts = Vec::new();
    let mut after = None;
    for calls in 1..1_000 {
        let before = rig.storage.seen.reads;
        let mut client = client(rig, "a reader", RECORDS);
        let reply = client.read(&OPTS, read(writer, after, least)).unwrap();
        for kept in reply.records.iter() {
            let kept: Kept<'_> = kept;
            assert_eq!(&*kept.writer, writer);
            assert!(kept.record.level >= least);
            texts.push(kept.record.text.to_string());
        }
        let more = reply.more;
        after = Some(reply.next);
        assert!(client.channel.longest <= limits::REPLY);
        let looks = rig.storage.seen.reads - before;
        assert!(looks <= limits::READ_LOOKS as u64, "{looks} pages");
        if !more {
            return (texts, calls);
        }
    }
    panic!("the reader comes to no end");
}

/// A log with some of everything in it.
fn full() -> Rig<Plain> {
    let mut rig = Rig::new(&["names", "time"], Plain::new());
    rig.node.server("time").gives_date = true;
    rig.node.date("time", TODAY);
    for i in 0..60 {
        let line = format!("the kernel panics, line {i} \u{e4}\u{20ac}");
        rig.node.kernel(From::LastReport, Level::PANIC, &line);
    }
    rig.node
        .kernel(From::Kernel, Level::INFO, "the kernel is up");
    let long = "z".repeat(150);
    for i in 0..400 {
        let level = if i % 10 == 0 {
            Level::WARNING
        } else {
            Level::INFO
        };
        rig.node.say("names", level, &format!("line {i} {long}"));
        rig.run(7_000);
        if i % 40 == 0 {
            rig.node.event(&Event::Ended {
                entry: &format!("s{i}"),
                run: 2,
                next: Next::Again,
                what: &"w".repeat(200),
            });
        }
    }
    rig.run(20_000);
    rig
}

#[test]
fn a_reader_gets_every_line_in_pieces() {
    let mut rig = full();
    let want = texts(&mut rig.storage, "names");
    assert!(want.len() > 100, "{}", want.len());
    let (found, calls) = whole(&mut rig, "names", Level::DEBUG);
    assert_eq!(found, want);
    assert!(calls > 3, "{calls}");
    let (found, _) = whole(&mut rig, "names", Level::WARNING);
    let warnings: Vec<_> = (0..400)
        .step_by(10)
        .map(|i| format!("line {i} "))
        .filter(|w| want.iter().any(|t| t.starts_with(w)))
        .collect();
    assert_eq!(found.len(), warnings.len());
    assert!(found.iter().zip(&warnings).all(|(f, w)| f.starts_with(w)));
    let (found, _) = whole(&mut rig, "kernel", Level::DEBUG);
    assert_eq!(found, ["the kernel is up"]);
    let mut client = client(&mut rig, "a reader", RECORDS);
    let none = client.read(&OPTS, read("nobody", None, Level::DEBUG));
    assert!(
        matches!(
            none.as_ref().map_err(CallError::app),
            Err(Some(Error::NoSuchWriter(_)))
        ),
        "{none:?}"
    );
}

/// A call that finds nothing in 16 pages says that there is more, and the
/// next goes on where it stopped.
#[test]
fn a_reader_that_looks_for_errors_comes_to_the_last_page() {
    let mut rig = Rig::new(&["names"], Plain::new());
    let long = "z".repeat(900);
    for i in 0..200 {
        rig.node
            .kernel(From::Kernel, Level::INFO, &format!("line {i} {long}"));
        rig.run(20_000);
    }
    rig.node.kernel(From::Kernel, Level::ERROR, "the last line");
    rig.run(20_000);
    let (found, calls) = whole(&mut rig, "kernel", Level::ERROR);
    assert_eq!(found, ["the last line"]);
    assert!(calls >= 3, "{calls}");
}

/// Whoever reads on gets each new line once, however the calls and the
/// commits fall.
#[test]
fn a_reader_that_follows_misses_nothing() {
    let mut rig = Rig::new(&["names"], Plain::new());
    rig.run(20_000);
    let (mut after, mut found) = (None, Vec::new());
    for i in 0..600 {
        if i < 500 {
            rig.node.say("names", Level::INFO, &format!("line {i}"));
        }
        rig.run(2_500 + i % 7 * 100);
        if i % 3 == 0 || i > 590 {
            let mut client = client(&mut rig, "a reader", RECORDS);
            let reply = client.read(&OPTS, read("names", after.take(), Level::DEBUG));
            let reply = reply.unwrap();
            found.extend(reply.records.iter().map(|k| k.record.text.to_string()));
            after = Some(reply.next);
        }
    }
    let want: Vec<_> = (0..500).map(|i| format!("line {i}")).collect();
    assert_eq!(found, want);
}

/// A server says the same again and again. Whoever follows the log gets the
/// line again, with its new count, and nothing twice that didn't change.
#[test]
fn a_reader_that_follows_learns_of_repetitions() {
    let mut rig = Rig::new(&["names"], Plain::new());
    rig.run(20_000);
    let mut after = None;
    let mut next = |rig: &mut Rig<Plain>| {
        let mut client = client(rig, "a reader", RECORDS);
        let reply = client.read(&OPTS, read("names", after.take(), Level::DEBUG));
        let reply = reply.unwrap();
        assert!(!reply.more);
        after = Some(reply.next);
        let got = reply.records.iter();
        got.map(|k| (k.record.text.to_string(), k.sequence, k.repeated))
            .collect::<Vec<_>>()
    };
    let one = |text: &str, sequence, repeated| vec![(text.to_owned(), sequence, repeated)];
    rig.node.say("names", Level::ERROR, "refused");
    rig.run(20_000);
    assert_eq!(next(&mut rig), one("refused", 1, 0));
    assert_eq!(next(&mut rig), []);
    for _ in 0..200 {
        rig.node.say("names", Level::ERROR, "refused");
        rig.run(500);
    }
    rig.run(20_000);
    assert_eq!(next(&mut rig), one("refused", 1, 200));
    assert_eq!(next(&mut rig), []);
    rig.node.say("names", Level::ERROR, "refused");
    rig.node.say("names", Level::ERROR, "something else");
    rig.run(20_000);
    let mut want = one("refused", 1, 201);
    want.extend(one("something else", 203, 0));
    assert_eq!(next(&mut rig), want);
    assert_eq!(next(&mut rig), []);
}

/// Who binds before the log is open can read later, and is among those who
/// read.
#[test]
fn an_early_reader_is_among_the_readers() {
    let mut rig = Rig::new(&["names"], Plain::new());
    rig.storage.fail_read = Some(aspis_log_service::Failed::Offline);
    rig.node.say("names", Level::INFO, "a private line");
    rig.run(20_000);
    rig.service.bound("thief", false, rig.node.now);
    // A call that its role doesn't allow counts too.
    let mut early = client(&mut rig, "curious", RECORDS);
    let ask = readers::Request {
        from: 0,
        unknown_: u(),
    };
    assert!(early.readers(&OPTS, ask.clone()).is_err());
    rig.storage.fail_read = None;
    rig.run(40_000);
    let mut thief = client(&mut rig, "thief", RECORDS);
    let reply = thief.read(&OPTS, read("names", None, Level::DEBUG));
    assert_eq!(reply.unwrap().records.iter().count(), 1);
    let mut asks = client(&mut rig, "a reader", ENDS);
    let reply = asks.readers(&OPTS, ask).unwrap();
    let all: Vec<_> = reply.readers.iter().collect();
    let all: Vec<_> = all
        .iter()
        .map(|r| (&*r.label, r.bound, r.refused))
        .collect();
    assert_eq!(all, [("thief", 1, 0), ("curious", 0, 1)]);
}

/// A cursor may be anything.
#[test]
fn any_cursor_is_taken() {
    let mut rig = full();
    let numbers = [0, 1, 7, 8, 15, 16, 1 << 32, u64::MAX - 1, u64::MAX];
    for sequence in numbers {
        for page in numbers {
            for boot in [0, 1, u32::MAX] {
                let cursor = Cursor {
                    boot,
                    sequence,
                    observed: page,
                    day_page: page,
                    recent_page: sequence,
                };
                let mut client = client(&mut rig, "a reader", RECORDS);
                let reply = client.read(&OPTS, read("names", Some(cursor), Level::DEBUG));
                assert!(reply.unwrap().records.iter().count() <= 64);
            }
        }
    }
}

#[test]
fn crash_records_and_the_report() {
    let mut rig = full();
    let (mut from, mut numbers) = (0, Vec::new());
    let mut report = None;
    for _ in 0..20 {
        let mut client = client(&mut rig, "a reader", ENDS);
        let reply = client.crashes(
            &OPTS,
            crashes::Request {
                from,
                unknown_: u(),
            },
        );
        let reply = reply.unwrap();
        for c in reply.crashes.iter() {
            numbers.push(c.number);
            if c.report > 0 {
                report = Some((c.number, c.report));
            }
        }
        let next = reply.next;
        assert!(client.channel.longest <= limits::REPLY);
        match next {
            Some(next) => from = next,
            None => break,
        }
    }
    assert!(numbers.is_sorted() && numbers.len() == 11, "{numbers:?}");
    let (number, length) = report.unwrap();
    let mut octets = Vec::new();
    while octets.len() < length as usize {
        let mut client = client(&mut rig, "a reader", ENDS);
        let ask = crash_text::Request {
            number,
            from: octets.len() as u32,
            unknown_: u(),
        };
        let reply = client.crash_text(&OPTS, ask).unwrap();
        assert_eq!(reply.length, length);
        assert!(!reply.part.is_empty());
        octets.extend_from_slice(&reply.part);
    }
    let text = String::from_utf8(octets).unwrap();
    assert_eq!(text.lines().count(), 60);
    assert!(text.ends_with("line 59 \u{e4}\u{20ac}"));
    for (number, from, there) in [
        (number, length, true),
        (number, u32::MAX, true),
        (99, 0, false),
    ] {
        let mut client = client(&mut rig, "a reader", ENDS);
        let ask = crash_text::Request {
            number,
            from,
            unknown_: u(),
        };
        match client.crash_text(&OPTS, ask) {
            Ok(reply) => assert!(there && reply.part.is_empty()),
            Err(e) => assert!(matches!(e.app(), Some(Error::NoSuchRecord(_))) && !there),
        }
    }
}

#[test]
fn the_writers_the_readers_and_the_boots() {
    let mut rig = full();
    for i in 0..150 {
        let label = format!("reader {i} {}", "r".repeat(60));
        rig.service.bound(&label, false, rig.node.now);
    }
    rig.reboot();
    rig.run(40_000);
    let mut asks = client(&mut rig, "a reader", RECORDS | ENDS);
    let ask = writers::Request {
        from: 0,
        unknown_: u(),
    };
    let reply = asks.writers(&OPTS, ask).unwrap();
    let names: Vec<_> = reply.writers.iter().map(|w| w.name.to_string()).collect();
    assert_eq!(names, ["kernel", "root", "names", "time"]);
    assert_eq!(reply.next, None);
    let ask = info::Request { unknown_: u() };
    let reply = asks.info(&OPTS, ask).unwrap();
    assert_eq!((reply.state, reply.boot), (State::RUNNING, 2));
    let boots: Vec<_> = reply.boots.iter().collect();
    assert_eq!(boots.len(), 2);
    let anchor = boots[0].anchor.as_ref().unwrap();
    assert_eq!((anchor.at, anchor.date.seconds), (5_000, TODAY));
    assert!(boots[1].anchor.is_none());
    let ask = changed::Request { unknown_: u() };
    let mut got = asks.changed(&OPTS, ask).unwrap();
    assert_eq!(got.caps.take(got.reply.count), Some(Cap(41)));
    // The readers were lost with the boot, as they weren't stored yet.
    for i in 0..150 {
        let label = format!("reader {i} {}", "r".repeat(60));
        rig.service.bound(&label, false, rig.node.now);
    }
    let (mut from, mut found) = (0, 0);
    for _ in 0..10 {
        let mut asks = client(&mut rig, "a reader", ENDS);
        let ask = readers::Request {
            from,
            unknown_: u(),
        };
        let reply = asks.readers(&OPTS, ask).unwrap();
        found += reply.readers.iter().count();
        assert!(reply.readers.iter().all(|r| r.label.len() == 64));
        let next = reply.next;
        assert!(asks.channel.longest <= limits::REPLY);
        let Some(next) = next else { break };
        from = next;
    }
    assert_eq!(found, 150);
}

/// No bit, no call. What is refused is counted.
#[test]
fn the_roles() {
    let mut rig = full();
    let names = |r: Result<(), bool>| match r {
        Ok(()) => 'y',
        Err(true) => 'n',
        Err(false) => '?',
    };
    macro_rules! ask {
        ($rig:expr, $role:expr, $method:ident, $ask:expr) => {{
            let mut client = client($rig, "somebody", $role);
            names(
                client
                    .$method(&OPTS, $ask)
                    .map(|_| ())
                    .map_err(|e| matches!(e.rpc(), Some(RpcError::MethodNotGranted(_)))),
            )
        }};
    }
    for (role, want) in [
        (0, "nnnnnnn"),
        (1, "yynnnyy"),
        (2, "nnyyyyy"),
        (3, "yyyyyyy"),
        (4, "nnnnnnn"),
    ] {
        let rig = &mut rig;
        let found: String = [
            ask!(
                rig,
                role,
                writers,
                writers::Request {
                    from: 0,
                    unknown_: u()
                }
            ),
            ask!(rig, role, read, read("names", None, Level::DEBUG)),
            ask!(
                rig,
                role,
                crashes,
                crashes::Request {
                    from: 0,
                    unknown_: u()
                }
            ),
            ask!(
                rig,
                role,
                crash_text,
                crash_text::Request {
                    number: 1,
                    from: 0,
                    unknown_: u()
                }
            ),
            ask!(
                rig,
                role,
                readers,
                readers::Request {
                    from: 0,
                    unknown_: u()
                }
            ),
            ask!(rig, role, info, info::Request { unknown_: u() }),
            ask!(rig, role, changed, changed::Request { unknown_: u() }),
        ]
        .into_iter()
        .collect();
        assert_eq!(found, want, "role {role}");
        assert_eq!(may_bind(role), want.contains('y'));
    }
    // A role without the bit isn't told whether there is such a writer.
    assert_eq!(
        ask!(&mut rig, ENDS, read, read("nobody", None, Level::DEBUG)),
        'n'
    );
    let mut client = client(&mut rig, "a reader", ENDS);
    let ask = readers::Request {
        from: 0,
        unknown_: u(),
    };
    let reply = client.readers(&OPTS, ask).unwrap();
    let all: Vec<_> = reply.readers.iter().collect();
    assert_eq!(all.len(), 1);
    assert_eq!(
        (&*all[0].label, all[0].bound, all[0].refused),
        ("somebody", 0, 20)
    );
}

/// Before the log is open, `info` says so, and the others say when to come
/// again.
#[test]
fn a_log_that_isnt_open_says_so() {
    let mut storage = Plain::new();
    storage.authorities = [None, None];
    let mut rig = Rig::new(&["names"], storage);
    rig.run(20_000);
    let mut client = client(&mut rig, "a reader", RECORDS | ENDS);
    let ask = info::Request { unknown_: u() };
    let reply = client.info(&OPTS, ask).unwrap();
    assert_eq!((reply.state, reply.boot), (State::WAITING, 0));
    assert_eq!(reply.boots.iter().count(), 0);
    let none = client.read(&OPTS, read("names", None, Level::DEBUG));
    assert!(
        matches!(
            none.as_ref().map_err(CallError::app),
            Err(Some(Error::NotNow(_)))
        ),
        "{none:?}"
    );
    let ask = crashes::Request {
        from: 0,
        unknown_: u(),
    };
    let none = client.crashes(&OPTS, ask);
    assert!(
        matches!(
            none.as_ref().map_err(CallError::app),
            Err(Some(Error::NotNow(_)))
        ),
        "{none:?}"
    );
    assert_eq!(form::WRITERS, 38);
}
