// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The front end: what a line becomes, in the server's ring and in the
//! kernel's, and that nothing makes it wait.

mod common;

use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

use aspis_log::record::{LEAST_TEXT, MOST_BESIDE, TEXT};
use aspis_log::ring::RECORD;
use aspis_log::{
    Call, Clean, Date, Failed, Kernel, Level, Line, Log, Quoted, Reader, Setup, Trace, Written,
    debug, error, fixed, info, notice, record, warning,
};
use common::{Stand, log, memory, pages, setup, texts, value};
use idl_rt::view::{Array, Seq};

#[test]
fn each_macro_has_its_level() {
    let (pages, kernel) = (pages(), Stand::default());
    let log = log(&pages, &kernel);
    assert!(log.start(&setup(Level::NOTICE)));
    kernel.now.store(77, SeqCst);
    let n = 5;
    debug!(log, "one {n}");
    info!(log, "two {}", n + 1);
    notice!(log, "three");
    warning!(log, "four",);
    error!(log, "five {n:03}");
    let mut got = Vec::new();
    Reader::default().round(&pages.0[..], 64, |r| {
        assert_eq!((r.written.at, r.written.run, r.lost), (77, 3, 0));
        got.push((r.written.level, r.written.text.to_string()));
    });
    let want = [
        (Level::DEBUG, "one 5"),
        (Level::INFO, "two 6"),
        (Level::NOTICE, "three"),
        (Level::WARNING, "four"),
        (Level::ERROR, "five 005"),
    ];
    assert_eq!(got, want.map(|(l, t)| (l, t.to_owned())));
    // From `notice` on, the kernel's ring has it too, under the name.
    let serial = std::mem::take(&mut *kernel.lines.lock().unwrap());
    assert_eq!(
        serial,
        [
            (Level::NOTICE, "names: three".to_owned()),
            (Level::WARNING, "names: four".to_owned()),
            (Level::ERROR, "names: five 005".to_owned()),
        ]
    );
    assert_eq!(value(&pages.1, 0), ("lines".to_owned(), 5));
}

#[test]
fn without_a_ring_the_kernels_is_there() {
    // Before the start: from `info` on, and without a name.
    let (pages, kernel) = (pages(), Stand::default());
    let log = log(&pages, &kernel);
    debug!(log, "nothing");
    info!(log, "early");
    assert_eq!(kernel.taken(), ["early"]);
    assert!(texts(&pages.0).is_empty());
    assert!(log.start(&setup(Level::INFO)));
    info!(log, "late");
    assert_eq!(kernel.taken(), ["names: late"]);
    assert_eq!(texts(&pages.0), ["late"]);
    // A second start changes no number.
    assert!(!log.start(&setup(Level::INFO)));

    // For good, if there is no memory.
    let none = (memory(0), memory(0));
    let log = common::log(&none, &kernel);
    assert!(!log.start(&setup(Level::NOTICE)));
    info!(log, "nowhere");
    notice!(log, "there");
    assert_eq!(kernel.taken(), ["names: there"]);
    let counter = log.counters().name(3, "served", aspis_log::Kind::Sum);
    log.counters().add(counter.unwrap(), 1);
}

#[test]
fn a_text_is_cut_at_a_whole_character() {
    let (pages, kernel) = (pages(), Stand::default());
    let log = log(&pages, &kernel);
    log.start(&setup(Level::INFO));
    let long = "x".repeat(1_000);
    info!(log, "{long}");
    // 383 octets, and then a character of 3, and one that would fit.
    let edge = format!("{}€z", "y".repeat(TEXT - 1));
    info!(log, "{edge}");
    info!(log, "{}{}", "y".repeat(TEXT - 1), "€z");
    info!(log, "{}€{}", "y".repeat(TEXT - 3), "z");
    info!(log, "");
    let got = texts(&pages.0);
    assert_eq!(got[0], "x".repeat(TEXT));
    assert_eq!(got[1], "y".repeat(TEXT - 1));
    assert_eq!(got[2], "y".repeat(TEXT - 1));
    assert_eq!(got[3], format!("{}€", "y".repeat(TEXT - 3)));
    assert_eq!(got[4], "");
    assert_eq!(kernel.taken()[4], "names: ");
}

#[test]
fn a_line_is_one_line() {
    let (pages, kernel) = (pages(), Stand::default());
    let log = log(&pages, &kernel);
    log.start(&setup(Level::INFO));
    info!(log, "a\nb\r\tc\u{0}d\u{1b}[2Je\u{7f}f\u{9b}g");
    info!(
        log,
        "a\u{2028}b\u{2029}c\u{202e}d\u{2067}e\u{feff}f\u{ffff}g\u{fdd0}h"
    );
    let want = [
        "a b  c d [2Je f g",
        "a b c\u{fffd}d\u{fffd}e\u{feff}f\u{fffd}g\u{fffd}h",
    ];
    assert_eq!(texts(&pages.0), want);
    assert_eq!(kernel.taken(), want.map(|w| format!("names: {w}")));
    assert_eq!(Clean("x\u{1b}y\n").to_string(), "x y ");
}

#[test]
fn a_clients_text_is_quoted() {
    let quoted = |t: &str| Quoted::new(t).to_string();
    assert_eq!(quoted("plain"), "\"plain\"");
    assert_eq!(quoted(""), "\"\"");
    assert_eq!(quoted("a\"b\\c"), r#""a\"b\\c""#);
    assert_eq!(quoted("a\nb\u{1b}\u{202e}"), r#""a\u{a}b\u{1b}\u{202e}""#);
    assert_eq!(quoted("Zürich €"), "\"Zürich €\"");
    assert_eq!(Quoted::new(b"a\xff\xc3b").to_string(), r#""a\xff\xc3b""#);
    assert_eq!(format!("{:?}", Quoted::new("x")), "\"x\"");
    // 64 octets, and no more.
    let most = "x".repeat(64);
    assert_eq!(quoted(&most), format!("\"{most}\""));
    assert_eq!(quoted(&"x".repeat(65)), format!("\"{most}\".."));
    assert_eq!(
        quoted(&format!("{}€", "x".repeat(62))),
        format!("\"{}\"..", "x".repeat(62))
    );
    // No escape is cut in two, and nothing follows one that doesn't fit.
    let edge = format!("{}\nz", "x".repeat(61));
    assert_eq!(quoted(&edge), format!("\"{}\"..", "x".repeat(61)));
    for n in 0..200 {
        for tail in ["\n", "\"", "€", "\u{10ffff}", "\\"] {
            let q = quoted(&format!("{}{}", "x".repeat(n), tail.repeat(40)));
            assert!(q.len() <= 64 + 2 + 2, "{q}");
        }
    }
}

#[test]
fn a_fixed_line_has_words_and_integers() {
    let (pages, kernel) = (pages(), Stand::default());
    let log = log(&pages, &kernel);
    log.start(&setup(Level::NOTICE));
    let samples: usize = 1024;
    fixed!(log, INFO, "the gate is open");
    fixed!(log, NOTICE, "{} samples, error {}", samples, -5i32);
    fixed!(log, WARNING, "{}{}", u64::MAX, i64::MIN,);
    let want = [
        "the gate is open",
        "1024 samples, error -5",
        "18446744073709551615-9223372036854775808",
    ];
    assert_eq!(texts(&pages.0), want);
    assert_eq!(kernel.taken().len(), 2);
    // The same words for a log of another kind.
    use aspis_log::fixed::{Filled, fits, places};
    let numbers = [1_024.into(), (-5).into()];
    let text = "{} samples, error {}";
    let filled = Filled {
        text,
        numbers: &numbers,
    };
    assert_eq!(filled.to_string(), want[1]);
    assert_eq!(places("{} and {}"), Some(2));
    assert_eq!(
        (places("{x}"), places("{"), places("}")),
        (None, None, None)
    );
    assert!(fits("", 0) && !fits("{}", 0) && !fits("{:?}", 1));
    // By hand, with too few or too many: nothing is lost, and nothing fails.
    log.fixed(Line::at(Level::INFO), "{} {}", &[7u8.into()]);
    log.fixed(Line::at(Level::INFO), "{}", &[7u8.into(), 8u8.into()]);
    assert_eq!(texts(&pages.0)[3..], ["7 {}", "7"]);
}

#[test]
fn a_full_kernel_ring_never_makes_it_wait() {
    let (pages, kernel) = (pages(), Stand::default());
    let log = log(&pages, &kernel);
    log.start(&setup(Level::NOTICE));
    kernel.full.store(true, SeqCst);
    for n in 0..1_000 {
        warning!(log, "{n}");
    }
    // One offer for each line, and the server's own ring has them all.
    assert_eq!(kernel.offers.load(SeqCst), 1_000);
    assert_eq!(value(&pages.1, 0), ("lines".to_owned(), 1_000));
    assert_eq!(value(&pages.1, 1), ("refused".to_owned(), 1_000));
    assert_eq!(texts(&pages.0).last().unwrap(), "999");
    // The next that is taken says how many were lost, once.
    info!(log, "below the serial level, so it says nothing there");
    kernel.full.store(false, SeqCst);
    notice!(log, "again");
    notice!(log, "and again");
    assert_eq!(
        kernel.taken(),
        ["names: (1000 lines dropped) again", "names: and again"]
    );
    kernel.full.store(true, SeqCst);
    notice!(log, "x");
    kernel.full.store(false, SeqCst);
    notice!(log, "y");
    assert_eq!(kernel.taken(), ["names: (1 line dropped) y"]);
    assert_eq!(value(&pages.1, 1).1, 1_001);
}

#[test]
fn a_name_is_what_a_line_begins_with() {
    let named = |name: &str| {
        let (pages, kernel) = (pages(), Stand::default());
        let log = log(&pages, &kernel);
        log.start(&Setup {
            name,
            ..setup(Level::INFO)
        });
        info!(log, "x");
        kernel.taken().remove(0)
    };
    assert_eq!(named("storage"), "storage: x");
    assert_eq!(named(&"n".repeat(32)), format!("{}: x", "n".repeat(32)));
    assert_eq!(named(&"n".repeat(40)), format!("{}: x", "n".repeat(32)));
    assert_eq!(named("a\nb"), "a b: x");
    assert_eq!(named(""), "x");
}

const FAILED: Failed = Failed {
    action: "aspis.store/1.open",
    target: Some([0xab; 32]),
    request: Some([0xcd; 16]),
    outcome: Some(4),
};

#[test]
fn a_failed_call_has_its_action_and_its_object() {
    let (pages, kernel) = (pages(), Stand::default());
    let log = log(&pages, &kernel);
    log.start(&setup(Level::INFO));
    log.call(
        Line::at(Level::INFO),
        &FAILED,
        format_args!("no such object"),
    );
    let no_outcome = Failed {
        outcome: None,
        ..FAILED
    };
    log.call(Line::at(Level::INFO), &no_outcome, format_args!("refused"));
    let mut n = 0;
    Reader::default().round(&pages.0[..], 64, |r| {
        let call = r.written.call.unwrap();
        assert_eq!(&*call.action, FAILED.action);
        assert_eq!(call.target, FAILED.target);
        assert!(call.request.unwrap().iter().eq([0xcd; 16]));
        assert_eq!(call.outcome, [Some(4), None][n]);
        assert_eq!(call.trace, None);
        n += 1;
    });
    // The kernel's ring gets no ID.
    let want = [
        "names: no such object [aspis.store/1.open: error 4]",
        "names: refused [aspis.store/1.open]",
    ];
    assert_eq!(kernel.taken(), want);
}

#[test]
fn ten_calls_a_minute_get_a_line() {
    let (pages, kernel) = (pages(), Stand::default());
    let log = log(&pages, &kernel);
    log.start(&setup(Level::INFO));
    // 60,000 counts are a minute. Three minutes, with a failed call at each
    // 100th of one, and other lines between.
    for now in (0..180_000).step_by(600) {
        kernel.now.store(now, SeqCst);
        log.call(Line::at(Level::INFO), &FAILED, format_args!("no"));
    }
    assert_eq!(kernel.taken().len(), 30);
    assert_eq!(value(&pages.1, 2), ("calls".to_owned(), 300));
    // Without end in one minute, and then a line of another kind.
    kernel.now.store(180_000, SeqCst);
    for _ in 0..100_000 {
        log.call(Line::at(Level::INFO), &FAILED, format_args!("no"));
    }
    assert_eq!(kernel.taken().len(), 10);
    info!(log, "it goes on");
    assert_eq!(kernel.taken(), ["names: it goes on"]);
    assert_eq!(value(&pages.1, 2).1, 100_300);
    // Many threads at once get no more.
    kernel.now.store(240_000, SeqCst);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for _ in 0..1_000 {
                    log.call(Line::at(Level::INFO), &FAILED, format_args!("no"));
                }
            });
        }
    });
    assert!((1..=10).contains(&kernel.taken().len()));
}

/// The longest action: 128 octets.
const ACTION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
                      aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// A record is never too long for its slot: the text gives way.
#[test]
fn the_longest_record_fits() {
    let octets = [7; 32];
    let date = || Date {
        seconds: i64::MIN,
        nanos: 999_999_999,
    };
    let with = |text: &'static str| Written {
        at: u64::MAX,
        level: Level::ERROR,
        run: u16::MAX,
        text: text.into(),
        event: Some(u32::MAX),
        date: Some(date()),
        call: Some(Call {
            action: ACTION.into(),
            target: Some(octets),
            request: Some(Array(Seq::Slice(&octets[..16]))),
            outcome: Some(u32::MAX),
            trace: Some(Trace {
                trace_id: Array(Seq::Slice(&octets[..16])),
                span_id: Array(Seq::Slice(&octets[..8])),
                flags: 1,
            }),
            unknown_: Default::default(),
        }),
        unknown_: Default::default(),
    };
    let mut to = [0; RECORD];
    assert_eq!(record::encode(&with(""), &mut to), Ok(MOST_BESIDE));
    let room = record::room(&with(""));
    assert_eq!(room, RECORD - MOST_BESIDE);
    assert!(room >= LEAST_TEXT);
    let text: &str = "t".repeat(room).leak();
    assert_eq!(record::encode(&with(text), &mut to), Ok(RECORD));
    assert_eq!(record::decode(&to), Ok(with(text)));
    let text: &str = "t".repeat(room + 1).leak();
    assert!(record::encode(&with(text), &mut to).is_err());

    // Through the front end, which writes no trace, with everything else.
    let (pages, kernel) = (pages(), Stand::default());
    let log = log(&pages, &kernel);
    log.start(&setup(Level::INFO));
    let failed = Failed {
        action: ACTION,
        outcome: Some(u32::MAX),
        ..FAILED
    };
    let line = Line::at(Level::ERROR).event(u32::MAX).date(date());
    log.call(line, &failed, format_args!("{}", "€".repeat(500)));
    let line = Line::at(Level::ERROR).event(1).date(date());
    log.say(line, format_args!("{}", "t".repeat(500)));
    let mut n = 0;
    let round = Reader::default().round(&pages.0[..], 64, |r| {
        let long = r.written.text.len();
        if n == 0 {
            // 31 octets more than with a trace, and cut at a character of 3.
            assert!((room + 31 - 2..=room + 31).contains(&long), "{long}");
            assert_eq!(&*r.written.call.unwrap().action, ACTION);
        } else {
            assert_eq!(long, TEXT);
        }
        assert_eq!(r.written.date, Some(date()));
        n += 1;
    });
    assert_eq!(round.taken, 2);

    // An action that is too long is cut, and isn't the record's end.
    let failed = Failed {
        action: ACTION.repeat(2).leak(),
        ..FAILED
    };
    log.call(Line::at(Level::INFO), &failed, format_args!("x"));
    let mut action = 0;
    Reader::after(2).round(&pages.0[..], 64, |r| {
        action = r.written.call.unwrap().action.len();
    });
    assert_eq!(action, 128);
}

#[test]
fn a_new_run_goes_on_in_the_ring() {
    let (pages, kernel) = (pages(), Stand::default());
    let mut reader = Reader::default();
    for run in 1..=4 {
        let log = log(&pages, &kernel);
        log.start(&Setup {
            run,
            ..setup(Level::ERROR)
        });
        for n in 0..10 {
            info!(log, "{n}");
        }
        let mut first = None;
        let r = reader.round(&pages.0[..], 32, |r| {
            assert_eq!((r.written.run, r.lost), (run, 0));
            first.get_or_insert(r.number);
        });
        assert_eq!((r.taken, first), (10, Some(u64::from(run - 1) * 10 + 1)));
    }
    assert_eq!(value(&pages.1, 0).1, 40, "the counter goes on");
}

/// A log is a static of the program, as `aspis-rt`'s memory will be.
#[test]
fn a_log_can_be_a_static() {
    struct Nothing;
    impl Kernel for Nothing {
        fn now(&self) -> u64 {
            0
        }
        fn offer(&self, _: Level, _: &str) -> bool {
            false
        }
    }
    static RING: [AtomicU64; 128] = [const { AtomicU64::new(0) }; 128];
    static LOG: Log<&[AtomicU64; 128], &[AtomicU64; 128], Nothing> =
        Log::new(&RING, &RING, Nothing);
    info!(LOG, "x");
    assert_eq!(LOG.dropped(), 0);
}

/// What the server's own ring dropped shows it in the kernel's, so that the
/// log service doesn't take it for a copy.
#[test]
fn a_line_that_the_ring_dropped_says_so() {
    use aspis_log::front::copied;
    let (pages, kernel) = (pages(), Stand::default());
    let log = log(&pages, &kernel);
    error!(log, "before the start");
    assert!(log.start(&setup(Level::NOTICE)));
    // Another thread stands in the slot of the first line.
    let slot = aspis_log::ring::SLOT_WORDS;
    let slots = aspis_log::ring::SLOTS as u64;
    pages.0[slot].store((1 + slots) << 1 | 1, SeqCst);
    error!(log, "one");
    error!(log, "two");
    assert_eq!(log.dropped(), 1);
    let lines = kernel.taken();
    let want = ["before the start", "names: (only here) one", "names: two"];
    assert_eq!(lines, want);
    let copies: Vec<_> = lines.iter().map(|l| copied("names", l)).collect();
    assert_eq!(copies, [false, false, true]);
    // Another server's name is none.
    assert!(!copied("name", "names: two"));
    assert!(!copied("", "names: two"));
}
