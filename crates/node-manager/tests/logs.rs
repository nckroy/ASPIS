// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The search of the kernel's log ring: what fits, the pages, what is lost
//! while somebody reads, and that nothing that a client says does harm.

#[allow(dead_code)] // The other test file uses the rest.
mod common;

use aspis_boot::badge::Writer;
use aspis_interfaces::aspis::{
    kernel::log_ring::v1::types::Level as Rung,
    node::v1::{
        self as node,
        consts::{MAX_LINES, MAX_NAME, MAX_TEXT},
        errors::Error,
        methods as m,
        types::{Date, Level, Line, Place},
    },
};
use aspis_node_manager::logs::{MOST_READ, Names, Page, Search};
use aspis_session::{Session, testing::Thread};
use common::*;
use idl_rt::view::{IntoOwned, Str};

/// The ring's lines are a second apart, from the count 0 on.
fn date(at: u64) -> Date {
    Date {
        seconds: START + (at / 1_000) as i64,
        nanos: 0,
    }
}

fn names() -> Vec<String> {
    ["memory", "names", "time"].map(String::from).to_vec()
}

/// What a search asks for.
#[derive(Clone, Default, Debug)]
struct Wanted {
    writer: Option<&'static str>,
    level: Option<Level>,
    since: Option<Date>,
}

/// Runs `with` on a search of a node that has a date.
fn searches<T>(wanted: &Wanted, with: impl FnOnce(&Search<'_>) -> T) -> T {
    let names = names();
    with(&Search {
        writer: wanted.writer,
        level: wanted.level,
        since: wanted.since.clone(),
        names: Names(&names),
        date: &|at| Some(date(at)),
    })
}

fn text(l: &Line<'_>) -> String {
    l.text.to_string()
}

/// All pages of a search, and how many lines each has.
fn all(paper: &Shared, wanted: &Wanted, last: u16) -> (Vec<Line<'static>>, Vec<usize>, u64) {
    searches(wanted, |search| {
        let mut ring = paper.clone();
        let (mut lines, mut lens, mut lost) = (Vec::new(), Vec::new(), 0);
        let mut page = search.newest(&mut ring, last).unwrap();
        for _ in 0..1_000 {
            lens.push(page.lines.len());
            lines.append(&mut page.lines);
            lost += page.lost;
            match page.next {
                Some(place) => page = search.from(&mut ring, &place).unwrap(),
                None => return (lines, lens, lost),
            }
        }
        panic!("the pages never end");
    })
}

#[test]
fn a_lines_parts() {
    let paper = Shared::default();
    paper.write(None, Rung::DEBUG, "a core is online");
    paper.write(Some(1), Rung::INFO, "ready");
    paper.write(Some(9), Rung::NOTICE, "no entry has this place");
    for writer in [
        Writer::RootServer,
        Writer::Monitor,
        Writer::LastBoot,
        Writer::Programs(7),
    ] {
        paper.write(None, Rung::WARNING, "starts");
        let badge = writer.badge().unwrap();
        let mut paper = paper.0.borrow_mut();
        paper.ring.back_mut().unwrap().tag = format!("user:{badge:x}");
    }
    for (tag, level) in [
        ("user:", Rung::ERROR),
        ("user:zz", Rung::PANIC),
        ("", Rung(9)),
    ] {
        paper.write(None, level, "x");
        paper.0.borrow_mut().ring.back_mut().unwrap().tag = tag.into();
    }
    let (lines, lens, lost) = all(&paper, &Wanted::default(), u16::MAX);
    assert_eq!((lens, lost), (vec![10], 0));
    let nine = tag(9);
    let of = |l: &Line<'_>| (l.writer.to_string(), l.level);
    let want = [
        ("kernel", Level::DEBUG),
        ("names", Level::INFO),
        (&*nine, Level::NOTICE),
        ("root-server", Level::WARNING),
        ("root-server", Level::WARNING),
        ("root-server", Level::WARNING),
        ("programs", Level::WARNING),
        ("user:", Level::ERROR),
        ("user:zz", Level::PANIC),
        ("kernel", Level::PANIC),
    ];
    let want = want.map(|(w, l)| (w.to_string(), l));
    assert_eq!(lines.iter().map(of).collect::<Vec<_>>(), want);
    assert_eq!(text(&lines[1]), "ready");
    let times: Vec<_> = lines.iter().map(|l| l.time.clone().unwrap()).collect();
    assert_eq!(times, (0..10).map(|n| date(n * 1_000)).collect::<Vec<_>>());
}

/// A text is one line, of whole characters, and as long as it may be.
#[test]
fn a_text_moves_no_cursor() {
    let paper = Shared::default();
    paper.write(
        Some(0),
        Rung::INFO,
        "one\ntwo\u{1b}[2J\u{202e}three\u{2028}",
    );
    let long = "é".repeat(MAX_TEXT as usize);
    paper.write(Some(0), Rung::INFO, &long);
    // One octet turns into three.
    let controls = "\u{202e}".repeat(1_000);
    paper.write(Some(0), Rung::INFO, &controls);
    let (lines, ..) = all(&paper, &Wanted::default(), 9);
    assert_eq!(text(&lines[0]), "one two [2J\u{fffd}three ");
    assert_eq!(text(&lines[1]), "é".repeat(MAX_TEXT as usize / 2));
    assert_eq!(text(&lines[2]).len(), MAX_TEXT as usize / 3 * 3);

    // A writer's name that is too long is cut.
    let long = [format!("{}é", "n".repeat(MAX_NAME as usize - 1))];
    let search = Search {
        writer: None,
        level: None,
        since: None,
        names: Names(&long),
        date: &|_| None,
    };
    let page = search.newest(&mut paper.clone(), 1).unwrap();
    assert_eq!(&*page.lines[0].writer, "n".repeat(MAX_NAME as usize - 1));
    assert_eq!(page.lines[0].time, None);
}

/// The plain way: every line that fits, then the last of them.
fn plainly(paper: &Shared, wanted: &Wanted, last: usize) -> Vec<String> {
    let names = names();
    let paper = paper.0.borrow();
    let fits = paper.ring.iter().filter(|w| {
        let writer = Names(&names).of(&w.tag);
        let level = [5, 9, 10, 13, 17, 21][usize::from(w.level.0)];
        wanted.writer.is_none_or(|name| name == writer)
            && wanted.level.is_none_or(|l| level >= l.0)
            && wanted
                .since
                .as_ref()
                .is_none_or(|s| date(w.at).seconds >= s.seconds)
    });
    let texts: Vec<_> = fits.map(|w| w.text.clone()).collect();
    texts[texts.len().saturating_sub(last)..].to_vec()
}

/// A small generator (splitmix64), so that a run repeats.
struct Seeded(u64);

impl Seeded {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ z >> 31) % n
    }
}

fn random_ring(r: &mut Seeded, lines: u64) -> Shared {
    let paper = Shared::default();
    for n in 0..lines {
        let entry = r.below(4).checked_sub(1).map(|e| e as usize);
        let level = Rung(r.below(6) as u8);
        paper.write(entry, level, &format!("line {n}"));
    }
    // It begins anywhere.
    let gone = r.below(lines / 2 + 1);
    paper.0.borrow_mut().ring.drain(..gone as usize);
    paper
}

fn random_wanted(r: &mut Seeded) -> Wanted {
    let writers = [None, None, Some("kernel"), Some("names"), Some("nobody")];
    let levels = [
        None,
        Some(Level::DEBUG),
        Some(Level::WARNING),
        Some(Level(11)),
    ];
    let since = [None, Some(date(r.below(200) * 1_000))];
    Wanted {
        writer: writers[r.below(5) as usize],
        level: levels[r.below(4) as usize],
        since: since[r.below(2) as usize].clone(),
    }
}

/// The nightly's `KSCHED_RUNS_SCALE` multiplies them.
fn runs() -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").map_or(1, |s| s.parse().expect("a number"));
    2_000 * scale
}

/// On a ring that nobody writes to, the pages together have what the plain way
/// finds, each is full but the last, and nothing is lost.
#[test]
fn the_pages_are_the_newest_lines_that_fit() {
    let mut r = Seeded(1);
    for run in 0..runs() {
        let lines = r.below(200);
        let paper = random_ring(&mut r, lines);
        let wanted = random_wanted(&mut r);
        let last = [0, 1, 5, 32, 33, 64, 100, 10_000][r.below(8) as usize];
        let (got, lens, lost) = all(&paper, &wanted, last);
        let want = plainly(&paper, &wanted, last.into());
        let got: Vec<_> = got.iter().map(text).collect();
        assert_eq!(got, want, "run {run}: {wanted:?}, last {last}");
        assert_eq!(lost, 0, "run {run}");
        let (end, full) = lens.split_last().unwrap();
        assert!(full.iter().all(|n| *n == MAX_LINES as usize), "{lens:?}");
        assert!(*end > 0 || full.is_empty(), "an empty page: {lens:?}");
    }
}

/// **Others write while somebody reads.** What the pages have are lines of the
/// ring as it was at the first question, in order and once each, and never
/// what came later. Each that is missing is counted as lost.
#[test]
fn what_is_overwritten_is_counted() {
    let mut r = Seeded(2);
    let (mut seen, mut whole) = (0, 0);
    for run in 0..runs() {
        let before = random_ring(&mut r, 150);
        let wanted = random_wanted(&mut r);
        let last = [5, 40, 1_000][r.below(3) as usize];
        let want = plainly(&before, &wanted, last.into());
        let (newest, count) = {
            let paper = before.0.borrow();
            (paper.ring.back().unwrap().number, paper.ring.len() as u64)
        };
        let new: Vec<_> = (1..=r.below(count + 20))
            .map(|n| Written {
                number: newest + n,
                at: (newest + n) * 1_000,
                level: Rung::ERROR,
                tag: tag(1),
                text: "new".into(),
            })
            .collect();
        let after = r.below(3 * count) as u32;
        before.0.borrow_mut().busy = Some((after, new));
        let (got, _, lost) = all(&before, &wanted, last);
        // Lines that were written while the first question read the ring are
        // part of what it finds.
        let got: Vec<_> = got.iter().map(text).filter(|t| t != "new").collect();
        let mut from = want.iter();
        let extra = got
            .iter()
            .filter(|t| !from.by_ref().any(|w| w == *t))
            .count();
        assert_eq!(extra, 0, "run {run}: {got:?} isn't part of {want:?}");
        let missing = (want.len() - got.len()) as u64;
        // New lines may have pushed older ones out of the newest `last`.
        if after > count as u32 {
            assert!(lost >= missing, "run {run}: {missing} missing, {lost} lost");
            assert!(lost <= count + 20, "run {run}: {lost} lost");
        }
        seen += u32::from(lost > 0);
        whole += u32::from(lost == 0);
    }
    assert!(
        seen > 200 && whole > 200,
        "{seen} runs with a loss, {whole} without"
    );
}

/// Exactly as many as are missing: lines 0 to 99, of which 0 to 69 go between
/// the first page and the second.
#[test]
fn how_many_are_lost_between_two_pages() {
    let paper = Shared::default();
    for n in 0..100 {
        paper.write(Some(0), Rung::INFO, &format!("line {n}"));
    }
    searches(&Wanted::default(), |search| {
        let mut ring = paper.clone();
        let first = search.newest(&mut ring, 100).unwrap();
        assert_eq!((first.lines.len(), first.lost), (32, 0));
        let place = first.next.unwrap();
        assert_eq!((place.line, place.until), (32, 99));
        paper.0.borrow_mut().ring.drain(..70);
        paper.write(Some(0), Rung::INFO, "new");
        let second = search.from(&mut ring, &place).unwrap();
        assert_eq!((second.lines.len(), second.lost), (30, 38));
        assert_eq!(text(&second.lines[0]), "line 70");
        assert_eq!(second.next, None);
        // What is lost behind the last isn't the search's.
        for _ in 0..20 {
            paper.write(Some(0), Rung::INFO, "newer");
        }
        paper.0.borrow_mut().ring.drain(..40);
        let gone = search.from(&mut ring, &place).unwrap();
        assert_eq!((gone.lines.len(), gone.lost, gone.next), (0, 68, None));
        paper.0.borrow_mut().ring.clear();
    });
}

/// Lines 0 to 99, of which the first ten are another's. `count` new ones come
/// after `reads` reads, and take the place of the oldest.
fn overtaken(reads: u32, count: u64) -> Shared {
    let paper = Shared::default();
    for n in 0..100 {
        paper.write(Some(usize::from(n < 10)), Rung::INFO, &format!("line {n}"));
    }
    let new = (100..100 + count).map(|number| Written {
        number,
        at: number * 1_000,
        level: Rung::INFO,
        tag: tag(1),
        text: "new".into(),
    });
    let new = new.collect();
    paper.0.borrow_mut().busy = Some((reads, new));
    paper
}

/// What is lost behind the last line of a page is the next page's to say.
#[test]
fn a_loss_is_said_once() {
    // The first question reads all, sees that there is no more, reads the
    // first page, and then looks whether there is another.
    let paper = overtaken(100 + 1 + 32, 50);
    searches(&Wanted::default(), |search| {
        let mut ring = paper.clone();
        let first = search.newest(&mut ring, 100).unwrap();
        assert_eq!((first.lines.len(), first.lost), (32, 0));
        let second = search.from(&mut ring, &first.next.unwrap()).unwrap();
        assert_eq!((second.lines.len(), second.lost), (32, 18));
        assert_eq!(text(&second.lines[0]), "line 50");
    });
}

/// Lines that go before the first question got to them are lost too, unless
/// there are enough newer ones.
#[test]
fn a_loss_before_the_first_line() {
    let memorys = Wanted {
        writer: Some("memory"),
        ..Wanted::default()
    };
    for (last, lost) in [(1_000, 20), (71, 20), (70, 0), (5, 0)] {
        let paper = overtaken(10, 30);
        let page = searches(&memorys, |s| s.newest(&mut paper.clone(), last)).unwrap();
        assert_eq!(page.lost, lost, "{last}");
        let first = if lost > 0 { 30 } else { 100 - u64::from(last) };
        assert_eq!(text(&page.lines[0]), format!("line {first}"));
    }
}

/// A search ends, whatever `from` says and however long others write.
#[test]
fn a_made_up_place_does_no_harm() {
    let paper = Shared::default();
    for n in 0..100 {
        paper.write(Some(0), Rung::INFO, &format!("line {n}"));
    }
    let ends = [0, 1, 50, 99, 1_000, u64::MAX - 1, u64::MAX];
    searches(&Wanted::default(), |search| {
        for after in ends {
            for line in ends {
                for until in ends {
                    let place = Place { after, line, until };
                    let page = search.from(&mut paper.clone(), &place).unwrap();
                    assert!(page.lines.len() <= MAX_LINES as usize);
                    assert!(page.lost <= 100, "{place:?}: {page:?}");
                    assert!(page.next.is_none_or(|n| n.after > after), "{place:?}");
                }
            }
        }
    });

    /// A ring that others fill faster than anybody reads.
    struct Endless(usize);
    impl aspis_node_manager::logs::Ring for Endless {
        fn read(
            &mut self,
            after: Option<u64>,
            each: &mut dyn FnMut(&aspis_node_manager::logs::Record<'_>) -> bool,
        ) -> Result<(), aspis_node_manager::logs::Unreadable> {
            let mut number = after.unwrap_or(0);
            loop {
                self.0 += 1;
                number += 1;
                let record = aspis_node_manager::logs::Record {
                    position: number,
                    number,
                    at: 0,
                    level: Rung::INFO,
                    tag: "sched",
                    text: "again",
                };
                if !each(&record) {
                    return Ok(());
                }
            }
        }
    }
    let mut ring = Endless(0);
    let nobody = Wanted {
        writer: Some("nobody"),
        ..Wanted::default()
    };
    let nothing = Page {
        lines: vec![],
        next: None,
        lost: 0,
    };
    let page = searches(&nobody, |s| s.newest(&mut ring, 9)).unwrap();
    assert_eq!((page, ring.0), (nothing.clone(), MOST_READ));
    let place = Place {
        after: 0,
        line: 1,
        until: u64::MAX,
    };
    let page = searches(&nobody, |s| s.from(&mut ring, &place)).unwrap();
    assert_eq!((page, ring.0), (nothing, 2 * MOST_READ));
    let all = searches(&Wanted::default(), |s| s.newest(&mut ring, 40)).unwrap();
    assert_eq!(all.lines.len(), MAX_LINES as usize);
}

// ---- Through the server -----------------------------------------------------

type Client = node::Client<Session<'static, Thread>>;
type Got = (Vec<Line<'static>>, Option<Place>, u64);

fn asks(c: &mut Client, last: u16, wanted: &Wanted, from: Option<Place>) -> Result<Got, u16> {
    let req = m::logs::Request {
        last,
        writer: wanted.writer.map(Str::from),
        level: wanted.level,
        since: wanted.since.clone(),
        from,
        unknown_: u(),
    };
    let r = c.logs(&ASK, req).map_err(|e| match e.app() {
        Some(e) => e.code(),
        None => panic!("{e:?}"),
    })?;
    let lines = r.lines.iter().map(IntoOwned::into_owned).collect();
    Ok((lines, r.next, r.lost))
}

fn code(e: Error<'_>) -> u16 {
    e.code()
}

/// The longest page there can be goes through, and a second question goes on
/// behind it.
#[test]
fn the_longest_lines_over_the_wire() {
    let mut w = World::new();
    let long = "x".repeat(MAX_TEXT as usize);
    for _ in 0..40 {
        w.paper.write(Some(0), Rung::INFO, &long);
    }
    w.node.pass(3_000);
    let mut c = w.may(&["logs"]);
    let wanted = Wanted {
        writer: Some("memory"),
        level: Some(Level::INFO),
        since: None,
    };
    let (lines, next, lost) = asks(&mut c, 100, &wanted, None).unwrap();
    assert_eq!((lines.len(), lost), (32, 0));
    assert!(
        lines
            .iter()
            .all(|l| *l.text == *long && *l.writer == *"memory")
    );
    assert_eq!(lines[1].time, Some(date(1_000)));
    let (lines, next, _) = asks(&mut c, 0, &wanted, next).unwrap();
    assert_eq!((lines.len(), next), (8, None));
    // The names were asked for once.
    let came = w.came();
    let names = came.iter().filter(|c| c.starts_with("status")).count();
    assert_eq!(names, 1, "{came:?}");
}

/// Without a date a line has none, and nobody can say what is newer than one.
#[test]
fn a_log_without_a_date() {
    use node::errors::detail::{NoAnswer, NoDate};

    let mut w = World::new();
    w.paper.write(None, Rung::INFO, "a line");
    w.script.borrow_mut().has_date = false;
    let mut c = w.may(&["logs"]);
    c.channel.set_auto_retries(0);
    let (lines, ..) = asks(&mut c, 9, &Wanted::default(), None).unwrap();
    assert_eq!((lines.len(), &lines[0].time), (1, &None));
    let since = Wanted {
        since: Some(date(0)),
        ..Wanted::default()
    };
    let none = code(Error::NoDate(NoDate { unknown_: u() }));
    assert_eq!(asks(&mut c, 9, &since, None), Err(none));
    w.script.borrow_mut().has_date = true;
    assert_eq!(asks(&mut c, 9, &since, None).unwrap().0.len(), 1);
    // And one that can't be read is no answer.
    w.paper.0.borrow_mut().is_broken = true;
    let silent = code(Error::NoAnswer(NoAnswer { unknown_: u() }));
    assert_eq!(asks(&mut c, 9, &Wanted::default(), None), Err(silent));
}
