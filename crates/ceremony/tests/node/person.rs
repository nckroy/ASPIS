// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A person who answers a ceremony's questions. **They know only what the
//! log says:** each question's number and its facts, which their answer
//! repeats. The answers go to the ceremony's disk between two runs, as they
//! would by another machine.

use std::collections::BTreeMap;

use aspis_ceremony::{
    disk::{Area, Body, read, write},
    run::{End, Stop},
    types,
};
use aspis_object_id::Uuid;
use idl_rt::view::{Bytes, Str};

use super::{Fate, Node, Outcome};

/// How long before and after the present an answer to question 3 is good for,
/// in seconds.
const WINDOW: (i64, i64) = (300, 1_500);

#[derive(Clone)]
pub struct Person {
    pub domain: String,
    pub name: String,
    /// What they think of the clock: the seconds to add.
    pub offset: i64,
    pub go_back: bool,
    /// How wide their window is.
    pub window: (i64, i64),
    /// Their answer to questions 6 and 7.
    pub yes: bool,
    /// Their answer to question 8: the node's authority at the time.
    pub was: Option<Uuid>,
    /// Whether they compare the node's clock with their own when they are
    /// asked for the time, and correct it.
    pub looks_at_the_clock: bool,
    /// Whether an answer about the time is given again at each start.
    pub is_there: bool,
    /// The facts of the answers on the disk.
    facts: BTreeMap<u8, Vec<u8>>,
    /// Which of them is a session for a CRL.
    is_crl: bool,
    /// Every question that they were asked, in order.
    pub asked: Vec<u8>,
}

impl Person {
    pub fn new() -> Self {
        Self {
            domain: "realm.test".into(),
            name: "Test Administrator".into(),
            offset: 0,
            go_back: false,
            window: WINDOW,
            yes: true,
            was: None,
            looks_at_the_clock: false,
            is_there: true,
            facts: BTreeMap::new(),
            is_crl: false,
            asked: Vec::new(),
        }
    }

    pub fn called(domain: &str) -> Self {
        Self {
            domain: domain.into(),
            ..Self::new()
        }
    }

    /// Reads the log of the last run, and answers what it asks.
    pub fn answer(&mut self, node: &mut Node) {
        let asked = questions(&node.log);
        assert!(!asked.is_empty(), "nothing is asked:\n{}", node.told());
        self.is_crl = node.logged("The one answer that can be taken: \"crl\"") || self.is_crl;
        self.asked.extend(asked.keys());
        // An answer that was taken off the disk isn't given again unless it
        // is asked for.
        let on_disk = read(&mut node.usb, Area::Answers).ok().flatten();
        let has_time = on_disk.is_some_and(|body| body.as_answers().unwrap().time.is_some());
        if !has_time {
            self.facts.remove(&3);
        }
        if self.looks_at_the_clock && asked.contains_key(&3) {
            self.compare(node);
        }
        self.facts.extend(asked);
        self.write(node);
    }

    /// The node's clock is shown to them, and they have a better one.
    fn compare(&mut self, node: &Node) {
        let time = node.time.borrow();
        let clock = time.shown(node.now());
        let Some(shown) = clock.time else {
            return;
        };
        self.offset = time.truth(clock.at).seconds() - shown.seconds();
        if self.offset.abs() < 2 {
            self.offset = 0;
        }
        self.go_back = self.offset < 0;
        // The two times must be closer together than what is added.
        self.window = match self.offset.abs() {
            0 => WINDOW,
            offset => (offset.min(1_800) / 8, offset.min(1_800) / 2),
        };
    }

    /// Writes the answers, with a time for now.
    pub fn write(&self, node: &mut Node) {
        let now = node.time.borrow().truth(node.now()).seconds();
        let date = |seconds| types::Date { seconds, nanos: 0 };
        let of = |number: u8| {
            self.facts
                .get(&number)
                .map(|facts| Bytes::Borrowed(&facts[..]))
        };
        let kind = if self.is_crl {
            types::SessionKind::Crl
        } else {
            types::SessionKind::Found
        };
        let answers = types::Answers {
            session: of(1).map(|facts| types::SessionAnswer { facts, kind }),
            name: of(2).map(|facts| types::NameAnswer {
                facts,
                domain: Str::Borrowed(&self.domain),
                again: Str::Borrowed(&self.domain),
            }),
            time: of(3).map(|facts| types::TimeAnswer {
                facts,
                earliest: date(now - self.window.0),
                latest: date(now + self.window.1),
                offset_s: self.offset,
                go_back: self.go_back,
            }),
            administrator: of(4).map(|facts| types::AdministratorAnswer {
                facts,
                name: Str::Borrowed(&self.name),
            }),
            number: of(5).map(|facts| types::NumberAnswer {
                facts,
                number: types::PolicyNumber::Documentation,
            }),
            leftovers: of(6).map(|facts| types::LeftoversAnswer {
                facts,
                yes: self.yes,
            }),
            file: of(7).map(|facts| types::FileAnswer {
                facts,
                yes: self.yes,
            }),
            before: of(8).map(|facts| types::BeforeAnswer {
                facts,
                was: self.was.is_some(),
                authority: self.was.map(|authority| authority.octets()),
            }),
        };
        let body = Body::of_answers(&answers).unwrap();
        write(&mut node.usb, Area::Answers, &body).unwrap();
    }

    /// The clock with their correction wasn't in their window. They look
    /// again.
    pub fn attend_to_time(&mut self, node: &mut Node) {
        if self.looks_at_the_clock {
            self.compare(node);
        }
        self.write(node);
    }

    /// Writes the time anew, if there is one on the disk.
    pub fn write_time(&self, node: &mut Node) {
        if read_time(node) {
            self.write(node);
        }
    }

    /// Whether a time is among the answers on the disk.
    pub fn told_the_time(&self) -> bool {
        self.facts.contains_key(&3)
    }

    /// Runs the ceremony until it asks nothing more, in this boot or later
    /// ones, and gives the last run's end. After a stop the machine starts
    /// again.
    #[track_caller]
    pub fn attend(&mut self, node: &mut Node) -> End {
        let mut told = String::new();
        for _ in 0..12 {
            if self.is_there && self.told_the_time() {
                self.write_time(node);
            }
            let outcome = node.run();
            told = node.told();
            match outcome {
                Outcome::Over(End::Open(_)) => self.answer(node),
                Outcome::Over(End::Stands { ref questions, .. })
                    if self.wants_crl() && !questions.is_empty() =>
                {
                    self.answer(node);
                }
                Outcome::Over(End::Stopped { why, .. }) => {
                    assert!(!matches!(why, Stop::Damaged), "{told}");
                    if let Stop::Outside(_) = why {
                        self.attend_to_time(node);
                        continue;
                    }
                    node.boot();
                }
                Outcome::Over(end) => return end,
                Outcome::Crashed => {}
            }
        }
        panic!("the ceremony never ends:\n{told}");
    }

    fn wants_crl(&self) -> bool {
        self.is_crl
    }

    /// They want a new CRL from a realm that is there.
    pub fn for_a_crl(mut self) -> Self {
        self.is_crl = true;
        self
    }

    /// Runs and answers until a run would ask nothing.
    #[track_caller]
    pub fn prepare(&mut self, node: &mut Node) {
        for _ in 0..4 {
            // It goes no further than the first change.
            node.fates = Box::new(|_, call| match call.changes() {
                true => Fate::Crash {
                    done: false,
                    power: false,
                },
                false => Fate::Well,
            });
            match node.run() {
                Outcome::Crashed => return,
                Outcome::Over(End::Open(_) | End::Stands { .. }) => self.answer(node),
                Outcome::Over(end) => panic!("{end}:\n{}", node.told()),
            }
        }
        panic!("it always asks:\n{}", node.told());
    }
}

fn read_time(node: &mut Node) -> bool {
    let body = read(&mut node.usb, Area::Answers).ok().flatten();
    body.is_some_and(|body| body.as_answers().unwrap().time.is_some())
}

/// The facts of each question in these lines.
pub fn questions(lines: &[String]) -> BTreeMap<u8, Vec<u8>> {
    let mut all: BTreeMap<u8, (usize, Vec<u8>)> = BTreeMap::new();
    for line in lines {
        let Some(rest) = line.strip_prefix("ceremony: question ") else {
            continue;
        };
        let words: Vec<_> = rest.split(' ').collect();
        let [number, "facts", n, "of", count, octets] = words[..] else {
            continue;
        };
        let (n, count): (usize, usize) = (
            n.parse().unwrap(),
            count.strip_suffix(':').unwrap().parse().unwrap(),
        );
        let facts = all.entry(number.parse().unwrap()).or_default();
        facts.0 += 1;
        assert!(facts.0 == n && n <= count, "a piece is missing: {line}");
        facts.1.extend(
            octets
                .as_bytes()
                .chunks(2)
                .map(|octet| u8::from_str_radix(std::str::from_utf8(octet).unwrap(), 16).unwrap()),
        );
    }
    all.into_iter().map(|(n, (_, facts))| (n, facts)).collect()
}
