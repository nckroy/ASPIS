// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How long the slowest questions that are known take, each asked of the tree
//! that it is slowest with (`aspis_test_tree::worlds`), and how long it takes to
//! validate as many templates as a realm may have, which the policy service does
//! before it takes a new schema fragment (ADR 0092, rule 12).
//!
//! It is the boot test `pdp-times`, at two shares of a core, and a part of
//! `pdp-check`'s `slow` on a host. **There is no server here:** the tree is a
//! replica's, read from the stand-in's library in the same process, and the
//! rules answer as they do for the server. The boot test `pdp-sizes` has all of
//! it.
//!
//! The times are the clock's on the wall. Nothing proves that no question is
//! slower.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    time::{Duration, Instant},
};

use aspis_pdp::{At, End, Look, Piece, Rules, serve::Trees};
use aspis_policy::{
    grants::Moment,
    parents::{Directory, Table},
    request::Fault,
    roles::{Managed, Role},
};
use aspis_policy_load::{
    Kind, Schemas,
    tree::{BOUNDS, Statics},
    worst::schemas,
};
use aspis_test_tree::{
    largest::{FOLDER, FOLDERS, THING, folder},
    papers::EARLIEST,
    realm::FRAGMENTS,
    site::Site,
    who::{ITEM, ITEM_TYPE, THING_TYPE},
    worlds::{Method, World},
};
use aspis_tree_replica::{
    Next, Replica, Roots, Time,
    source::{Both, Clock},
};
use aspis_x509::EnterpriseNumber;

/// What measures: a line for people to read, the heap, and the most that one
/// piece of a question may take, or one text's validation.
pub struct Meter<'m> {
    pub say: &'m dyn Fn(&str),
    /// Begins to count anew, and gives the octets that are in use.
    pub start: fn() -> usize,
    /// The most in use since then.
    pub most: fn() -> usize,
    pub piece: Duration,
    pub text: Duration,
}

/// The numbers of templates that one fragment is tried with. The last is
/// `max_templates` of `aspis.policy/1`.
const TEMPLATES: [usize; 3] = [64, 128, 256];

pub fn run(meter: &Meter<'_>) {
    for world in World::SLOW {
        ask(meter, world);
    }
    templates(meter);
}

fn ms(time: Duration) -> String {
    let us = time.as_micros();
    format!("{}.{:03} ms", us / 1_000, us % 1_000)
}

struct Date;

impl Clock for Date {
    fn date(&mut self) -> Option<i64> {
        Some(EARLIEST)
    }
}

/// The clock itself, which keeps the longest time of each kind of piece, and
/// how many there were.
struct Real {
    start: Instant,
    last: Cell<(Piece, Instant)>,
    longest: RefCell<BTreeMap<Piece, (Duration, usize)>>,
}

impl Real {
    fn new() -> Self {
        let start = Instant::now();
        Self {
            start,
            last: Cell::new((Piece::Read, start)),
            longest: RefCell::default(),
        }
    }
}

impl Look for Real {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    fn deadline(&self) -> Option<Duration> {
        None
    }

    fn begins(&self, piece: Piece) {
        let now = Instant::now();
        let (of, since) = self.last.replace((piece, now));
        let mut all = self.longest.borrow_mut();
        let one = all.entry(of).or_default();
        *one = (one.0.max(now - since), one.1 + 1);
    }
}

/// The folders above the thing that the largest question is about.
pub fn folders() -> Table {
    let mut table = Table::new();
    for level in 1..=FOLDERS {
        let parent = (level < FOLDERS).then(|| folder(level + 1));
        let kind = FOLDER;
        table.put(folder(level), &Directory { kind, parent });
    }
    table
}

const ROLE: Role<'static> = Role {
    number: 60_003,
    types: &[
        Managed {
            name: ITEM,
            id: Some(ITEM_TYPE),
        },
        Managed {
            name: THING,
            id: Some(THING_TYPE),
        },
        Managed {
            name: "aspis.policy",
            id: None,
        },
    ],
    may_search: true,
};

/// The node's copy of the world's tree, which a replica read page by page.
fn replica(world: World) -> (Replica<Both<Site, Date>>, Time) {
    let site = Site::of(world, EARLIEST, 1);
    let mut site = site.unwrap_or_else(|e| panic!("{world:?}: no {}", e.0));
    assert!(site.serve(1));
    let world = Both {
        source: site,
        clock: Date,
    };
    let roots = Roots::on_this_node(world, Some(EnterpriseNumber::example()), 1);
    let mut replica = Replica::new(roots, BOUNDS, 1);
    // Its own time, since nothing here waits.
    let mut now = Time(1);
    while replica.decide_on(now).is_err() {
        assert!(now < Time(60_000_000_000), "{:?}", replica.problem());
        now = match replica.step(now) {
            Next::Now => now.after(1_000_000),
            Next::At(at) => at.max(now.after(1_000_000)),
        };
    }
    (replica, now)
}

/// Asks the world's question twice: with an empty cache, and again.
pub fn ask(meter: &Meter<'_>, world: World) {
    let say = meter.say;
    let began = Instant::now();
    let (replica, now) = replica(world);
    let tree = Trees::newest(&replica, now).expect("a tree");
    let read = began.elapsed();
    let schemas = Schemas::whole(tree.records).expect("the schema");
    let statics = Statics::whole(tree.records).expect("the static policies");
    say(&format!(
        "{world:?}: made and read in {}, the policies in {}",
        ms(read),
        ms(began.elapsed() - read)
    ));
    let parents = folders();
    let (method, request) = world.question();
    let mut rules = Rules::new(schemas, statics);
    for time in ["first", "again"] {
        let look = Real::new();
        let at = At {
            records: tree.records,
            epoch: tree.epoch,
            parents: &parents,
            date: Some(Moment {
                seconds: EARLIEST,
                nanos: 0,
            }),
            role: &ROLE,
            look: &look,
        };
        let before = (meter.start)();
        let answer = match method {
            Method::Evaluate => rules.evaluate(&at, &request),
            Method::Evaluations => rules.evaluations(&at, &request),
            Method::SearchSubject => rules.search_subject(&at, &request),
        };
        let took = look.now();
        look.begins(Piece::Read);
        let heap = (meter.most)() - before;
        let all = look.longest.into_inner();
        let pieces: Vec<_> = all
            .iter()
            .map(|(piece, (time, n))| format!("{n} {piece:?} {}", ms(*time)))
            .collect();
        let end = if answer.is_ok() { "" } else { ", at its limit" };
        say(&format!(
            "{world:?}, {time}: {}{end}, {heap} octets of heap; at most {}",
            ms(took),
            pieces.join(", ")
        ));
        // It may end at its limit, on a slow machine.
        match answer {
            Ok(answer) => holds(world, &answer),
            Err(end) => assert_eq!(end, End::Bad(Fault::Limit), "{world:?}"),
        }
        for (piece, (time, _)) in &all {
            assert!(*time <= meter.piece, "{world:?}: {piece:?} took {time:?}");
        }
    }
}

/// Each answer is what the world is made for.
fn holds(world: World, answer: &str) {
    let count = |what: &str| answer.matches(what).count();
    let permits = count("\"decision\":true");
    match world {
        World::Full(_) | World::Chain | World::Stranger | World::Slowest | World::Grants => {
            assert_eq!((permits, count("\"decision\":false")), (0, 1), "{world:?}");
        }
        World::Administrator => assert_eq!(permits, 1),
        World::Page => assert_eq!(count("\"type\":\"aspis.principal\""), 64),
        World::Batch => assert_eq!(permits, 64),
    }
}

/// What the policy service has to do before it takes a fragment: join the
/// schema, and validate every policy and template with it. **How long one text
/// takes goes by the actions that it is about and by the types that they apply
/// to,** so small ones are measured with an ordinary schema and with the slowest.
fn templates(meter: &Meter<'_>) {
    let say = meter.say;
    let read = "aspis::Action::\"org.example.shelf/1/@read\"";
    let ordinary = format!(
        "permit (principal in ?principal, action in [{read}], resource == ?resource) \
         when {{ context.channel == \"local\" }};"
    );
    let any = schemas::template("when { context.channel == \"local\" }");
    let few = FRAGMENTS.map(String::from).to_vec();
    let sets = [
        ("an ordinary schema", few, ordinary, &TEMPLATES[..]),
        ("the slowest schema", schemas::to_validate(), any, &[1]),
    ];
    for (what, texts, small, numbers) in sets {
        let began = Instant::now();
        let joined = Schemas::join(texts.iter().map(|t| &**t)).expect("the schema");
        say(&format!("{what}: joined in {}", ms(began.elapsed())));
        for &n in numbers {
            let began = Instant::now();
            for _ in 0..n {
                assert_eq!(joined.validate(Kind::Template, &small), Ok(()));
            }
            let took = began.elapsed();
            say(&format!("{what}: {n} small templates in {}", ms(took)));
            assert!(took <= meter.text * n as u32, "{n} templates: {took:?}");
        }
        if numbers == [1] {
            slowest(meter, &joined);
        }
    }
}

/// The two texts of each kind that take longest, of those that are known.
fn slowest(meter: &Meter<'_>, joined: &Schemas) {
    let known = schemas::valid().into_iter();
    for (what, kind, text) in known.filter(|(what, ..)| ["numbers", "actions"].contains(what)) {
        let began = Instant::now();
        assert_eq!(joined.validate(kind, &text), Ok(()));
        let took = began.elapsed();
        (meter.say)(&format!(
            "the slowest schema: {what}, {kind:?}, in {}",
            ms(took)
        ));
        assert!(took <= meter.text, "{what}: {took:?}");
    }
}
