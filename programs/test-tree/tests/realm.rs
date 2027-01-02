// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The stand-in's realm, as a real reader of it sees it: a node's replica,
//! which checks every certificate, root and record that it gets.
//! `std-programs/pdp-check` asks the policy decision point about the same
//! realm.

use aspis_test_tree::{
    founded,
    papers::{EARLIEST, Keys, Papers},
    site::Site,
    who::{ANN, BOB, BOOK, ENDED, MANY, REALM, TAKEN, WHOLE, one_of_many, person},
    worlds::World,
};
use aspis_tree::{Key, key::ObjectKey};
use aspis_tree_replica::{
    Bounds, Next, Problem, Replica, Roots, Time,
    source::{Both, Clock, Refused, Source},
    tree::Held,
};
use aspis_x509::EnterpriseNumber;

const S: u64 = 1_000_000_000;
const BOUNDS: Bounds = Bounds {
    nodes: 32_768,
    octets: 8 << 20,
};

/// The node's date.
#[derive(Clone, Copy)]
struct Date(i64);

impl Clock for Date {
    fn date(&mut self) -> Option<i64> {
        Some(self.0)
    }
}

type Reader = Replica<Both<Site, Date>>;

/// A replica that is new, on a node with this date.
fn reader(site: Site, date: i64) -> Reader {
    let world = Both {
        source: site,
        clock: Date(date),
    };
    let roots = Roots::on_this_node(world, Some(EnterpriseNumber::example()), 1);
    Replica::new(roots, BOUNDS, 1)
}

/// Lets it work for 60 s of its own time.
fn settle(reader: &mut Reader, now: &mut Time) {
    let end = now.after(60 * S);
    let mut steps = 0;
    while *now < end {
        steps += 1;
        assert!(steps < 10_000, "it never comes to rest");
        match reader.step(*now) {
            Next::Now => *now = now.after(1_000_000),
            Next::At(at) => *now = at.max(now.after(1_000_000)),
        }
    }
}

fn site(run: u64) -> Site {
    Site::new(EARLIEST, run).unwrap()
}

fn epoch(reader: &Reader, now: Time) -> Option<u64> {
    let tree = reader.decide_on(now).ok()?;
    Some(tree.root().body().epoch().get())
}

fn serve(reader: &mut Reader, epoch: u64) {
    let world = reader.roots_mut().world();
    assert!(world.source.serve(epoch));
    reader.changed();
}

#[test]
fn a_replica_reads_each_epoch_and_follows() {
    let mut now = Time(S);
    let mut reader = reader(site(1), EARLIEST);
    settle(&mut reader, &mut now);
    assert_eq!(epoch(&reader, now), None, "nothing is served yet");
    for number in WHOLE..=ENDED {
        serve(&mut reader, number);
        settle(&mut reader, &mut now);
        assert_eq!(epoch(&reader, now), Some(number));
        assert_eq!(reader.problem(), None);
        let tree = reader.decide_on(now).unwrap();
        // The same as what a reader gets that never saw the epochs before.
        let mut other = site(1);
        assert!(other.serve(number));
        let mut fresh = self::reader(other, EARLIEST);
        let mut then = now;
        settle(&mut fresh, &mut then);
        assert_eq!(fresh.decide_on(then).unwrap().root(), tree.root());
        for id in [ANN, BOB, one_of_many(0), one_of_many(MANY - 1)] {
            let held = tree.get(&Key::Principal(id).path()).unwrap();
            assert!(matches!(held, Held::Record(_)), "{id}");
        }
    }
    let (realm, domain) = reader.roots().realm().unwrap();
    assert_eq!((realm, domain.as_str()), (&REALM, "realm.test"));
}

/// A replica reads a realm that the ceremony founded, with the ceremony's
/// records and no others, and follows what changes.
#[test]
fn a_replica_reads_the_realm_that_was_founded() {
    let mut now = Time(S);
    let site = Site::founded(EARLIEST, 1).unwrap();
    assert_eq!(site.last(), founded::DISMISSED);
    let mut reader = reader(site, EARLIEST);
    let has = |reader: &Reader, now, id| {
        let tree = reader.decide_on(now).unwrap();
        matches!(
            tree.get(&Key::Principal(id).path()).unwrap(),
            Held::Record(_)
        )
    };
    for number in founded::BEGUN..=founded::DISMISSED {
        serve(&mut reader, number);
        settle(&mut reader, &mut now);
        assert_eq!(
            (epoch(&reader, now), reader.problem()),
            (Some(number), None)
        );
        assert!(has(&reader, now, founded::ADMINISTRATOR));
        let is_there = has(&reader, now, founded::GUEST);
        assert_eq!(is_there, number >= founded::PEOPLED);
    }
    let epochs = founded::epochs(&Keys::committed().unwrap()).unwrap();
    let of_the_ceremony = 27 + aspis_ceremony::genesis::FRAGMENTS.len();
    assert_eq!(epochs[0].records.len(), of_the_ceremony);
}

/// A reader of a world has all but one page of the second epoch for as long as
/// a test likes, and goes on with the first one's tree until then.
#[test]
fn a_world_is_read_whole_each_time_and_its_last_page_is_held_back() {
    let mut now = Time(S);
    let site = Site::of(World::Batch, EARLIEST, 1).unwrap();
    assert_eq!(site.last(), 2);
    let mut reader = reader(site, EARLIEST);
    serve(&mut reader, 1);
    settle(&mut reader, &mut now);
    assert_eq!(epoch(&reader, now), Some(1));
    let path = Key::Principal(person(1)).path();
    let records = World::Batch.records().unwrap();
    let is_there = |reader: &Reader, now| {
        let tree = reader.decide_on(now).unwrap();
        matches!(tree.get(&path).unwrap(), Held::Record(r) if *r == records[&path])
    };
    assert!(is_there(&reader, now));

    let world = reader.roots_mut().world();
    assert!(world.source.hold_back(2) && !world.source.is_awaited());
    reader.changed();
    settle(&mut reader, &mut now);
    assert!(reader.roots_mut().world().source.is_awaited());
    assert_eq!(epoch(&reader, now), Some(1));
    assert_eq!(reader.problem(), Some(Problem::NoAnswer));

    serve(&mut reader, 2);
    assert!(!reader.roots_mut().world().source.is_awaited());
    settle(&mut reader, &mut now);
    assert_eq!((epoch(&reader, now), reader.problem()), (Some(2), None));
    assert!(is_there(&reader, now));
    assert!(!reader.roots_mut().world().source.serve(3));
}

/// The policy decision point goes on with a new run of the service, whose
/// papers are of another day.
#[test]
fn a_reader_goes_on_with_the_next_run() {
    let mut now = Time(S);
    let mut reader = reader(site(1), EARLIEST);
    serve(&mut reader, TAKEN);
    settle(&mut reader, &mut now);
    assert_eq!(epoch(&reader, now), Some(TAKEN));

    let next = Site::new(EARLIEST + 60, 2).unwrap();
    reader.roots_mut().world().source = next;
    settle(&mut reader, &mut now);
    // It serves nothing yet, and the tree is still good for a while.
    assert_eq!(epoch(&reader, now), Some(TAKEN));
    serve(&mut reader, ENDED);
    settle(&mut reader, &mut now);
    assert_eq!((epoch(&reader, now), reader.problem()), (Some(ENDED), None));
}

/// A boot test must not stop working on a day.
#[test]
fn it_works_until_the_roots_certificate_ends() {
    for date in [EARLIEST, 1_830_400_000, 2_300_000_000] {
        let mut now = Time(S);
        let mut site = Site::new(date, 1).unwrap();
        assert!(site.serve(1));
        let mut reader = reader(site, date);
        settle(&mut reader, &mut now);
        assert_eq!(epoch(&reader, now), Some(1), "at {date}");
    }
}

#[test]
fn without_the_example_number_nobody_reads_it() {
    let mut now = Time(S);
    let mut site = site(1);
    assert!(site.serve(1));
    let world = Both {
        source: site,
        clock: Date(EARLIEST),
    };
    let roots = Roots::on_this_node(world, None, 1);
    let mut reader = Replica::new(roots, BOUNDS, 1);
    settle(&mut reader, &mut now);
    assert_eq!(epoch(&reader, now), None);
    assert_eq!(reader.problem(), Some(Problem::NoNumber));
}

#[test]
fn it_answers_as_the_interface_says() {
    let mut site = site(1);
    let book = Key::Head(ObjectKey::of(&BOOK)).path();
    // Before it serves anything there is no root, and nobody can read.
    let newest = site.newest().unwrap();
    assert_eq!((newest.root, newest.current), (None, false));
    assert_eq!(site.trust().unwrap_err(), Refused::NotNow);
    assert_eq!(site.list(1, None).unwrap_err(), Refused::NotNow);
    assert_eq!(site.prove(&book).unwrap_err(), Refused::NotNow);

    assert!(!site.serve(ENDED + 1));
    assert!(site.serve(2));
    assert!(site.newest().unwrap().current);
    // The tree is the newest alone. The log has every epoch so far.
    assert_eq!(site.list(1, None).unwrap_err(), Refused::Moved(2));
    assert_eq!(site.record(3, &book, 0).unwrap_err(), Refused::Moved(2));
    assert!(site.changes(1, 0).unwrap().length > 8_192, "several parts");
    assert!(site.changes(2, 0).is_ok());
    assert_eq!(site.changes(3, 0).unwrap_err(), Refused::Moved(2));
    assert_eq!(site.changes(0, 0).unwrap_err(), Refused::Gone);
    assert!(site.list(2, None).unwrap().more, "several pages");
    let proved = site.prove(&book).unwrap();
    assert_eq!(proved.epoch, 2);
    assert_eq!(
        proved.record.unwrap(),
        site.record(2, &book, 0).unwrap().octets
    );
}

/// Each run has a list with a number of its own. A reader looks at the papers
/// again when that changes.
#[test]
fn each_run_has_papers_of_its_own() {
    let keys = Keys::committed().unwrap();
    let [one, two] = [1, 2].map(|run| Papers::signed(&keys, EARLIEST, run).unwrap());
    assert_eq!((one.crl_number, two.crl_number), (1, 2));
    assert_ne!(one.tree, two.tree);
    assert!(Papers::signed(&keys, i64::MIN, 1).is_err());
}

/// The boot test of the name service has directories of the founder's
/// authority, which its table says in hexadecimal (C39a).
#[test]
fn the_founders_authority_is_in_the_boot_tests_table() {
    let authority = founded::founder().unwrap().authority().octets();
    let digits: String = authority.iter().map(|o| format!("{o:02x}")).collect();
    let table = include_str!("../../../tools/boot-manifest/src/test_people.rs");
    let row = format!("pub const FOUNDER: &str = \"{digits}\";");
    assert!(table.contains(&row), "{row}");
}
