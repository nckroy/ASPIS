// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The stored forms, octet by octet, and what is no state, link or entry.
//! The fuzz target `authz-state` has a reader of its own to compare with.

mod common;

use aspis_authz::{
    limits::*,
    log::{Entry, HEAD, Head, Link, LogError, Segment},
    service::Phase,
    state::{HEADER, Header, State, StateError, Used},
    world::SECOND,
};
use aspis_crypto::hash::sha3_256;
use common::{
    model::*,
    papers::*,
    records::*,
    sim::{Cheap, authority},
};

/// A life with three entries in its log.
fn life() -> Life<Cheap> {
    let mut life = Life::founded(1, cheap(TREE));
    let person = |n| Ask::put(person_path(n), person_record(n, true), None);
    life.make(&REGISTRY, &Asks::new([person(1), person(2)]));
    let mark = Ask::Revoke(person_path(1).octets().to_vec());
    life.make(&REGISTRY, &Asks::new([mark]));
    life
}

fn pages(life: &Life<Cheap>) -> Vec<[u8; PAGE]> {
    let sim = life.machine.look();
    let file = &sim.durable[&sim.state_id()];
    (0..15).map(|n| *file.page(n)).collect()
}

fn hash(part: u8, octets: &[u8]) -> [u8; 32] {
    sha3_256(&[b"aspis.authz.state/1", &[part][..], octets].concat())
}

#[test]
fn the_header_has_each_field_at_its_place() {
    let life = life();
    let pages = pages(&life);
    let state = life.machine.look().durable_state().unwrap();
    let realm = state.realm.unwrap();
    let page = &pages[0];
    assert_eq!(page[..11], *b"ASPISAZS\0\x01\x02");
    assert_eq!(page[16..48], state.ids.nodes.octets());
    assert_eq!(page[48..80], state.ids.records.octets());
    assert_eq!(page[80..112], state.ids.links.octets());
    assert_eq!(page[112..144], state.ids.public.octets());
    assert_eq!(page[144..176], hash(1, &pages[1]));
    assert_eq!(page[176..208], hash(2, &pages[2]));
    let rows = [pages[3], pages[4]].concat();
    assert_eq!(page[208..240], hash(3, &rows[..64 * 80]));
    assert_eq!(page[240..272], hash(4, &pages[5][..40]));
    assert_eq!(page[272..280], [0, 0, 0, 1, 0, 0, 0, 0]);
    assert_eq!(page[280..312], common::records::realm().octets());
    assert_eq!(page[312..320], 1u64.to_be_bytes());
    assert_eq!(page[320..352], sha3_256(TREE_CER));
    assert_eq!(page[352], 1);
    let top = realm.top.unwrap();
    assert_eq!(page[360..392], top.hash.octets());
    assert_eq!(page[392..400], top.at.0.to_be_bytes());
    assert_eq!(page[400..408], 3u64.to_be_bytes());
    assert_eq!(page[408..416], 3u64.to_be_bytes());
    assert_eq!(page[416..448], realm.newest.hash.octets());
    assert_eq!(page[448..488], [0; 40]);
    // The root's and the tree's certificate and the CRL, of the eight kinds.
    let files = [
        (0u32, ROOT_CER),
        (12_288, TREE_CER),
        (0, &[]),
        (0, &[]),
        (0, &[]),
        (98_304, EMPTY_CRL),
        (0, &[]),
        (0, &[]),
    ];
    let sim = life.machine.look();
    for ((at, octets), row) in files.into_iter().zip(page[488..552].chunks(8)) {
        let len = octets.len() as u32;
        assert_eq!(row, [at.to_be_bytes(), len.to_be_bytes()].concat());
        let stored = sim.durable[&state.ids.public].get(at.into(), octets.len());
        assert_eq!(stored, octets);
    }
    drop(sim);
    let body = realm.body.octets();
    assert_eq!(page[552..554], (body.len() as u16).to_be_bytes());
    assert_eq!(page[554..554 + body.len()], body);
    assert_eq!(page[760..816], [0; 56]);
    assert_eq!(page[816..848], hash(0, &page[..816]));
    assert!(page[HEADER..].iter().all(|o| *o == 0));
    // The first slot's bit is the most significant of the first octet.
    let used = |n: u32| pages[1][n as usize / 8] >> (7 - n % 8) & 1 == 1;
    assert!((0..NODES).all(|n| used(n) == state.nodes.is_used(n)));
    // And it is read back as it was.
    assert_eq!(State::from_pages(&pages).as_ref(), Ok(&state));
}

#[test]
fn no_field_of_a_header_may_be_anything() {
    let page = pages(&life())[0];
    let good: [u8; HEADER] = page[..HEADER].try_into().unwrap();
    assert!(Header::decode(&good).is_ok());
    // An octet that is wrong shows in the hash.
    for at in (0..HEADER).filter(|at| !(8..10).contains(at)) {
        let mut bad = good;
        bad[at] ^= 1;
        let e = Header::decode(&bad).unwrap_err();
        assert!(matches!(e, StateError::Damaged(_)), "{at}");
    }
    // And with a right hash, in the field itself.
    let with = |change: &dyn Fn(&mut [u8])| {
        let mut header = good;
        change(&mut header[..816]);
        let right = hash(0, &header[..816]);
        header[816..].copy_from_slice(&right);
        Header::decode(&header)
    };
    assert!(with(&|_| {}).is_ok());
    for (at, value) in [
        (10, 0), // the kind
        (10, 1), // no realm, with fields of one
        (10, 4),
        (11, 1),              // reserved
        (276, 1),             // reserved
        (274, 5),             // more branches than there is room for
        (281, good[281] ^ 1), // another realm than the body's
        (352, 0),             // no top, with fields of one
        (352, 2),
        (353, 1),             // reserved
        (361, good[361] ^ 1), // another tree than the body's
        (397, 1),             // a slot past the last
        (407, 0),             // the body's link
        (407, 4),
        (415, 0), // the newest link's number
        (415, 2),
        (417, good[417] ^ 1), // the newest link
        (455, good[455] ^ 1), // a folded number without its link
        (460, good[460] ^ 1), // a folded link without its number
        (507, good[507] ^ 1), // a public file of no octets, and not at 0
        (492, 1),             // one that is too long
        (552, 1),             // the body's length
        (553, 7),
        (555, good[555] ^ 1), // the body
        (759, 1),             // reserved
    ] {
        let old = good[at];
        assert_ne!(old, value, "{at} is so already");
        let e = with(&|h| h[at] = value);
        assert!(matches!(e, Err(StateError::Damaged(_))), "{at}: {e:?}");
    }
    for format in [[0, 0], [0, 2], [255, 255]] {
        let e = with(&|h| h[8..10].copy_from_slice(&format));
        let number = u16::from_be_bytes(format);
        assert_eq!(e.unwrap_err(), StateError::Format(number));
    }
    // These may be: a restored disk, another CRL's number, a certificate, and
    // a newest link that made no epoch. A start compares that with the log.
    for (at, value) in [(10, 3), (319, 9), (320, 9), (407, 2)] {
        assert!(with(&|h| h[at] = value).is_ok(), "{at}");
    }
    // And what is used of the shares of the log, each at its place.
    let numbers: Vec<u8> = (1..=14u32).flat_map(u32::to_be_bytes).collect();
    let header = with(&|h| h[760..816].copy_from_slice(&numbers)).unwrap();
    let used = |n: u32| Used {
        contents: 2 * n + 1,
        links: 2 * n + 2,
    };
    assert_eq!(header.shares, [0, 1, 2, 3, 4, 5, 6].map(used));
    assert_eq!(header.encode()[760..816], numbers);
    // Without a realm there is no log.
    let new = Life::<Cheap>::new(1, cheap(TREE));
    let mut none: [u8; HEADER] = pages(&new)[0][..HEADER].try_into().unwrap();
    none[815] = 1;
    let right = hash(0, &none[..816]);
    none[816..].copy_from_slice(&right);
    assert!(Header::decode(&none).is_err());
}

#[test]
fn a_state_is_of_one_piece() {
    let good = pages(&life());
    assert!(State::from_pages(&good).is_ok());
    assert!(State::from_pages(&good[..14]).is_err());
    assert!(State::from_pages(&[]).is_err());
    // An octet of each part, and none of what isn't used.
    for (page, at, used) in [
        (1, 0, true),
        (2, PAGE - 1, true),
        (3, 0, true),
        (4, 64 * 80 - PAGE - 1, true),
        (5, 39, true),
        (4, PAGE - 1, false),
        (5, 40, false),
        (14, 0, false),
    ] {
        let mut bad = good.clone();
        bad[page][at] ^= 1;
        assert_eq!(State::from_pages(&bad).is_err(), used, "{page} {at}");
    }
    // Parts of another state of the same service have other hashes.
    let mut life = life();
    let person = Ask::put(person_path(3), person_record(3, true), None);
    life.make(&REGISTRY, &Asks::new([person]));
    let later = pages(&life);
    for page in 1..4 {
        let mut mixed = good.clone();
        mixed[page] = later[page];
        assert!(State::from_pages(&mixed).is_err(), "{page}");
    }
}

fn link() -> Link {
    let life = life();
    let sim = life.machine.look();
    let ids = sim.durable_state().unwrap().ids;
    let octets = sim.durable[&ids.links].get(128, 128);
    Link::decode(&octets.try_into().unwrap()).unwrap()
}

#[test]
fn a_links_fields() {
    let link = link();
    let good = link.encode();
    assert_eq!(good[..2], [1, 1]);
    assert_eq!(good[2..4], link.who_len.to_be_bytes());
    assert_eq!(good[4..8], link.what_len.to_be_bytes());
    assert_eq!(good[8..12], link.at.to_be_bytes());
    assert_eq!(good[12..16], [0; 4]);
    assert_eq!(good[16..24], 2u64.to_be_bytes());
    assert_eq!(good[24..32], 2u64.to_be_bytes());
    assert_eq!(good[32..64], link.what.octets());
    assert_eq!(good[64..96], link.who.octets());
    assert_eq!(good[96..], link.link.octets());
    assert_eq!(Link::decode(&good), Ok(link));
    let with = |at: usize, octets: &[u8]| {
        let mut bad = good;
        bad[at..at + octets.len()].copy_from_slice(octets);
        Link::decode(&bad)
    };
    for (at, octets, want) in [
        (0, &[0][..], LogError::Version),
        (0, &[2], LogError::Version),
        (1, &[0], LogError::Kind),
        (1, &[6], LogError::Kind),
        (2, &[0, 0], LogError::Field),
        (4, &[0; 4], LogError::Field),
        (4, &[0, 8, 0, 1], LogError::Field),
        (8, &[0, 8, 0, 0], LogError::Field),
        (12, &[1], LogError::Field),
        (16, &[0; 8], LogError::Field),
        (24, &[0; 8], LogError::Field),
    ] {
        assert_eq!(with(at, octets), Err(want), "{at}");
    }
    // It ends just where its segment does, and no later.
    let last = SEGMENT - link.entry_len() as u32;
    assert!(with(8, &last.to_be_bytes()).is_ok());
    assert!(with(8, &(last + 1).to_be_bytes()).is_err());
}

#[test]
fn an_entrys_fields() {
    let life = life();
    let link = link();
    let sim = life.machine.look();
    let state = sim.durable_state().unwrap();
    let (_, segment) = state.segment_of(2).unwrap();
    let good = sim.durable[&segment.id].get(link.at.into(), link.entry_len() as usize);
    let entry = Entry::decode(&good).unwrap();
    let head: [u8; HEAD] = good[..HEAD].try_into().unwrap();
    assert_eq!(Head::decode(&head), Ok(entry.head));
    assert_eq!(entry.head.encode(), head);
    assert_eq!(good[..4], link.encode()[..4]);
    assert_eq!(good[4..8], link.what_len.to_be_bytes());
    assert_eq!(good[8..16], 2u64.to_be_bytes());
    assert_eq!(good[16..32], entry.head.what_salt);
    assert_eq!(good[32..48], entry.head.who_salt);
    let what = HEAD + link.what_len as usize;
    assert_eq!(
        (entry.what_octets, entry.who_octets),
        good[HEAD..].split_at(what - HEAD)
    );
    assert_eq!(&*entry.who.label, "registry");
    assert_eq!((entry.what_hash(), entry.who_hash()), (link.what, link.who));

    let with = |at: usize, value: u8| {
        let mut bad = good.clone();
        bad[at] = value;
        Entry::decode(&bad).map(|_| ())
    };
    assert_eq!(with(0, 2), Err(LogError::Version));
    assert_eq!(with(1, 9), Err(LogError::Kind));
    // It says that it is of another kind than *what* is.
    assert_eq!(with(1, 2), Err(LogError::Part));
    assert_eq!(with(15, 0), Err(LogError::Field));
    assert_eq!(with(3, good[3] ^ 1), Err(LogError::Length));
    assert_eq!(with(7, good[7] ^ 1), Err(LogError::Length));
    assert_eq!(with(HEAD, 0xff), Err(LogError::Part));
    // Any other salt is a salt.
    assert_eq!(with(16, good[16] ^ 1), Ok(()));
    for len in 0..good.len() {
        assert!(Entry::decode(&good[..len]).is_err(), "{len}");
    }
    assert!(Entry::decode(&[&good[..], &[0]].concat()).is_err());
}

#[test]
fn a_segments_row() {
    let segment = Segment {
        id: object(1),
        octets: 100,
        first: 3,
        last: 5,
        dates: Some((7, 9)),
        undated: true,
    };
    let good = segment.encode();
    assert_eq!(good[..8], [1, 3, 0, 0, 0, 0, 0, 100]);
    assert_eq!(good[8..40], [3u64, 5, 7, 9].map(u64::to_be_bytes).concat());
    assert_eq!(good[40..72], object(1).octets());
    assert_eq!(good[72..], [0; 8]);
    assert_eq!(Segment::decode(&good), Ok(Some(segment)));
    assert_eq!(Segment::decode(&[0; 80]), Ok(None));
    let with = |at: usize, value: u8| {
        let mut bad = good;
        bad[at] = value;
        Segment::decode(&bad)
    };
    assert_eq!(with(0, 2), Err(LogError::Version));
    for (at, value) in [
        (1, 0),
        (1, 2), // no dates, with dates
        (1, 7),
        (2, 1),
        (5, 9), // longer than a segment
        (7, 0),
        (15, 0),
        (15, 6), // it begins after its end
        (72, 1),
    ] {
        assert_eq!(with(at, value), Err(LogError::Field), "{at}");
    }
}

/// The same life goes on, until its log has an entry of every kind but the
/// one that says what was erased.
fn longer(mut life: Life<Cheap>) -> Life<Cheap> {
    assert_eq!(life.new_crl(crl(2)), Ok(4));
    life.machine.sim().signer = cheap(NEXT);
    let person = Ask::put(person_path(3), person_record(3, true), None);
    // The realm keeps its log for a week from now on.
    let days = |days| realm_record(common::records::realm(), days);
    let week = Ask::put(aspis_tree::Key::Realm.path(), days(7), Some(days(365)));
    let done = life.new_key(&Asks::new([person, week]), tree(2, NEXT), crl(3));
    assert_eq!(done, Ok(5));
    // What was revoked is swept.
    life.idle();
    life.check();
    life
}

/// It goes on without anybody, until its log is old, and then as another
/// node's.
fn restored(mut life: Life<Cheap>) -> Life<Cheap> {
    life.machine.sim().now += 9 * 86_400 * SECOND;
    life.idle();
    life.check();
    life.machine.sim().moves(8, Some(authority(9)));
    life.restart(true);
    life.idle();
    assert_eq!(life.service.phase(), Phase::Restored);
    life
}

/// The links from this one on, and their entries.
fn log_of(life: &Life<Cheap>, first: u64, out: &mut Vec<(String, Vec<u8>)>) {
    let sim = life.machine.look();
    let state = sim.durable_state().unwrap();
    for number in first..=state.realm.unwrap().newest.number {
        let octets = sim.durable[&state.ids.links].get((number - 1) * 128, 128);
        let link = Link::decode(&octets[..].try_into().unwrap()).unwrap();
        out.push((format!("link-{number}"), octets));
        let (_, segment) = state.segment_of(number).unwrap();
        let entry = sim.durable[&segment.id].get(link.at.into(), link.entry_len() as usize);
        out.push((format!("entry-{number}"), entry));
    }
}

/// What a node without a realm has, and what [`life`] left on the disk.
fn golden_records() -> Vec<(String, Vec<u8>)> {
    let new = Life::<Cheap>::new(1, cheap(TREE));
    let mut out = vec![("header-none".into(), pages(&new)[0][..HEADER].to_vec())];
    let life = life();
    out.push(("header-realm".into(), pages(&life)[0][..HEADER].to_vec()));
    let life = longer(life);
    out.push(("header-later".into(), pages(&life)[0][..HEADER].to_vec()));
    log_of(&life, 1, &mut out);
    let state = life.machine.look().durable_state().unwrap();
    let (_, segment) = state.segment_of(1).unwrap();
    out.push(("row".into(), segment.encode().to_vec()));
    let life = restored(life);
    out.push(("header-restored".into(), pages(&life)[0][..HEADER].to_vec()));
    log_of(&life, 7, &mut out);
    out
}

/// The golden file has every kind of entry, by the number that `aspis.audit`
/// gives it, and every state of a realm.
#[test]
fn the_golden_file_has_every_kind() {
    let octet = |start: &str, at: usize| -> Vec<u8> {
        let lines = GOLDEN.lines().filter(|l| l.starts_with(start));
        let octets = lines.map(|l| l.split_once(' ').unwrap().1);
        octets
            .map(|o| u8::from_str_radix(&o[at * 2..at * 2 + 2], 16).unwrap())
            .collect()
    };
    assert_eq!(octet("entry-", 1), [1, 1, 1, 4, 3, 2, 5]);
    assert_eq!(octet("link-", 1), [1, 1, 1, 4, 3, 2, 5]);
    assert_eq!(octet("header-", 10), [1, 2, 2, 3]);
}

const GOLDEN: &str = include_str!("data/golden.txt");

fn line(name: &str, octets: &[u8]) -> String {
    let hex: String = octets.iter().map(|o| format!("{o:02x}")).collect();
    format!("{name} {hex}\n")
}

/// The same life leaves the same octets, so no field moves unseen.
#[test]
fn a_life_stores_the_golden_octets() {
    let lines: Vec<_> = GOLDEN.lines().filter(|l| !l.starts_with('#')).collect();
    let records = golden_records();
    assert_eq!(lines.len(), records.len());
    for ((name, octets), golden) in records.iter().zip(lines) {
        assert!(line(name, octets).trim_end() == golden, "{name}");
    }
}

/// `cargo test -p aspis-authz --test format -- --ignored
/// rewrite_the_golden_file`, after a change of the format that is meant.
#[test]
#[ignore = "it writes the golden file again"]
fn rewrite_the_golden_file() {
    let head: String = GOLDEN
        .lines()
        .filter(|l| l.starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect();
    let lines = golden_records();
    let lines: String = lines.iter().map(|(n, o)| line(n, o)).collect();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/golden.txt");
    std::fs::write(path, head + &lines).unwrap();
}
