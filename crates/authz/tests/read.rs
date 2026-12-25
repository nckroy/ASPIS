// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What readers get, and who gets it.

mod common;

use aspis_authz::{
    Caller, ReadError, SetError,
    log::{Entry, Link},
    world::SECOND,
};
use aspis_interfaces::aspis::{
    audit::v1::types::{What, u1 as logged},
    authz::v1::types::Role,
};
use aspis_tree::{
    Proof,
    hash::{AuditPart, audit_part},
    proof::Answer,
};
use common::{model::*, papers::*, records::*, sim::*};

fn founded() -> Life<Cheap> {
    Life::founded(1, cheap(TREE))
}

fn new_person(n: u64) -> Asks {
    Asks::new([Ask::put(person_path(n), person_record(n, true), None)])
}

const fn with(role: Role) -> Caller<'static> {
    Caller { role, ..ALL }
}

/// Who may read what is asked before anything is looked up, so the refusal
/// says nothing of what is there.
#[test]
fn each_reader_has_its_own_trees() {
    use Role as R;
    let mut life = founded();
    // For each role: the trees that it may list, and those of which it may
    // ask for single paths.
    let all: &[u8] = &[0, 1, 2, 3, 4, 5];
    let none: &[u8] = &[];
    for (role, lists, single) in [
        (R::POLICY, &[1, 2, 3][..], &[1, 2, 3][..]),
        (R::REGISTRY, &[2], &[2]),
        (R::CA, &[4], &[4]),
        (R::CATALOG, &[5], &[5]),
        (R::CEREMONY, all, all),
        (R::REPLICA, all, all),
        (R::NETWORK, &[4][..0], &[0, 2, 4]),
        (R::PROVIDER, &[0, 2], &[0, 2]),
        (Role(0), none, none),
        (Role(1 << 20), none, none),
    ] {
        let caller = with(role);
        for tree in 0..=15 {
            let mut path = [9; 33];
            path[0] = tree;
            life.machine.sim().all_well();
            let list = life.turn(|s| s.list(&caller, 1, &[tree], None)).well();
            let record = life.turn(|s| s.record(&caller, 1, path, 0)).well();
            let proof = life.turn(|s| s.prove(&caller, path)).well();
            let may = |trees: &[u8]| trees.contains(&tree);
            // Those that read all read the trees that nobody has yet.
            let all = matches!(role, R::CEREMONY | R::REPLICA);
            assert_eq!(list == Err(ReadError::NotYours), !(may(lists) || all));
            let refused = !(may(single) || all);
            assert_eq!(
                record == Err(ReadError::NotYours),
                refused,
                "{role:?} {tree}"
            );
            assert_eq!(proof == Err(ReadError::NotYours), refused);
            if !may(lists) && !may(single) && !all {
                assert!(life.machine.look().trace.is_empty(), "it was looked up");
            }
        }
        let whole = life.turn(|s| s.list(&caller, 1, &[], None)).well();
        let changes = life.turn(|s| s.changes(&caller, 1, 0)).well();
        let all = matches!(role, R::CEREMONY | R::REPLICA);
        assert_eq!((whole.is_ok(), changes.is_ok()), (all, all));
        // Any bit opens the newest root.
        assert_eq!(life.service.newest(&caller).is_ok(), role.0 != 0);
    }
}

#[test]
fn a_replica_gets_the_whole_tree_in_pages() {
    let mut life = founded();
    let people = |from: u64| {
        let person = |n| Ask::put(person_path(n), person_record(n, true), None);
        Asks::new((from..from + 64).map(person))
    };
    for i in 0..5 {
        life.make(&REGISTRY, &people(1 + i * 64));
    }
    // A record that `list` leaves out, one that needs two calls, and markers.
    let long = |name: &str, len| Ask::put(policy_path(name), policy(name, len), None);
    life.make(&POLICY, &Asks::new([long("a", 3_000), long("b", 7_000)]));
    let name = "c";
    life.make(&POLICY, &Asks::new([long(name, 8_000)]));
    let mark = |n| Ask::Revoke(person_path(n).octets().to_vec());
    life.make(&REGISTRY, &Asks::new((1..20).map(mark)));
    assert_eq!(life.listed(), life.plain);
    // Another epoch's tree isn't there.
    let epoch = life.epoch;
    for other in [0, epoch - 1, epoch + 1] {
        let done = life.turn(|s| s.list(&REPLICA, other, &[], None)).well();
        assert_eq!(done, Err(ReadError::Moved(epoch)));
        let path = person_path(0).octets();
        let done = life.turn(|s| s.record(&REPLICA, other, path, 0)).well();
        assert_eq!(done, Err(ReadError::Moved(epoch)));
    }
    // One tree alone, and one place past every path.
    let mut one = |under: &[u8], after| life.turn(|s| s.list(&REPLICA, epoch, under, after)).well();
    let (realm, more) = one(&[0], None).unwrap();
    assert!(!realm.is_empty() && !more);
    let path = policy_path(name).octets();
    let (item, more) = one(&path, None).unwrap();
    assert!(!item.is_empty() && !more);
    assert_eq!(one(&[], Some([0xff; 33])), Ok((Vec::new(), false)));
    assert_eq!(one(&[15], None), Ok((Vec::new(), false)));
    assert_eq!(one(&[0; 34], None), Ok((Vec::new(), false)));
}

#[test]
fn a_record_comes_in_parts() {
    let mut life = founded();
    let record = policy("a", 7_900);
    assert!(record.len() < 8192);
    let put = Ask::put(policy_path("a"), record.clone(), None);
    life.make(&POLICY, &Asks::new([put]));
    let path = policy_path("a").octets();
    let mut part = |from| {
        let done = life.turn(|s| s.record(&POLICY, 2, path, from)).well();
        done.unwrap()
    };
    for from in [0, 1, 5_000, record.len() as u32, u32::MAX] {
        let answer = part(from);
        assert_eq!(answer.length as usize, record.len());
        let want = record.get(from as usize..).unwrap_or_default();
        assert_eq!(answer.part, want, "from {from}");
    }
    let nobody = person_path(9).octets();
    let done = life.turn(|s| s.record(&POLICY, 2, nobody, 0)).well();
    assert_eq!(done, Err(ReadError::NoRecord));
}

#[test]
fn a_proof_is_against_the_newest_signed_root() {
    let mut life = founded();
    life.make(&REGISTRY, &new_person(1));
    let mark = Ask::Revoke(person_path(1).octets().to_vec());
    life.make(&REGISTRY, &Asks::new([mark]));
    let tree = |life: &Life<Cheap>, epoch: u64| {
        let octets = &life.machine.look().bodies[&epoch];
        let body = aspis_tree::root::RootBody::decode(octets).unwrap();
        body.contents().tree
    };
    let root = tree(&life, 3);
    let mut prove = |n| {
        let path = person_path(n);
        let done = life.turn(|s| s.prove(&NETWORK, path.octets())).well();
        let proved = done.unwrap();
        assert_eq!(proved.epoch, 3);
        let proof = Proof::decode(&proved.proof).unwrap();
        (proof.check(&root, &path).unwrap(), proved.record)
    };
    let (answer, record) = prove(0);
    assert!(matches!(answer, Answer::Present { .. }));
    assert_eq!(record, Some(person_record(0, true)));
    assert!(matches!(prove(1), (Answer::Revoked { .. }, None)));
    assert!(matches!(prove(2), (Answer::Absent, None)));

    // While epoch 4 waits for its signature, the proof is epoch 3's.
    life.machine.sim().reset(|_, op| match op {
        Op::Sign => Fate::Refused,
        _ => Fate::Well(SECOND / 1000),
    });
    let gone = Asks::new([Ask::delete(person_path(0), &person_record(0, true))]);
    assert_eq!(life.send(&REGISTRY, &gone), Err(SetError::Unsigned(4)));
    assert!(life.settle(&gone));
    let path = person_path(0);
    let proved = life.turn(|s| s.prove(&NETWORK, path.octets())).well();
    let proved = proved.unwrap();
    assert_eq!(proved.epoch, 3);
    let proof = Proof::decode(&proved.proof).unwrap();
    let answer = proof.check(&root, &path).unwrap();
    assert!(matches!(answer, Answer::Present { .. }));
    let newest = life.service.newest(&NETWORK).unwrap();
    assert!(newest.root.is_some() && !newest.current);
    life.recover();
    let proved = life.turn(|s| s.prove(&NETWORK, path.octets())).well();
    assert_eq!(proved.unwrap().epoch, 4);
}

#[test]
fn changes_say_what_an_epoch_did() {
    let mut life = founded();
    let mut set = new_person(1);
    set.actor = Some(person(7));
    life.make(&REGISTRY, &set);
    let both = Asks::new([
        Ask::delete(person_path(1), &person_record(1, true)),
        Ask::Revoke(person_path(0).octets().to_vec()),
        Ask::put(policy_path("a"), policy("a", 7_000), None),
        Ask::put(policy_path("b"), policy("b", 7_000), None),
    ]);
    life.make(&ALL, &both);
    let mut what = Vec::new();
    loop {
        let from = what.len() as u32;
        let part = life.turn(|s| s.changes(&REPLICA, 3, from)).well().unwrap();
        assert!(part.part.len() <= 8192 && !part.part.is_empty());
        what.extend(part.part);
        if what.len() == part.length as usize {
            break;
        }
    }
    let entry = read_what(&what);
    let What::ChangeSet(made) = entry else {
        panic!("{entry:?}");
    };
    assert_eq!(made.epoch, 3);
    assert_eq!(made.records.to_vec(), both.records());
    let kinds: Vec<_> = made
        .changes
        .iter()
        .map(|c| match c {
            logged::Change::Put(put) => put.length,
            logged::Change::Delete(_) => 1,
            logged::Change::Revoke(_) => 2,
            _ => 3,
        })
        .collect();
    let len = policy("a", 7_000).len() as u32;
    let mut sorted = kinds.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, [1, 2, len, len]);
    for (epoch, want) in [(4, ReadError::Moved(3)), (0, ReadError::Gone)] {
        let done = life.turn(|s| s.changes(&REPLICA, epoch, 0)).well();
        assert_eq!(done, Err(want));
    }
}

fn read_what(octets: &[u8]) -> What<'_> {
    use idl_rt::wire::{DecodeCx, Mode, decode_all};
    let cx = &mut DecodeCx::new(0, Mode::Strict, 0);
    decode_all(octets, cx, What::decode).unwrap()
}

#[test]
fn the_log_is_read_link_by_link() {
    let mut life = founded();
    for n in 1..=99 {
        life.make(&REGISTRY, &new_person(n));
    }
    let info = life.service.log_info().unwrap();
    assert_eq!((info.newest.number, info.oldest), (100, 1));
    assert_eq!(info.folded.number, 0);
    let mut links: Vec<Link> = Vec::new();
    for want in [64, 36, 0] {
        let from = links.len() as u64 + 1;
        let page = life.turn(|s| s.links(from)).well().unwrap();
        assert_eq!(page.len(), want);
        links.extend(page);
    }
    assert_eq!(life.turn(|s| s.links(0)).well(), Err(ReadError::Gone));
    let mut before = info.folded.hash;
    for link in &links {
        assert!(link.follows(&before));
        before = link.link;
    }
    assert_eq!(before, info.newest.hash);
    // An entry's parts, each with its own salt, have the hashes of its link.
    let link = links[41];
    for (what, part, hash) in [
        (true, AuditPart::What, link.what),
        (false, AuditPart::Who, link.who),
    ] {
        let done = life.turn(|s| s.entry(42, what, 0)).well();
        let (salt, answer) = done.unwrap();
        assert_eq!(answer.part.len(), answer.length as usize);
        assert_eq!(audit_part(part, &salt, &answer.part), hash);
        let past = answer.length;
        let done = life.turn(|s| s.entry(42, what, past)).well();
        assert_eq!(done, Err(ReadError::NoEntry));
        let (_, rest) = life.turn(|s| s.entry(42, what, past - 1)).well().unwrap();
        assert_eq!(rest.part[..], answer.part[past as usize - 1..]);
    }
    for number in [0, 101, u64::MAX] {
        let done = life.turn(|s| s.entry(number, true, 0)).well();
        assert_eq!(done, Err(ReadError::NoEntry));
    }
    // No two salts are the same.
    let state = life.machine.look().durable_state().unwrap();
    let (_, segment) = state.current().unwrap();
    let sim = life.machine.look();
    let file = &sim.durable[&segment.id];
    let mut salts = std::collections::BTreeSet::new();
    for link in &links {
        let octets = file.get(link.at.into(), link.entry_len() as usize);
        let head = Entry::decode(&octets).unwrap().head;
        assert!(salts.insert(head.what_salt) && salts.insert(head.who_salt));
    }
}

/// Readers that ask for old entries never have more than one old segment
/// open.
#[test]
fn old_segments_are_opened_one_at_a_time() {
    let mut life = founded();
    // Twelve sets of about 130 KiB fill three segments.
    for n in 0..12 {
        let name = |i| format!("{n}-{i}");
        let put = |i| Ask::put(policy_path(&name(i)), policy(&name(i), 7_800), None);
        life.make(&POLICY, &Asks::new((0..16).map(put)));
        life.idle();
    }
    let state = life.machine.look().durable_state().unwrap();
    assert!(state.segments.iter().flatten().count() >= 3);
    for number in [1, 12, 5, 2, 9, 13, 1] {
        let done = life.turn(|s| s.entry(number, true, 0)).well();
        assert!(done.is_ok(), "{number}: {done:?}");
    }
    life.check();
    life.restart(true);
    life.recover();
    assert!(life.turn(|s| s.entry(1, false, 0)).well().is_ok());
}
