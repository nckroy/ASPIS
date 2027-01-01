// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What administrators do with nodes and accounts, and what nobody may do.

/// The ceremony's TEST keys and papers.
#[path = "../../ceremony/tests/common/mod.rs"]
mod common;
mod world;

use aspis_interfaces::aspis::registry::v1::types::{NodeState, WaitsFor};
use aspis_object_id::{Class, ObjectId, Uuid, authority, well_known::node_object};
use aspis_registry::{
    admin::{Error, KEPT, Revoked},
    outside::Note,
    request::Address,
    rows::{ROWS, Row},
};
use aspis_tree::{
    Key, Path, hash,
    record::{Entry, PrincipalKind, PrincipalRecord, PrincipalState, check, encode},
};
use aspis_tree_replica::tree::Held;
use idl_rt::view::{Array, Bytes, Seq, Unknown};
use world::{
    DAY, MADE, World,
    authz::records::{Ask, Asks, GrantAt, Head, POLICY, Place, REGISTRY},
    made_id,
    node::{Applicant, node_of},
    person,
};

fn admin() -> ObjectId {
    MADE.ids.administrator
}

/// The object of the `n`th node that nobody has.
fn other(n: u8) -> Uuid {
    Uuid::v8_from_hash(&[n; 16])
}

impl World {
    fn admit(&mut self, node: Uuid, name: &str, days: u8) -> Result<i64, Error> {
        self.freshen();
        let done = self.with(|r| r.admit(admin(), node, name, days));
        done.unwrap().map(|(_, end)| end.seconds())
    }

    fn withdraw(&mut self, node: Uuid) -> Result<u64, Error> {
        self.freshen();
        self.with(|r| r.withdraw(admin(), node)).unwrap()
    }

    fn revoke(&mut self, actor: ObjectId, who: &ObjectId) -> Result<Revoked, Error> {
        self.freshen();
        self.with(|r| r.revoke(actor, *who)).unwrap()
    }

    /// A service that came after the ceremony.
    fn a_service(&mut self) -> ObjectId {
        let id = made_id(common::node(), 0x30_0000, Class::PRINCIPAL);
        self.adds(&id, PrincipalKind::SERVICE, &[]);
        id
    }
}

#[test]
fn an_approval() {
    let mut world = World::new(1);
    let (node, today) = (other(1), world.today());
    for days in [0, 8, 255] {
        assert_eq!(world.admit(node, "first", days), Err(Error::BadDays));
    }
    for name in ["", "First", "a.b", "-a", "a b", &"a".repeat(64)] {
        assert_eq!(world.admit(node, name, 7), Err(Error::BadName), "{name}");
    }
    // A UUID that no node can have: only version 8 is a node's.
    let none = Uuid::from_octets([0x11; 16]);
    assert_eq!(world.admit(none, "first", 7), Err(Error::Unknown));

    let end = world.admit(node, "first", 3).unwrap();
    assert!((today + 3 * DAY..today + 3 * DAY + 9).contains(&end));
    assert_eq!(world.noted(Note::Approved(node)), 1);
    let epoch = world.epoch();
    // Once more after a lost answer: the end stays.
    assert_eq!(world.admit(node, "first", 7), Ok(end));
    assert_eq!(world.epoch(), epoch, "nothing was written");
    assert_eq!(world.admit(node, "second", 7), Err(Error::Known));
    assert_eq!(
        world.admit(other(2), "first", 7),
        Err(Error::NameTaken(node))
    );
    assert_eq!(world.withdraw(other(2)), Err(Error::Unknown));
    world.withdraw(node).unwrap();
    assert_eq!(world.withdraw(node), Err(Error::Unknown));
    // The name is free again, also for another node.
    world.admit(other(2), "first", 7).unwrap();
    let own = common::node();
    assert_eq!(world.admit(own, "own", 7), Err(Error::Known));
    assert_eq!(world.withdraw(own), Err(Error::InUse));
}

/// The realm has room for so many nodes, those that are only approved
/// included.
#[test]
fn as_many_nodes_as_there_are_rows() {
    let mut world = World::new(2);
    for n in 1..ROWS as u8 {
        world.admit(other(n), &format!("node-{n}"), 7).unwrap();
    }
    let last = other(200);
    assert_eq!(world.admit(last, "last", 7), Err(Error::TooMany));
    let mut all: Vec<Uuid> = Vec::new();
    let mut bound = world::model::Bound::new(9, 10);
    loop {
        bound.step();
        let after = all.last().copied();
        let (_, page, more) = world.with(|r| r.nodes(after)).unwrap().unwrap();
        all.extend(page.iter().map(|row| Uuid::from_octets(row.node)));
        if !more {
            break;
        }
    }
    assert!(all.is_sorted() && all.len() == ROWS, "{} nodes", all.len());
    world.withdraw(other(7)).unwrap();
    world.admit(last, "last", 7).unwrap();
    // All of them end at one time, and are deleted a week later.
    world.pass((7 * DAY + KEPT + 7_200) as u64);
    let (_, nodes, _) = world.with(|r| r.nodes(None)).unwrap().unwrap();
    assert_eq!(nodes.len(), 1);
}

/// What is shown of a node at each time.
#[test]
fn what_is_shown() {
    let (mut world, _) = World::with_founder(3);
    let node = Applicant::new("workload");
    let end = world.admit(node.uuid(), "first", 7).unwrap();
    let row = |world: &mut World, id: Uuid| world.with(|r| r.node(id)).unwrap().unwrap().1.row;
    let shown = row(&mut world, node.uuid());
    assert_eq!(shown.state, NodeState::ADMITTED);
    assert_eq!(shown.name.as_deref(), Some("first"));
    assert_eq!(shown.ends.map(|d| d.seconds), Some(end));
    assert!(shown.certificate_ends.is_none());
    let peers = |world: &mut World| world.with(|r| r.addresses(None)).unwrap().unwrap().0;
    let founding = peers(&mut world);
    assert_eq!(founding.len(), 1, "the founding node said its own");

    let mut node = node;
    let got = world.gets(&mut node, "spare");
    let shown = row(&mut world, node.uuid());
    assert_eq!((shown.state, shown.ends), (NodeState::ACTIVE, None));
    let ends = shown.certificate_ends.unwrap().seconds;
    assert_eq!(ends, got.validity().not_after().seconds());
    let known = peers(&mut world);
    let of = |id: Uuid| known.iter().find(|peer| peer.node == id.octets());
    let peer = of(node.uuid()).unwrap();
    assert_eq!(peer.addresses.iter().next().unwrap().port, 853);
    assert_eq!(peer.name.as_deref(), Some("first"));

    // One that was removed is nobody's peer any more, and isn't listed.
    let id = node_object(node.uuid()).unwrap();
    world.revoke(admin(), &id).unwrap();
    assert_eq!(peers(&mut world).len(), 1);
    let (_, nodes, _) = world.with(|r| r.nodes(None)).unwrap().unwrap();
    assert_eq!(nodes.len(), 1);
    let gone = world.with(|r| r.node(node.uuid())).unwrap();
    assert_eq!(gone.unwrap_err(), Error::Removed);
    let unknown = world.with(|r| r.node(other(9))).unwrap();
    assert_eq!(unknown.unwrap_err(), Error::Unknown);
}

/// **The realm's own parts, this node and groups are never removed.**
#[test]
fn what_nobody_removes() {
    let mut world = World::new(4);
    let ids = &MADE.ids;
    let own = node_object(common::node()).unwrap();
    assert_eq!(world.revoke(admin(), &own), Err(Error::OwnNode));
    for id in [ids.service, ids.registry] {
        assert_eq!(world.revoke(admin(), &id), Err(Error::Needed));
        assert_eq!(world.state(&id), Some(PrincipalState::ACTIVE));
    }
    let group = ids.administrators;
    assert_eq!(world.revoke(admin(), &group), Err(Error::Unknown));
    assert_eq!(world.revoke(admin(), &person(1)), Err(Error::Unknown));
    assert_eq!(world.epoch(), 1, "nothing was written");
    // A service that came later can be removed.
    let later = world.a_service();
    world.revoke(admin(), &later).unwrap();
    assert!(world.is_removed(&later));
}

/// **The registry removes no person,** whoever asks, and says that it is one:
/// not the last administrator, not one of two, and not somebody without any
/// rights. The login service does, which knows who can log in.
#[test]
fn people_are_not_the_registrys() {
    let mut world = World::new(5);
    let (first, nobody) = (admin(), person(2));
    assert_eq!(world.revoke(first, &first), Err(Error::Person));
    let group = MADE.ids.administrators;
    world.adds(&person(1), PrincipalKind::PERSON, &[group]);
    // One of them chose a time until the lock. The registry writes no person's
    // record, so it can't lose it.
    let path = Key::Principal(nobody).path();
    let record = encode(&Entry::Principal(PrincipalRecord {
        principal: nobody.octets(),
        kind: PrincipalKind::PERSON,
        state: PrincipalState::ACTIVE,
        groups: Seq::Slice(&[]),
        issuer: None,
        genesis_key: None,
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: Some(300),
        unknown_: Unknown::default(),
    }));
    let record = record.unwrap();
    world.make(&REGISTRY, [Ask::put(path, record.clone(), None)]);
    let epoch = world.epoch();
    for who in [first, person(1), nobody] {
        assert_eq!(world.revoke(first, &who), Err(Error::Person));
        assert_eq!(world.state(&who), Some(PrincipalState::ACTIVE));
    }
    assert_eq!(world.epoch(), epoch, "nothing was written");
    assert!(matches!(world.record(&path), Held::Record(is) if is == record));
    // One whom the login service removed is gone here too.
    world.make(&REGISTRY, [Ask::Revoke(path.octets().to_vec())]);
    assert_eq!(world.revoke(first, &nobody), Err(Error::Removed));
}

/// What an account passed on stays when it is removed, and is counted and
/// listed.
#[test]
fn what_an_account_passed_on() {
    let mut world = World::new(6);
    let giver = world.a_service();
    let object = made_id(common::node(), 0x50_0000, Class::GENERAL);
    let today = world.today();
    let head = Head::new(object, 1, 3).put(None);
    let template = world.a_template();
    world.adds(&person(9), PrincipalKind::PERSON, &[]);
    let grant = |n: u32, issuer: ObjectId, epoch, expires| {
        let grant = GrantAt {
            grantee: person(9),
            template,
            issuer,
            expires,
            ..GrantAt::new(object, Place(1, n, 0, 0), epoch, 0)
        };
        Ask::put(grant.path(), grant.octets(), None)
    };
    let next = world.epoch() + 1;
    let set = [
        head,
        grant(1, giver, next, None),
        grant(2, admin(), next, None),
        grant(3, giver, next, Some(today + DAY)),
    ];
    let set = Asks {
        next: Some(next),
        ..Asks::new(set)
    };
    world.sends(&POLICY, &set);
    let page = |world: &mut World, after| world.with(|r| r.passed_on(giver, after)).unwrap();
    let all = page(&mut world, None).unwrap();
    assert_eq!((all.rows.len(), all.next), (2, None));
    assert_eq!(all.rows[0].object, object.octets());
    assert_eq!(
        all.rows[1].expires.as_ref().map(|d| d.seconds),
        Some(today + DAY)
    );
    let first: Vec<u8> = all.rows[0].grant.iter().collect();
    let after = Path::from_octets(first.try_into().unwrap());
    assert_eq!(page(&mut world, after).unwrap().rows.len(), 1);

    let gone = world.revoke(admin(), &giver).unwrap();
    assert_eq!((gone.given, gone.ended), (2, 0));
    assert_eq!(page(&mut world, None).unwrap().rows.len(), 2);
    // An end that is over isn't shown any more.
    world.pass(2 * DAY as u64);
    assert_eq!(page(&mut world, None).unwrap().rows.len(), 1);
}

/// Grants by one account among those of others: more than one page has, and
/// some behind so many others that a page ends before it. **Every page but
/// the last says that there is another.**
#[test]
fn a_long_list_of_what_was_passed_on() {
    const PAGE: usize = 64;
    const LOOKS: usize = 4_096;
    let mut world = World::new(11);
    let template = world.a_template();
    let giver = world.a_service();
    world.adds(&person(9), PrincipalKind::PERSON, &[]);
    // 70 of the giver's, then others', then 3 more of the giver's.
    // Each has a head beside its grant.
    let others = LOOKS / 2 + 100;
    let is_givers = |n: usize| n < 70 || n >= 70 + others;
    let objects: Vec<_> = (0..73 + others)
        .map(|n| made_id(common::node(), 0x50_0000 + n as u64, Class::GENERAL))
        .collect();
    let mut wanted = Vec::new();
    for (at, some) in objects.chunks(32).enumerate() {
        let next = world.epoch() + 1;
        let mut set = Vec::new();
        for (n, object) in some.iter().enumerate() {
            let issuer = match is_givers(at * 32 + n) {
                true => giver,
                false => admin(),
            };
            let grant = GrantAt {
                grantee: person(9),
                template,
                issuer,
                ..GrantAt::new(*object, Place(1, 1, 0, 0), next, 0)
            };
            if issuer == giver {
                wanted.push(grant.path().octets().to_vec());
            }
            set.push(Head::new(*object, 1, 1).put(None));
            set.push(Ask::put(grant.path(), grant.octets(), None));
        }
        let set = Asks {
            next: Some(next),
            ..Asks::new(set)
        };
        // No client may send faster for long.
        world.pass(600);
        world.sends(&POLICY, &set);
    }
    let (mut found, mut sizes, mut after) = (Vec::new(), Vec::new(), None);
    let mut bound = world::model::Bound::new(20, 60);
    loop {
        bound.step();
        let page = world.with(|r| r.passed_on(giver, after)).unwrap().unwrap();
        sizes.push(page.rows.len());
        let paths = page
            .rows
            .iter()
            .map(|row| row.grant.iter().collect::<Vec<_>>());
        found.extend(paths);
        let Some(next) = page.next else { break };
        assert!(after < Some(next), "it goes on");
        after = Some(next);
    }
    wanted.sort();
    assert_eq!(found, wanted);
    println!("pages of {sizes:?}");
    assert_eq!(sizes[0], PAGE);
    // The next one ended among the others', and the third has the last ones.
    assert_eq!(sizes[1..], [6, 3]);
    let gone = world.revoke(admin(), &giver).unwrap();
    assert_eq!(gone.given, wanted.len());
}

/// Every active node that gave an address is on one page and no other, and
/// one without an address on none.
#[test]
fn the_pages_of_addresses() {
    let (mut world, _) = World::with_founder(12);
    // Nodes that another writer made, with rows that the store has.
    let keys: Vec<_> = (1..ROWS as u8).map(|n| [n; 2_350]).collect();
    let nodes: Vec<Uuid> = keys.iter().map(authority::node).collect();
    for (n, (node, key)) in nodes.iter().zip(&keys).enumerate() {
        let mut row = Row::new(*node);
        if n % 8 != 7 {
            let ip = [n as u8 + 1; 16];
            row.addresses = [Address { ip, port: 853 }].into();
        }
        let slot = world.at().rows.iter().position(|row| row[..4] == [0; 4]);
        world.at().rows[slot.unwrap()] = row.encode().unwrap();
        world.make(&REGISTRY, [a_node(node, key)]);
    }
    world.restart(false);
    world.start();
    let mut wanted: Vec<_> = nodes.iter().enumerate().collect();
    wanted.retain(|(n, _)| n % 8 != 7);
    let mut wanted: Vec<Uuid> = wanted.into_iter().map(|(_, node)| *node).collect();
    wanted.push(common::node());
    wanted.sort();
    assert!(wanted.len() > 16);
    let mut found: Vec<Uuid> = Vec::new();
    let mut bound = world::model::Bound::new(9, 10);
    loop {
        bound.step();
        let after = found.last().copied();
        let (page, more) = world.with(|r| r.addresses(after)).unwrap().unwrap();
        assert!(!more || page.len() == 16);
        found.extend(page.iter().map(|peer| Uuid::from_octets(peer.node)));
        if !more {
            break;
        }
    }
    assert_eq!(found, wanted);
}

/// What a node and its programs passed on stays when they are removed, and is
/// counted like an account's.
#[test]
fn what_a_node_passed_on() {
    let (mut world, _) = World::with_founder(13);
    let node = world.member("workload", "spare");
    let id = node_object(node.uuid()).unwrap();
    let program = made_id(node.uuid(), 3, Class::PRINCIPAL);
    let person_of_it = made_id(node.uuid(), 4, Class::PRINCIPAL);
    world.adds(&program, PrincipalKind::SERVICE, &[]);
    world.adds(&person_of_it, PrincipalKind::PERSON, &[]);
    world.adds(&person(9), PrincipalKind::PERSON, &[]);
    let template = world.a_template();
    let object = made_id(common::node(), 0x50_0000, Class::GENERAL);
    let next = world.epoch() + 1;
    // One by the node, two by its program, one by somebody who stays.
    let issuers = [id, program, program, person_of_it, admin()];
    let grant = |(n, issuer): (u32, &ObjectId)| {
        let grant = GrantAt {
            grantee: person(9),
            template,
            issuer: *issuer,
            ..GrantAt::new(object, Place(1, n, 0, 0), next, 0)
        };
        Ask::put(grant.path(), grant.octets(), None)
    };
    let mut set = vec![Head::new(object, 1, issuers.len() as u32).put(None)];
    set.extend((1..).zip(&issuers).map(grant));
    let set = Asks {
        next: Some(next),
        ..Asks::new(set)
    };
    world.sends(&POLICY, &set);
    let gone = world.revoke(admin(), &id).unwrap();
    assert_eq!((gone.ended, gone.given), (1, 3));
    for (who, count) in [(id, 1), (program, 2)] {
        let page = world.with(|r| r.passed_on(who, None)).unwrap().unwrap();
        assert_eq!(page.rows.len(), count);
    }
}

/// The record of an active node with this genesis key, which is nobody's.
fn a_node(node: &Uuid, key: &[u8]) -> Ask {
    let (id, proof) = (node_object(*node).unwrap(), [8; 32]);
    let entry = Entry::Principal(PrincipalRecord {
        principal: id.octets(),
        kind: PrincipalKind::NODE,
        state: PrincipalState::ACTIVE,
        groups: Seq::Slice(&[]),
        issuer: None,
        genesis_key: Some(Bytes::Borrowed(key)),
        genesis_proof: Some(Array(Seq::Slice(&proof))),
        name: None,
        expires: None,
        lock_s: None,
        unknown_: Unknown::default(),
    });
    Ask::put(Key::Principal(id).path(), encode(&entry).unwrap(), None)
}

impl World {
    /// The hash of a template that anything can be granted by.
    fn a_template(&mut self) -> [u8; 32] {
        let octets = world::authz::records::template(1);
        let path = world::authz::records::template_path(1);
        self.make(&POLICY, [Ask::put(path, octets.clone(), None)]);
        hash::record(&octets).octets()
    }

    fn noted(&self, wanted: Note) -> usize {
        let service = self.at();
        service.notes.iter().filter(|note| **note == wanted).count()
    }
}

/// A node with a hundred services, two people and a group. The services end
/// with it, in two sets, and the others stay and are named.
#[test]
fn a_node_with_many_services() {
    let (mut world, _) = World::with_founder(7);
    let node = world.member("workload", "spare");
    let services: Vec<_> = (0..100)
        .map(|n| made_id(node.uuid(), 100 + n, Class::PRINCIPAL))
        .collect();
    let write = |id: &ObjectId, kind| world::principal(id, kind, &[]);
    for some in services.chunks(50) {
        let set: Vec<_> = some
            .iter()
            .map(|id| write(id, PrincipalKind::SERVICE))
            .collect();
        world.make(&REGISTRY, set);
    }
    let people = [1, 2].map(|n| made_id(node.uuid(), n, Class::PRINCIPAL));
    world.make(
        &REGISTRY,
        people.map(|id| write(&id, PrincipalKind::PERSON)),
    );
    world.at().sets.clear();
    let id = node_object(node.uuid()).unwrap();
    let gone = world.revoke(admin(), &id).unwrap();
    assert_eq!((gone.ended, gone.staying_all), (100, 2));
    assert_eq!(gone.staying, people);
    let sizes: Vec<_> = world
        .at()
        .sets
        .iter()
        .map(|set| set.changes().len())
        .collect();
    assert_eq!(sizes, [64, 37]);
    assert!(world.at().sets.iter().all(|set| set.actor == Some(admin())));
    for id in &services {
        assert!(world.is_removed(id));
    }
    for id in &people {
        assert_eq!(world.state(id), Some(PrincipalState::ACTIVE));
    }
}

/// An account can still be removed in a realm that has no administrator who
/// could act.
#[test]
fn a_realm_without_an_administrator() {
    let mut world = World::new(8);
    let other = world.a_service();
    let path = Key::Principal(admin()).path();
    world.make(&REGISTRY, [Ask::Revoke(path.octets().to_vec())]);
    world.revoke(person(4), &other).unwrap();
    assert!(world.is_removed(&other));
}

/// Nothing is said or done before the registry has read its store.
#[test]
fn before_it_serves() {
    let mut world = World::new(9);
    world.restart(false);
    let start = Error::NotNow(WaitsFor::START);
    let early = world.with(|r| r.nodes(None)).unwrap();
    assert_eq!(early.unwrap_err(), start);
    assert_eq!(world.withdraw(node_of("workload")), Err(start));
    world.start();
    assert_eq!(world.withdraw(node_of("workload")), Err(Error::Unknown));
}

/// The ceremony gave the founding node its record, which has its key. An
/// approved node has none until it enrolls.
#[test]
fn when_the_genesis_key_is_written() {
    let (mut world, _) = World::with_founder(10);
    let mut node = Applicant::new("workload");
    world.admit(node.uuid(), "first", 7).unwrap();
    let path = Key::Principal(node_object(node.uuid()).unwrap()).path();
    let has = |world: &mut World| {
        let Held::Record(octets) = world.record(&path) else {
            panic!("no record");
        };
        let entry = check(&path, octets).unwrap();
        assert_eq!(encode(&entry).unwrap(), octets);
        let aspis_tree::record::Entry::Principal(found) = entry else {
            panic!("no principal");
        };
        let name = found.name.as_deref().map(str::to_string);
        (
            found.genesis_key.is_some(),
            found.genesis_proof.is_some(),
            found.expires.is_some(),
            name,
        )
    };
    let name = Some("first".to_string());
    assert_eq!(has(&mut world), (false, false, true, name.clone()));
    world.gets(&mut node, "spare");
    assert_eq!(has(&mut world), (true, true, false, name));
}
