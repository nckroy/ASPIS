// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The CA, by hand: who gets a certificate, and what is in the tree and in the
//! store then. The realm is founded with the ceremony's own code, and its
//! services are the real ones.

/// The ceremony's TEST keys and papers.
#[path = "../../ceremony/tests/common/mod.rs"]
mod common;
mod world;

use aspis_authz::limits::LOG_USUAL;
use aspis_interfaces::aspis::registry::v1::types::NodeState;
use aspis_object_id::{Class, well_known::node_object};
use aspis_registry::{
    admin::Error,
    ca::{ANSWER_LIMIT, From, LISTED, Refusal, Way},
    history::{Suspension, Warning},
    outside::{Note, Trouble},
    rows::{Pending, ROWS, SLOT},
};
use aspis_tree::{
    Key,
    record::{self, Entry, PrincipalKind, PrincipalState},
};
use aspis_tree_replica::tree::Held;
use world::{
    Call, DAY, Fate, MADE, SECOND, World,
    authz::records::{Ask, CA, REGISTRY},
    made_id,
    node::{Applicant, hash_of, node_of},
};

impl World {
    fn noted(&self, wanted: Note) -> usize {
        let service = self.at();
        service.notes.iter().filter(|note| **note == wanted).count()
    }

    fn shows(&mut self, node: &Applicant) -> NodeState {
        let id = node.uuid();
        let (_, shown) = self.with(|r| r.node(id)).unwrap().unwrap();
        shown.row.state
    }
}

/// Another writer suspends a node.
fn suspend(world: &mut World, node: aspis_object_id::Uuid) {
    let path = Key::Principal(node_object(node).unwrap()).path();
    let Held::Record(was) = world.record(&path) else {
        panic!("no record");
    };
    let was = was.to_vec();
    let Ok(Entry::Principal(mut found)) = record::check(&path, &was) else {
        panic!("no principal");
    };
    found.state = PrincipalState::SUSPENDED;
    let now = record::encode(&Entry::Principal(found)).unwrap();
    world.make(&REGISTRY, [Ask::put(path, now, Some(was))]);
}

/// The founding node comes first, a node is approved, enrolls and renews.
#[test]
fn a_node_joins_and_renews() {
    let mut world = World::new(1);
    let mut founder = Applicant::founder();
    let mut node = Applicant::new("workload");
    let id = node.uuid();
    assert_eq!(world.refuses(&node, "spare"), Refusal::NotApproved);
    world.admits(id, "first");
    assert_eq!(world.node_state(id), Some(PrincipalState::ADMITTED));
    // The founding node shows no certificate of this CA yet.
    assert_eq!(world.refuses(&node, "spare"), Refusal::NotNow);

    let own = node_object(common::node()).unwrap();
    let ceremony = world.listed(&own);
    assert_eq!(ceremony.len(), 1, "the ceremony's");
    let first = world.gets(&mut founder, "more-1");
    assert_eq!(world.certificates(common::node()).len(), 1);
    // Its first certificate, which its own genesis key signed, is revoked.
    assert!(world.listed(&own).is_empty());

    let got = world.gets(&mut node, "spare");
    assert_eq!(world.node_state(id), Some(PrincipalState::ACTIVE));
    assert_eq!(world.certificates(id)[0].1, hash_of("spare"));
    assert!(got.validity().not_after() >= first.validity().not_after());

    // Nothing is made twice: the same key gets the same certificate.
    node.key = None;
    let again = world.asks(&node, "spare").unwrap().unwrap();
    assert_eq!(again.as_der(), got.as_der());
    assert_eq!(world.certificates(id).len(), 1);
    node.key = Some("spare".into());
    let next = world.gets(&mut node, "peer");
    assert_eq!(world.certificates(id).len(), 2);
    assert!(next.validity().not_before() > got.validity().not_before());
    // Every row is settled, and nothing of the genesis key is kept twice.
    for (_, row) in world.registry.rows().all() {
        assert_eq!((row.pending, &row.genesis_key), (None, &None));
    }
}

/// Twenty renewals of a node, and seven of the founding node.
#[test]
fn twenty_renewals() {
    let (mut world, mut founder) = World::with_founder(2);
    let mut node = world.member("workload", "spare");
    let (mut last, mut next) = (i64::MIN, 0);
    for n in 0..20 {
        world.days(1, &mut founder, &mut next);
        world.pass(2 * DAY as u64);
        if n % 2 == 0 {
            next += 1;
            let key = common::more(1 + next % 9);
            world.gets(&mut founder, &key);
        }
        let got = world.gets(&mut node, &common::more(10 + n % 12));
        let from = got.validity().not_before().seconds();
        assert!(from > last);
        last = from;
        let listed = world.certificates(node.uuid()).len();
        assert!((1..=4).contains(&listed), "{listed} certificates");
    }
    assert_eq!(world.shows(&node), NodeState::ACTIVE);
    let (_, row) = world.registry.rows().find(&node.uuid()).unwrap();
    assert_eq!((row.history.returns, row.history.warned), (0, None));
}

/// A node was away for a month, and comes back with its old key. That is
/// logged and shown.
#[test]
fn a_node_that_was_away() {
    let (mut world, mut founder) = World::with_founder(3);
    let mut node = world.member("workload", "spare");
    world.days(30, &mut founder, &mut 0);
    assert!(world.certificates(node.uuid()).is_empty());
    let id = node.uuid();
    world.gets(&mut node, "peer");
    assert_eq!(world.noted(Note::Returned(id)), 1);
    let (_, shown) = world.with(|r| r.node(id)).unwrap().unwrap();
    assert_eq!((shown.row.returns, shown.row.warning.0), (1, 0));
    assert!(shown.row.returned.is_some());

    // The keys are gone too, and only the genesis key proves who it is.
    world.days(30, &mut founder, &mut 3);
    node.key = None;
    world.gets(&mut node, "more-12");
    let (_, shown) = world.with(|r| r.node(id)).unwrap().unwrap();
    assert_eq!(shown.row.returns, 2);
    assert_eq!(shown.row.warning, Warning::NO_KEY);
}

/// Somebody deleted the node's certificate. It gets another one, for the same
/// key or the next.
#[test]
fn a_certificate_that_was_deleted() {
    let (mut world, _) = World::with_founder(4);
    let mut node = world.member("workload", "spare");
    let id = node.uuid();
    for key in ["spare", "peer"] {
        let paths: Vec<_> = world
            .certificates(id)
            .iter()
            .map(|(path, _)| *path)
            .collect();
        world.deletes(&CA, &paths);
        if key == "spare" {
            // No key says that it comes after itself.
            node.key = None;
        }
        world.gets(&mut node, key);
        assert_eq!(world.certificates(id).len(), 1);
        assert_eq!(world.certificates(id)[0].1, hash_of(key));
    }
    assert_eq!(world.noted(Note::Returned(id)), 2);
}

/// A disk that was restored has an older key. Its request pushes the newest
/// aside, and if that one comes back there are two machines.
#[test]
fn a_restored_disk_and_two_copies() {
    let (mut world, _) = World::with_founder(5);
    let mut node = world.member("workload", "spare");
    let id = node.uuid();
    let mut copy = node.clone();
    world.gets(&mut node, "peer");
    world.gets(&mut copy, "server");
    // What the other machine had is gone, and this one goes on.
    let listed = world.certificates(id);
    assert!(listed.iter().all(|(_, key)| *key != hash_of("peer")));
    assert_eq!(world.shows(&node), NodeState::ACTIVE);
    let (_, shown) = world.with(|r| r.node(id)).unwrap().unwrap();
    assert_eq!(shown.row.warning, Warning::OTHER_KEY);

    // The first machine is alive.
    world.pass(31);
    assert_eq!(world.refuses(&node, "more-10"), Refusal::Suspended);
    assert_eq!(world.node_state(id), Some(PrincipalState::SUSPENDED));
    assert_eq!(
        world.noted(Note::Suspended(id, Suspension::TWO_MACHINES)),
        1
    );
    let (_, shown) = world.with(|r| r.node(id)).unwrap().unwrap();
    assert_eq!(shown.why, Some(Suspension::TWO_MACHINES));
    // Neither gets anything, however often it asks.
    for machine in [&copy, &node] {
        world.pass(31);
        assert_eq!(world.refuses(machine, "more-11"), Refusal::Suspended);
    }

    // The administrator takes the copy's side.
    let admin = MADE.ids.administrator;
    let unknown = world.with(|r| r.resume(admin, id, &[7; 32])).unwrap();
    assert_eq!(unknown, Err(Error::UnknownKey));
    assert_eq!(world.node_state(id), Some(PrincipalState::SUSPENDED));
    let chosen = hash_of("server");
    world
        .with(|r| r.resume(admin, id, &chosen))
        .unwrap()
        .unwrap();
    assert_eq!(world.node_state(id), Some(PrincipalState::ACTIVE));
    let listed = world.certificates(id);
    assert!(listed.iter().all(|(_, key)| *key == chosen), "{listed:?}");
    world.pass(31);
    assert_eq!(world.refuses(&node, "more-10"), Refusal::Refused);
    // The other one can't keep it from its certificate by asking.
    assert!(world.asks(&copy, "more-12").unwrap().is_ok());
    copy.key = Some("more-12".into());
    // A second word for the same key changes nothing.
    let chosen = hash_of("more-12");
    world
        .with(|r| r.resume(admin, id, &chosen))
        .unwrap()
        .unwrap();
    assert_eq!(world.shows(&node), NodeState::ACTIVE);
}

/// The administrator may choose the machine that was pushed aside, whose
/// certificates are deleted. It gets one with its key.
#[test]
fn the_machine_that_was_pushed_aside_goes_on() {
    let (mut world, _) = World::with_founder(6);
    let mut node = world.member("workload", "spare");
    let id = node.uuid();
    let mut copy = node.clone();
    world.gets(&mut node, "peer");
    world.gets(&mut copy, "server");
    world.pass(31);
    assert_eq!(world.refuses(&node, "more-10"), Refusal::Suspended);
    let admin = MADE.ids.administrator;
    let chosen = hash_of("peer");
    world
        .with(|r| r.resume(admin, id, &chosen))
        .unwrap()
        .unwrap();
    assert!(world.certificates(id).is_empty());
    world.pass(31);
    assert_eq!(world.refuses(&copy, "more-11"), Refusal::Refused);
    world.gets(&mut node, "more-10");
    assert_eq!(world.certificates(id).len(), 1);
}

/// A node is removed for good, and gets a new identity. The registry says
/// which one it was, and whether that is proved.
#[test]
fn a_new_identity() {
    let (mut world, _) = World::with_founder(7);
    let node = world.member("workload", "spare");
    let old = node.uuid();
    let admin = MADE.ids.administrator;
    let id = node_object(old).unwrap();
    // A program of that node ends with it.
    let program = made_id(old, 3, Class::PRINCIPAL);
    world.adds(&program, PrincipalKind::SERVICE, &[]);
    let gone = world.with(|r| r.revoke(admin, id)).unwrap().unwrap();
    assert_eq!((gone.ended, gone.staying_all), (1, 0));
    assert!(world.is_removed(&id) && world.is_removed(&program));
    world.pass(31);
    assert_eq!(world.refuses(&node, "peer"), Refusal::Removed);
    let again = world.with(|r| r.admit(admin, old, "again", 7)).unwrap();
    assert_eq!(again, Err(Error::Removed));

    let mut new = Applicant {
        former: Some(old),
        key: Some("spare".into()),
        ..Applicant::new("bad-node")
    };
    let id = new.uuid();
    world.admits(id, "again");
    world.gets(&mut new, "peer");
    let (_, shown) = world.with(|r| r.node(id)).unwrap().unwrap();
    let former = shown.former.unwrap();
    assert_eq!((former.node, former.proved), (old.octets(), true));

    // Another one says so with a key that the old one never had.
    let mut false_one = Applicant {
        former: Some(old),
        key: Some("server".into()),
        ..Applicant::new("partner-root")
    };
    let id = false_one.uuid();
    world.admits(id, "false");
    world.gets(&mut false_one, "more-15");
    let (_, shown) = world.with(|r| r.node(id)).unwrap().unwrap();
    assert!(!shown.former.unwrap().proved);
}

/// Without a date nobody gets a certificate or an approval.
#[test]
fn no_date() {
    let (mut world, _) = World::with_founder(8);
    let node = Applicant::new("workload");
    world.admits(node.uuid(), "first");
    let date = world.at().files.sim().date.take();
    assert_eq!(world.refuses(&node, "spare"), Refusal::NotNow);
    let admin = MADE.ids.administrator;
    let other = node_of("bad-node");
    let refused = world.with(|r| r.admit(admin, other, "other", 7)).unwrap();
    assert!(matches!(refused, Err(Error::NotNow(_))), "{refused:?}");
    world.at().files.sim().date = date;
    assert!(world.asks(&node, "spare").unwrap().is_ok());
}

/// Two nodes ask at once. Both get one, one after the other.
#[test]
fn two_nodes_at_once() {
    let (mut world, _) = World::with_founder(9);
    let nodes = [Applicant::new("workload"), Applicant::new("bad-node")];
    for (n, node) in nodes.iter().enumerate() {
        world.admits(node.uuid(), &format!("node-{n}"));
    }
    let today = world.today();
    let tickets = ["spare", "peer"].map(|new| {
        let node = &nodes[usize::from(new == "peer")];
        let octets = node.request(new, today);
        world
            .registry
            .ask(Way::Enroll, From::Stranger, octets)
            .unwrap()
    });
    // A third stranger has no place, and a member has.
    let third = Applicant::new("partner-root").request("server", today);
    let refused = world.registry.ask(Way::Enroll, From::Stranger, third);
    assert_eq!(refused, Err(Refusal::NotNow));
    for ticket in tickets {
        assert!(world.answer(ticket).unwrap().is_ok());
    }
}

/// Strangers ask all the time. A member gets its certificate in time, and the
/// founding node too.
#[test]
fn a_flood_by_strangers() {
    let (mut world, mut founder) = World::with_founder(10);
    let node = world.member("workload", "spare");
    world.pass(31);
    let today = world.today();
    let flood = Applicant::new("bad-node").request("peer", today);
    let began = world.now();
    let fill = |world: &mut World| {
        while let Ok(ticket) = world
            .registry
            .ask(Way::Enroll, From::Stranger, flood.clone())
        {
            // Whoever asked is gone already.
            if world.now().is_multiple_of(2) {
                world.registry.give_up(ticket);
                break;
            }
        }
    };
    fill(&mut world);
    let wanted = node.request("more-10", today);
    let ticket = world
        .registry
        .ask(Way::Renew, From::Node(node.uuid()), wanted);
    let ticket = ticket.unwrap();
    let mut bound = world::model::Bound::new(500, 30);
    let answer = loop {
        bound.step();
        world.freshen();
        world.work();
        fill(&mut world);
        if let Some((of, answer)) = world.registry.take()
            && of == ticket
        {
            break answer;
        }
    };
    assert!(answer.is_ok());
    assert!(world.now() - began < 10 * SECOND);
    assert_eq!(world.noted(Note::Trouble(Trouble::Authorization)), 0);
    // Nothing of a stranger is stored.
    assert!(world.registry.rows().find(&node_of("bad-node")).is_none());
    world.gets(&mut founder, "more-2");
}

/// A request that waited too long isn't answered any more, and costs nothing.
#[test]
fn a_request_that_waited_too_long() {
    let (mut world, _) = World::with_founder(11);
    let node = Applicant::new("workload");
    world.admits(node.uuid(), "first");
    let octets = node.request("spare", world.today());
    let ticket = world.registry.ask(Way::Enroll, From::Stranger, octets);
    world.at().files.sim().now += ANSWER_LIMIT;
    world.freshen();
    assert_eq!(world.answer(ticket.unwrap()), Some(Err(Refusal::NotNow)));
    assert_eq!(
        world.node_state(node.uuid()),
        Some(PrincipalState::ADMITTED)
    );
}

/// Who may say what: a request counts only for the node that sends it.
#[test]
fn another_nodes_request() {
    let (mut world, _) = World::with_founder(12);
    let node = world.member("workload", "spare");
    let other = world.member("bad-node", "peer");
    world.pass(31);
    let today = world.today();
    let octets = node.request("more-10", today);
    let refused = |world: &mut World, way, from, octets: &[u8]| {
        let ended = world.ask(way, from, octets).unwrap();
        assert_eq!(ended.map(|_| ()).unwrap_err(), Refusal::Refused);
    };
    refused(&mut world, Way::Renew, From::Node(other.uuid()), &octets);
    refused(&mut world, Way::Enroll, From::Here, &octets);
    refused(&mut world, Way::Renew, From::Stranger, &octets);
    refused(&mut world, Way::Enroll, From::Stranger, &octets[1..]);
    // Its earlier key, whose certificate isn't in the tree any more.
    let mut other = other;
    world.gets(&mut other, "server");
    let old = world.certificates(other.uuid());
    let old = old.iter().find(|(_, key)| *key == hash_of("peer")).unwrap();
    world.deletes(&CA, &[old.0]);
    // Another node's key, now or before, and a node's genesis key.
    for (used, n) in [("peer", 0), ("server", 1), ("more-1", 2), ("bad-node", 3)] {
        world.pass(31 + n);
        assert_eq!(world.refuses(&node, used), Refusal::UsedKey, "{used}");
    }
    assert!(world.asks(&node, "more-10").unwrap().is_ok());
}

/// Nobody gets two certificates in 30 s, nor more than eight at a time, and
/// the same one as often as it asks.
#[test]
fn a_node_that_asks_too_often() {
    let (mut world, mut founder) = World::with_founder(13);
    let mut node = world.member("workload", "spare");
    assert_eq!(world.refuses(&node, "peer"), Refusal::NotNow);
    node.key = None;
    for _ in 0..3 {
        assert!(world.asks(&node, "spare").unwrap().is_ok());
    }
    node.key = Some("spare".into());
    for n in 0..LISTED - 1 {
        world.gets(&mut node, &common::more(10 + n));
    }
    world.pass(31);
    assert_eq!(world.refuses(&node, "peer"), Refusal::NotNow);
    assert_eq!(world.certificates(node.uuid()).len(), LISTED);

    // A week later all of them have ended. The tree lists them for some days
    // more, and the node gets one all the same.
    world.days(7, &mut founder, &mut 1);
    world.pass(600);
    assert!(world.certificates(node.uuid()).is_empty());
    assert!(world.listed(&MADE.ids.rpc_ca).len() > LISTED);
    world.gets(&mut node, "peer");
}

/// **A copy of a node's disk takes all the places that a node has.** The real
/// one gets its certificate at once, with a warning, and as soon as the copy
/// asks again both are stopped.
#[test]
fn a_copy_that_takes_every_place() {
    let (mut world, _) = World::with_founder(25);
    let mut node = world.member("workload", "spare");
    let id = node.uuid();
    let mut copy = node.clone();
    for n in 0..LISTED - 1 {
        world.gets(&mut copy, &common::more(10 + n));
    }
    world.pass(31);
    assert_eq!(world.refuses(&copy, "peer"), Refusal::NotNow);
    assert_eq!(world.noted(Note::Odd(id, Warning::OTHER_KEY)), 0);

    let got = world.asks(&node, "server").unwrap();
    assert!(got.is_ok(), "{:?}", got.map(|_| ()));
    node.key = Some("server".into());
    assert_eq!(world.noted(Note::Odd(id, Warning::OTHER_KEY)), 1);
    assert!(world.certificates(id).len() <= LISTED);
    world.pass(31);
    assert_eq!(world.refuses(&copy, "peer"), Refusal::Suspended);
    assert_eq!(world.refuses(&node, "peer"), Refusal::Suspended);
    let two = Suspension::TWO_MACHINES;
    assert_eq!(world.noted(Note::Suspended(id, two)), 1);
}

/// The same moment for both: a copy got its certificate a second ago. That is
/// no reason to forget what the real node's request shows.
#[test]
fn a_copy_that_was_a_moment_earlier() {
    let (mut world, _) = World::with_founder(26);
    let node = world.member("workload", "spare");
    let mut copy = node.clone();
    world.gets(&mut copy, "peer");
    assert!(world.asks(&node, "server").unwrap().is_ok());
    assert_eq!(world.refuses(&copy, "more-10"), Refusal::Suspended);
}

/// The policy denies a node, or the decision point doesn't answer. **Nothing
/// is signed then.**
#[test]
fn the_decision_point_is_asked_last() {
    let (mut world, _) = World::with_founder(14);
    let node = world.member("workload", "spare");
    world.pass(31);
    let id = node.uuid();
    world.at().denied.insert(id);
    world.at().calls.clear();
    assert_eq!(world.refuses(&node, "peer"), Refusal::NotApproved);
    assert_eq!(world.noted(Note::Denied(id)), 1);
    assert!(!world.at().calls.contains(&Call::Sign));
    world.at().denied.clear();
    world.at().fates = Box::new(|_, call| (call == Call::May).then_some(Fate::Fails));
    assert_eq!(world.refuses(&node, "peer"), Refusal::NotNow);
    assert!(!world.at().calls.contains(&Call::Sign));
    world.at().fates = Box::new(|_, _| None);
    world.at().calls.clear();
    assert!(world.asks(&node, "peer").unwrap().is_ok());
    let calls = world.at().calls.clone();
    // It has to know the tree that was looked at.
    let epoch = world.at().sets.last().unwrap().next - 1;
    assert_eq!(world.at().asked.last().unwrap().min_epoch, epoch);
    let place = |wanted| calls.iter().position(|call| *call == wanted).unwrap();
    // Between its yes and the signature there are only a date and a number.
    let between = &calls[place(Call::May) + 1..place(Call::Sign)];
    assert!(
        between
            .iter()
            .all(|c| matches!(c, Call::Date | Call::Random))
    );
    assert!(place(Call::Sign) < place(Call::WriteRow));
    assert!(place(Call::WriteRow) < place(Call::Submit));
}

/// The registry's store is empty again, as after a disk that was replaced by
/// one without it. The tree says who is a node, and the rows fill again.
#[test]
fn a_store_that_was_lost() {
    let (mut world, mut founder) = World::with_founder(15);
    let mut node = world.member("workload", "spare");
    let id = node.uuid();
    let lose = |world: &mut World| {
        world
            .at()
            .rows
            .iter_mut()
            .for_each(|row| *row = vec![0; SLOT]);
        world.restart(false);
        world.start();
        assert_eq!(world.registry.rows().all().count(), 0);
    };
    lose(&mut world);
    assert_eq!(world.shows(&node), NodeState::ACTIVE);
    world.gets(&mut node, "peer");
    world.gets(&mut founder, "more-2");
    let (_, row) = world.registry.rows().find(&id).unwrap();
    assert_eq!(row.history.newest().unwrap().key, hash_of("peer"));

    // A suspended node stays suspended, until the administrator chooses a key
    // that the registry has heard of again.
    let mut copy = node.clone();
    world.gets(&mut node, "server");
    world.gets(&mut copy, "more-10");
    world.pass(31);
    assert_eq!(world.refuses(&node, "more-11"), Refusal::Suspended);
    lose(&mut world);
    let admin = MADE.ids.administrator;
    let chosen = hash_of("server");
    let resume = |world: &mut World| world.with(|r| r.resume(admin, id, &chosen)).unwrap();
    assert_eq!(resume(&mut world), Err(Error::UnknownKey));
    world.pass(31);
    assert_eq!(world.refuses(&node, "more-11"), Refusal::Suspended);
    resume(&mut world).unwrap();
    world.pass(31);
    world.gets(&mut node, "more-11");
    assert_eq!(world.certificates(id).len(), 1);
}

impl World {
    /// The registry's store is empty again.
    fn loses_its_store(&mut self) {
        for row in &mut self.at().rows {
            *row = vec![0; SLOT];
        }
        self.restart(false);
        self.start();
    }

    /// Two machines have the node's identity, and both are stopped. It gives
    /// the real one, whose newest key is `peer`, and the copy, with `server`.
    fn two_machines(&mut self) -> (Applicant, Applicant) {
        let mut node = self.member("workload", "spare");
        let mut copy = node.clone();
        self.gets(&mut node, "peer");
        self.gets(&mut copy, "server");
        self.pass(31);
        assert_eq!(self.refuses(&node, "more-10"), Refusal::Suspended);
        (node, copy)
    }

    fn resume(&mut self, node: &Applicant, key: &str) -> Result<u64, Error> {
        self.freshen();
        let (admin, id) = (MADE.ids.administrator, node.uuid());
        self.with(|r| r.resume(admin, id, &hash_of(key))).unwrap()
    }
}

/// An administrator chose one of two machines, and then the store was lost.
/// The tree still has the chosen one's key. **So the other one doesn't come
/// back unseen:** its request is odd, and the next one of the right machine
/// stops both.
#[test]
fn a_choice_that_was_lost() {
    let (mut world, _) = World::with_founder(27);
    let (mut node, copy) = world.two_machines();
    let id = node.uuid();
    world.resume(&node, "peer").unwrap();
    world.gets(&mut node, "more-10");
    world.pass(31);
    assert_eq!(world.refuses(&copy, "more-11"), Refusal::Refused);

    let off = world.off();
    // The right machine asks first, and nothing is odd.
    world.loses_its_store();
    let odd = |world: &World| world.noted(Note::Odd(id, Warning::OTHER_KEY));
    let before = odd(&world);
    world.gets(&mut node.clone(), "more-12");
    assert_eq!(odd(&world), before);
    // The other one does.
    let mut world = World::start_from(off, 90);
    world.loses_its_store();
    world.pass(31);
    assert!(world.asks(&copy, "more-11").unwrap().is_ok());
    assert_eq!(odd(&world), 1);
    let keys = world.certificates(id);
    assert!(keys.iter().all(|(_, key)| *key != hash_of("more-10")));
    assert_eq!(world.refuses(&node, "more-12"), Refusal::Suspended);
    assert_eq!(world.refuses(&copy, "more-13"), Refusal::Suspended);
}

/// The store was lost, and a copy asks every five seconds. The right machine
/// asks once, and an administrator can choose its key, also much later.
#[test]
fn a_copy_that_asks_all_the_time() {
    let (mut world, _) = World::with_founder(28);
    let (node, copy) = world.two_machines();
    world.loses_its_store();
    let ask = |world: &mut World, times: usize| {
        for _ in 0..times {
            world.pass(5);
            assert_eq!(world.refuses(&copy, "more-11"), Refusal::Suspended);
        }
    };
    ask(&mut world, 8);
    assert_eq!(world.resume(&node, "peer"), Err(Error::UnknownKey));
    assert_eq!(world.refuses(&node, "more-10"), Refusal::Suspended);
    world.at().calls.clear();
    ask(&mut world, 24);
    // Two minutes, and no more than one line of the store in each half.
    let writes = |call: &&Call| **call == Call::WriteRow;
    let writes = world.at().calls.iter().filter(writes).count();
    assert!((1..=5).contains(&writes), "{writes} writes");
    world.resume(&node, "peer").unwrap();
    assert!(world.asks(&node, "more-10").unwrap().is_ok());
}

/// The administrator chooses the other machine at each moment of a request by
/// the one that was chosen before. **The last choice holds,** and the other
/// key never has a certificate then.
#[test]
fn a_choice_during_a_request() {
    let (mut world, _) = World::with_founder(29);
    let (mut node, _) = world.two_machines();
    let id = node.uuid();
    world.resume(&node, "peer").unwrap();
    world.gets(&mut node, "more-10");
    world.pass(31);
    let octets = node.request("more-12", world.today());
    let off = world.off();
    let mut bound = world::model::Bound::new(40, 30);
    let mut steps = 0;
    loop {
        bound.step();
        let mut world = World::start_from(off.clone(), 91);
        world.freshen();
        let ticket = world
            .registry
            .ask(Way::Renew, From::Node(id), octets.clone());
        let ticket = ticket.unwrap();
        let mut early = None;
        for _ in 0..steps {
            world.freshen();
            world.work();
            early = early.or(world.registry.take());
        }
        let is_over = early.is_some();
        world.resume(&node, "server").unwrap();
        if !is_over {
            let answer = world.answer(ticket).unwrap();
            assert!(answer.is_err(), "after {steps} steps");
        }
        world.pass(70);
        let (_, row) = world.registry.rows().find(&id).unwrap();
        let newest = row.history.newest().unwrap().key;
        assert_eq!(newest, hash_of("server"), "after {steps} steps");
        let keys = world.certificates(id);
        let is_chosen = |(_, key): &(_, [u8; 32])| *key == hash_of("server");
        assert!(keys.iter().all(is_chosen), "after {steps} steps");
        if is_over {
            assert!(steps >= 6, "{steps} steps");
            break;
        }
        steps += 1;
    }
}

/// The registry's store is older than the tree: what the tree says counts.
#[test]
fn a_store_from_before() {
    let (mut world, _) = World::with_founder(16);
    let mut node = world.member("workload", "spare");
    let id = node.uuid();
    let before = world.at().rows.clone();
    let mut copy = node.clone();
    world.gets(&mut node, "peer");
    world.gets(&mut copy, "server");
    world.pass(31);
    assert_eq!(world.refuses(&node, "more-10"), Refusal::Suspended);
    let restore = |world: &mut World| {
        world.at().rows = before.clone();
        world.restart(false);
        world.start();
    };
    restore(&mut world);
    assert_eq!(world.shows(&node), NodeState::SUSPENDED);
    world.pass(31);
    assert_eq!(world.refuses(&copy, "more-10"), Refusal::Suspended);
    // And the other way: the tree was resumed, and the row is suspended.
    let suspended = world.at().rows.clone();
    let admin = MADE.ids.administrator;
    let chosen = hash_of("server");
    world
        .with(|r| r.resume(admin, id, &chosen))
        .unwrap()
        .unwrap();
    world.at().rows = suspended;
    world.restart(false);
    world.start();
    assert_eq!(world.shows(&node), NodeState::ACTIVE);
    world.pass(31);
    world.gets(&mut copy, "more-12");
}

/// The log is full. The node keeps its row, and gets the same certificate
/// once there is room.
#[test]
fn a_full_log() {
    let (mut world, _) = World::with_founder(17);
    let node = world.member("workload", "spare");
    world.pass(31);
    world.at().full = true;
    assert_eq!(world.refuses(&node, "peer"), Refusal::NotNow);
    assert!(world.noted(Note::Trouble(Trouble::NoSpace)) > 0);
    assert_eq!(world.certificates(node.uuid()).len(), 1);
    let (_, row) = world.registry.rows().find(&node.uuid()).unwrap();
    assert_eq!(row.pending, Some(Pending::CERTIFICATE));
    let kept = row.certificate.clone().unwrap();
    world.at().full = false;
    // The registry tries again by itself.
    world.pass(300);
    assert_eq!(world.certificates(node.uuid()).len(), 2);
    let got = world.asks(&node, "peer").unwrap().unwrap();
    assert_eq!(got.as_der(), kept);
}

/// A certificate that isn't in the tree yet is given up if it has ended by
/// then, or if its node was suspended.
#[test]
fn a_certificate_that_is_given_up() {
    for is_suspended in [false, true] {
        let (mut world, mut founder) = World::with_founder(17);
        let mut node = world.member("workload", "spare");
        let id = node.uuid();
        world.pass(31);
        world.at().full = true;
        assert_eq!(world.refuses(&node, "peer"), Refusal::NotNow);
        if is_suspended {
            suspend(&mut world, id);
        } else {
            world.pass(8 * DAY as u64);
        }
        world.at().full = false;
        world.pass(300);
        let before = usize::from(is_suspended);
        assert_eq!(world.certificates(id).len(), before);
        let (_, row) = world.registry.rows().find(&id).unwrap();
        assert_eq!((row.pending, &row.certificate), (None, &None));
        assert_eq!(world.noted(Note::Dropped(id)), 1);
        if is_suspended {
            assert_eq!(world.refuses(&node, "peer"), Refusal::Suspended);
        } else {
            world.gets(&mut founder, "more-2");
            world.gets(&mut node, "server");
        }
    }
}

/// The clock stands still between two certificates, or goes back a little.
/// The next one begins later all the same.
#[test]
fn a_clock_that_goes_back() {
    let (mut world, _) = World::with_founder(18);
    let mut node = world.member("workload", "spare");
    let mut last = i64::MIN;
    for (n, back) in [0, 40, 35].into_iter().enumerate() {
        *world.at().files.sim().date.as_mut().unwrap() -= back;
        let got = world.gets(&mut node, &common::more(10 + n));
        let from = got.validity().not_before().seconds();
        assert!(from > last && from <= world.today());
        last = from;
    }
    // Nobody gets one that would begin in the future.
    *world.at().files.sim().date.as_mut().unwrap() -= 3_600;
    world.pass(31);
    assert_eq!(world.refuses(&node, "peer"), Refusal::NotNow);
}

/// Another writer's set comes just before each of the registry's.
#[test]
fn others_write_too() {
    let (mut world, _) = World::with_founder(19);
    let node = Applicant::new("workload");
    world.admits(node.uuid(), "first");
    let mut n = 0;
    world.at().before = Some(Box::new(move |service| {
        n += 1;
        if n <= 3 {
            let who = world::person(50 + n);
            service.make(&REGISTRY, [world::active(&who)]);
        }
    }));
    assert!(world.asks(&node, "spare").unwrap().is_ok());
    assert_eq!(world.certificates(node.uuid()).len(), 1);
    // Somebody writes all the time. The next try goes well.
    world.pass(31);
    let node = Applicant {
        key: Some("spare".into()),
        ..node
    };
    let mut n = 0;
    world.at().before = Some(Box::new(move |service| {
        n += 1;
        let who = world::person(100 + n);
        service.make(&REGISTRY, [world::active(&who)]);
    }));
    assert_eq!(world.refuses(&node, "peer"), Refusal::NotNow);
    world.at().before = None;
    assert!(world.asks(&node, "peer").unwrap().is_ok());
    assert_eq!(world.certificates(node.uuid()).len(), 2);
}

/// The administrator removes the node, or takes the approval back, at each
/// moment of a request, or somebody suspends it. **No certificate of a removed node ever counts.**
#[test]
fn a_node_that_is_removed_meanwhile() {
    for (is_member, suspends) in [(false, false), (true, false), (true, true)] {
        let make = || {
            let (mut world, _) = World::with_founder(20);
            let mut node = Applicant::new("workload");
            world.admits(node.uuid(), "first");
            if is_member {
                world.gets(&mut node, "spare");
                world.pass(31);
            }
            let octets = node.request("peer", world.today());
            let (way, from) = match is_member {
                true => (Way::Renew, From::Node(node.uuid())),
                false => (Way::Enroll, From::Stranger),
            };
            let ticket = world.registry.ask(way, from, octets).unwrap();
            (world, node, ticket)
        };
        let mut steps = 0;
        let mut bound = world::model::Bound::new(40, 30);
        loop {
            bound.step();
            let (mut world, node, ticket) = make();
            let mut early = None;
            for _ in 0..steps {
                world.freshen();
                world.work();
                early = early.or(world.registry.take());
            }
            if early.is_some() {
                assert!(steps >= 5, "{steps} steps");
                break;
            }
            let (admin, id) = (MADE.ids.administrator, node.uuid());
            let object = node_object(id).unwrap();
            let done = match is_member {
                true if suspends => {
                    suspend(&mut world, id);
                    Some(Ok(()))
                }
                true => world.with(|r| r.revoke(admin, object).map(|_| ())),
                false => world.with(|r| r.withdraw(admin, id).map(|_| ())),
            };
            let answer = world.answer(ticket).unwrap();
            match done.unwrap() {
                Ok(()) => {
                    let want = match is_member {
                        true if suspends => Refusal::Suspended,
                        true => Refusal::Removed,
                        false => Refusal::NotApproved,
                    };
                    assert_eq!(answer, Err(want), "after {steps} steps");
                    assert_ne!(world.node_state(id), Some(PrincipalState::ACTIVE));
                    if !is_member {
                        assert!(world.certificates(id).is_empty());
                    }
                }
                Err(Error::InUse) => assert!(answer.is_ok()),
                Err(e) => panic!("{e:?}"),
            }
            steps += 1;
        }
    }
}

/// An approval ends, and is given anew. A week after its end it is deleted.
#[test]
fn an_approval_that_ends() {
    let (mut world, mut founder) = World::with_founder(21);
    let mut node = Applicant::new("workload");
    let id = node.uuid();
    world.admits(id, "first");
    world.days(8, &mut founder, &mut 1);
    assert_eq!(world.refuses(&node, "spare"), Refusal::ApprovalEnded);
    world.admits(id, "second");
    world.days(8, &mut founder, &mut 4);
    assert_eq!(world.refuses(&node, "spare"), Refusal::ApprovalEnded);
    world.days(7, &mut founder, &mut 6);
    assert_eq!(world.node_state(id), None);
    assert_eq!(world.refuses(&node, "spare"), Refusal::NotApproved);
    assert_eq!(world.noted(Note::Ended(1)), 1);
    world.admits(id, "third");
    world.gets(&mut node, "spare");
}

/// A node asked in time, but the log was full, and then the founding node was
/// off until the approval had ended. **Without a date nobody can say so,** and
/// the node isn't let in until there is one.
#[test]
fn an_approval_that_ended_before_there_was_a_date() {
    for days in [1, 8] {
        let (mut world, _) = World::with_founder(30);
        let node = Applicant::new("workload");
        let id = node.uuid();
        world.admits(id, "first");
        world.at().full = true;
        assert_eq!(world.refuses(&node, "spare"), Refusal::NotNow);
        let mut off = world.off();
        off.now += days * DAY as u64 * SECOND;
        let date = off.date.take();
        let mut world = World::start_from(off, 92);
        world.pass(300);
        let state = Some(PrincipalState::ADMITTED);
        assert_eq!(world.node_state(id), state, "{days} days");
        world.at().files.sim().date = date;
        world.pass(300);
        let state = match days {
            1 => PrincipalState::ACTIVE,
            _ => PrincipalState::ADMITTED,
        };
        assert_eq!(world.node_state(id), Some(state), "{days} days");
    }
}

/// The founding node was away for longer than its certificate lasts. It comes
/// first again, and then the others.
#[test]
fn a_founding_node_that_was_off() {
    let (mut world, mut founder) = World::with_founder(22);
    let mut node = world.member("workload", "spare");
    world.pass(9 * DAY as u64);
    assert_eq!(world.refuses(&node, "peer"), Refusal::NotNow);
    world.gets(&mut founder, "more-2");
    world.gets(&mut node, "peer");
}

/// The realm got a new key for its tree. Its nodes renew as before.
#[test]
fn a_repaired_realm() {
    let (mut world, _) = World::with_founder(23);
    let mut node = world.member("workload", "spare");
    let today = world.today();
    world.repair(2, today, 2);
    world.gets(&mut node, "peer");
}

/// **What the certificates of 32 nodes take in the audit log, which keeps a
/// year:** less than half of what usual sets have, though each node renews as
/// often as it may, every 2.8 days (ADR 0095, rule 16).
#[test]
fn what_a_certificate_takes_in_the_log() {
    let (mut world, mut founder) = World::with_founder(24);
    let contents = |world: &World| world.at().authz.state().unwrap().contents();
    // The longest name that an administrator can give.
    let mut node = Applicant::new("workload");
    let before = contents(&world);
    world.admits(node.uuid(), &"n".repeat(63));
    let approval = contents(&world) - before;
    let before = contents(&world);
    world.gets(&mut node, "spare");
    let first = contents(&world) - before;
    // One renewal, and nothing else.
    world.pass(31);
    let before = contents(&world);
    assert!(world.asks(&node, "peer").unwrap().is_ok());
    node.key = Some("peer".into());
    let renewal = contents(&world) - before;

    // Each of two nodes renews 20 times, and what has ended is deleted. By the
    // end of it as many were deleted as were added.
    let day = DAY as u64;
    let round = |world: &mut World, founder: &mut Applicant, node: &mut Applicant, n: usize| {
        world.pass(day * 28 / 20);
        world.gets(founder, &common::more(1 + n % 9));
        world.pass(day * 28 / 20);
        world.gets(node, &common::more(10 + n % 12));
    };
    for n in 0..4 {
        round(&mut world, &mut founder, &mut node, n + 1);
    }
    let before = contents(&world);
    for n in 4..24 {
        round(&mut world, &mut founder, &mut node, n + 1);
    }
    let each = (contents(&world) - before).div_ceil(40);
    let year = 365 * 10_u64.pow(6) / 2_800_000 + 1;
    let all = ROWS as u64 * year * each;
    let most = LOG_USUAL.contents;
    println!(
        "an approval: {approval} octets; a first certificate: {first}; a renewal: {renewal}; \
         with its deletion: {each}; {ROWS} nodes in a year: {all} of {most}, {}%",
        all * 100 / most
    );
    assert!(renewal < each && all <= most / 2, "{all} of {most}");
}
