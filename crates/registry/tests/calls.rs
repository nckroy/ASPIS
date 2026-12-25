// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **What goes wrong at each call.** Every call that the registry makes fails,
//! loses its answer, or is the last one before a crash, one at a time.
//! Afterward one certificate counts or none, whoever got an answer has what
//! the answer says, and a next try ends well.

/// The ceremony's TEST keys and papers.
#[path = "../../ceremony/tests/common/mod.rs"]
mod common;
mod world;

use aspis_object_id::{Class, ObjectId, Uuid, well_known::node_object};
use aspis_registry::{
    admin::Error,
    ca::{From, Refusal, Way},
    history::Warning,
    outside::Note,
};
use aspis_tree::record::{PrincipalKind, PrincipalState};
use world::{
    Call, FATES, Fate, MADE, Off, SECOND, World,
    authz::records::REGISTRY,
    made_id,
    model::Bound,
    node::{Applicant, hash_of},
};

fn admin() -> ObjectId {
    MADE.ids.administrator
}

/// Runs `act` in a copy of the world `from`, once for each call and each fate
/// of that call. `after` then looks at what is left.
fn at_every_call<T>(
    from: &Off,
    act: impl Fn(&mut World) -> Option<T>,
    after: impl Fn(&mut World, Option<T>, &str),
) {
    let run = |fate: Option<(usize, Fate)>| {
        let mut world = World::start_from(from.clone(), 77);
        world.freshen();
        world.at().calls.clear();
        if let Some((at, fate)) = fate {
            world.at().fates = Box::new(move |n, _| (n == at).then_some(fate));
        }
        let done = act(&mut world);
        world.at().fates = Box::new(|_, _| None);
        let calls = world.at().calls.clone();
        world.start();
        (world, done, calls)
    };
    let (mut world, done, calls) = run(None);
    let calls: Vec<Call> = calls;
    assert!(done.is_some());
    after(&mut world, done, "all well");
    println!("{} calls", calls.len());
    let mut bound = Bound::new(2_000, 150);
    for (at, call) in calls.iter().enumerate() {
        for fate in FATES {
            bound.step();
            let (mut world, done, made) = run(Some((at, fate)));
            let what = format!("call {at}, {call:?}, {fate:?}");
            assert_eq!(made.get(at), Some(call), "the runs are alike: {what}");
            let crashes = matches!(fate, Fate::Crash { .. });
            assert_eq!(world.crashes, usize::from(crashes), "{what}");
            after(&mut world, done, &what);
        }
    }
}

/// What must hold of a node after its request for `new`, however it went.
/// `before` is how many certificates it had.
fn whole(
    world: &mut World,
    node: &Applicant,
    new: &str,
    before: usize,
    done: Option<Result<(), Refusal>>,
    what: &str,
) {
    let id = node.uuid();
    let count = |world: &mut World| {
        let all = world.certificates(id);
        assert!((before..=before + 1).contains(&all.len()), "{what}");
        let new = all.iter().filter(|(_, key)| *key == hash_of(new)).count();
        assert_eq!(all.len(), before + new, "{what}");
        new
    };
    let now = count(world);
    if let Some(Ok(())) = done {
        assert_eq!(now, 1, "an answer without a certificate: {what}");
    }
    // The registry settles by itself what it had begun, and never makes a
    // second one.
    world.pass(70);
    let settled = count(world);
    assert!(settled >= now, "{what}");
    let pending = |world: &World| {
        let mut rows = world.registry.rows().all();
        rows.any(|(_, row)| row.pending.is_some())
    };
    assert!(!pending(world), "{what}");
    let ended = world.asks(node, new).expect("no crash");
    let got = ended.unwrap_or_else(|e| panic!("{e:?}: {what}"));
    assert_eq!(count(world), 1, "{what}");
    // What it gets is what the tree has.
    let key = aspis_crypto::hash::sha3_256(got.public_key_octets());
    assert!(world.certificates(id).iter().any(|(_, k)| *k == key));
    assert_eq!(world.node_state(id), Some(PrincipalState::ACTIVE), "{what}");
    assert!(!pending(world), "{what}");
}

fn ended(answer: Option<world::node::Ended>) -> Option<Result<(), Refusal>> {
    answer.map(|answer| answer.map(|_| ()))
}

/// The first certificate of an approved node.
#[test]
fn a_first_certificate() {
    let (mut world, _) = World::with_founder(1);
    let node = Applicant::new("workload");
    world.admits(node.uuid(), "first");
    let octets = node.request("spare", world.today());
    at_every_call(
        &world.off(),
        |world| ended(world.ask(Way::Enroll, From::Stranger, &octets)),
        |world, done, what| whole(world, &node, "spare", 0, done, what),
    );
}

/// The founding node's first one, which revokes the ceremony's.
#[test]
fn the_founding_nodes_certificate() {
    let mut world = World::new(2);
    let node = Applicant::founder();
    let octets = node.request("more-1", world.today());
    let own = node_object(node.uuid()).unwrap();
    at_every_call(
        &world.off(),
        |world| ended(world.ask(Way::Enroll, From::Here, &octets)),
        |world, done, what| {
            whole(world, &node, "more-1", 0, done, what);
            assert!(world.listed(&own).is_empty(), "{what}");
        },
    );
    world.idle();
}

/// A renewal, and one that pushes another machine aside.
#[test]
fn a_renewal() {
    let (mut world, _) = World::with_founder(3);
    let mut node = world.member("workload", "spare");
    let copy = node.clone();
    world.pass(31);
    let octets = node.request("peer", world.today());
    let from = From::Node(node.uuid());
    at_every_call(
        &world.off(),
        |world| ended(world.ask(Way::Renew, from, &octets)),
        |world, done, what| whole(world, &node, "peer", 1, done, what),
    );
    // The other machine's first one is deleted with the same set.
    world.gets(&mut node, "peer");
    world.pass(31);
    let octets = copy.request("server", world.today());
    at_every_call(
        &world.off(),
        |world| ended(world.ask(Way::Renew, from, &octets)),
        |world, done, what| {
            world.pass(70);
            let got = world.asks(&copy, "server").unwrap();
            assert!(got.is_ok(), "{what}");
            let keys: Vec<_> = world.certificates(node.uuid());
            let has = |name| keys.iter().any(|(_, key)| *key == hash_of(name));
            assert!(has("server") && !has("peer"), "{done:?}, {what}");
        },
    );
}

/// Two machines have one identity. **From the answer on, neither has a
/// certificate that counts,** and none gets another one, whatever was lost.
#[test]
fn a_suspension() {
    let (mut world, _) = World::with_founder(4);
    let mut node = world.member("workload", "spare");
    let id = node.uuid();
    let mut copy = node.clone();
    world.gets(&mut node, "peer");
    world.gets(&mut copy, "server");
    world.pass(31);
    let octets = node.request("more-10", world.today());
    at_every_call(
        &world.off(),
        |world| ended(world.ask(Way::Renew, From::Node(id), &octets)),
        |world, done, what| {
            assert_ne!(done, Some(Ok(())), "{what}");
            // If nothing was decided, the next request decides it.
            world.pass(70);
            let next = world.asks(&node, "more-10").unwrap();
            assert_eq!(next.map(|_| ()), Err(Refusal::Suspended), "{what}");
            let state = Some(PrincipalState::SUSPENDED);
            assert_eq!(world.node_state(id), state, "{what}");
            world.pass(31);
            let other = world.asks(&copy, "more-11").unwrap();
            assert_eq!(other.map(|_| ()), Err(Refusal::Suspended), "{what}");
        },
    );
}

/// Whether the log has a line of this. After a crash there may be two.
fn is_noted(world: &World, wanted: Note) -> bool {
    world.at().notes.contains(&wanted)
}

/// A node comes back after a month, with its old key or with none. **What the
/// store counts is in the log too,** wherever the program ended.
#[test]
fn a_return() {
    let (mut world, mut founder) = World::with_founder(9);
    let mut node = world.member("workload", "spare");
    let id = node.uuid();
    world.days(30, &mut founder, &mut 0);
    node.key = None;
    let octets = node.request("peer", world.today());
    at_every_call(
        &world.off(),
        |world| ended(world.ask(Way::Enroll, From::Stranger, &octets)),
        |world, done, what| {
            whole(world, &node, "peer", 0, done, what);
            let (_, row) = world.registry.rows().find(&id).unwrap();
            assert_eq!(row.history.returns, 1, "{what}");
            assert!(is_noted(world, Note::Returned(id)), "{what}");
            assert!(is_noted(world, Note::Odd(id, Warning::NO_KEY)), "{what}");
            assert!(is_noted(world, Note::Certified(id)), "{what}");
            // The audit log says whose certificate it is.
            let actors: Vec<_> = world.at().sets.iter().map(|set| set.actor).collect();
            assert_eq!(actors, [node_object(id)], "{what}");
        },
    );
}

type Told = Result<u64, Error>;

/// The administrator chooses a key. The answer says whether it holds, and a
/// second word ends well.
#[test]
fn a_choice() {
    let (mut world, _) = World::with_founder(5);
    let mut node = world.member("workload", "spare");
    let id = node.uuid();
    let mut copy = node.clone();
    world.gets(&mut node, "peer");
    world.gets(&mut copy, "server");
    world.pass(31);
    assert_eq!(world.refuses(&node, "more-10"), Refusal::Suspended);
    world.pass(31);
    let chosen = hash_of("server");
    let resume =
        |world: &mut World| -> Option<Told> { world.with(|r| r.resume(admin(), id, &chosen)) };
    at_every_call(&world.off(), resume, |world, done, what| {
        let state = world.node_state(id);
        match done {
            Some(Ok(_)) => assert_eq!(state, Some(PrincipalState::ACTIVE), "{what}"),
            Some(Err(Error::NotNow(_))) => {
                // Nothing was changed, and nothing changes by itself.
                world.pass(70);
                let state = world.node_state(id);
                assert_eq!(state, Some(PrincipalState::SUSPENDED), "{what}");
            }
            _ => {}
        }
        // If the registry goes on with it by itself, that is still the
        // administrator's choice, and in both logs.
        world.pass(70);
        if world.node_state(id) == Some(PrincipalState::ACTIVE) {
            assert!(is_noted(world, Note::Resumed(id)), "{what}");
        }
        resume(world)
            .unwrap()
            .unwrap_or_else(|e| panic!("{e:?}: {what}"));
        let sets = world.at().sets.clone();
        assert!(!sets.is_empty(), "{what}");
        for set in sets {
            assert_eq!(set.actor, Some(admin()), "{what}");
        }
        let state = world.node_state(id);
        assert_eq!(state, Some(PrincipalState::ACTIVE), "{what}");
        let listed = world.certificates(id);
        assert!(listed.iter().all(|(_, key)| *key == chosen), "{what}");
        world.pass(31);
        let refused = world.asks(&node, "more-10").unwrap();
        assert_eq!(refused.map(|_| ()), Err(Refusal::Refused), "{what}");
        assert!(world.asks(&copy, "more-11").unwrap().is_ok(), "{what}");
    });
}

/// An approval, its end, and a node that is removed with two programs.
#[test]
fn what_administrators_do() {
    let (mut world, _) = World::with_founder(6);
    let new = Uuid::v8_from_hash(&[9; 16]);
    let state = |world: &mut World, id: Uuid| world.node_state(id);
    at_every_call(
        &world.off(),
        |world| world.with(|r| r.admit(admin(), new, "new", 7).map(|(epoch, _)| epoch)),
        |world, done: Option<Told>, what| {
            let is_there = state(world, new).is_some();
            match done {
                Some(Ok(_)) => assert!(is_there, "{what}"),
                Some(Err(Error::NotNow(_))) => assert!(!is_there, "{what}"),
                _ => {}
            }
            let again = world.with(|r| r.admit(admin(), new, "new", 7)).unwrap();
            assert!(again.is_ok(), "{again:?}: {what}");
            assert!(state(world, new).is_some(), "{what}");
            assert!(is_noted(world, Note::Approved(new)), "{what}");
        },
    );
    world.admits(new, "new");
    at_every_call(
        &world.off(),
        |world| world.with(|r| r.withdraw(admin(), new)),
        |world, done: Option<Told>, what| {
            let is_there = state(world, new).is_some();
            match done {
                Some(Ok(_)) => assert!(!is_there, "{what}"),
                Some(Err(Error::NotNow(_))) => assert!(is_there, "{what}"),
                _ => {}
            }
            let again = world.with(|r| r.withdraw(admin(), new)).unwrap();
            let want = |e| is_there && e;
            assert_eq!(again.is_ok(), want(true), "{again:?}: {what}");
            assert!(state(world, new).is_none(), "{what}");
        },
    );
    let node = world.member("workload", "spare");
    let id = node_object(node.uuid()).unwrap();
    let programs = [1, 2].map(|n| made_id(node.uuid(), n, Class::PRINCIPAL));
    for program in &programs {
        world.adds(program, PrincipalKind::SERVICE, &[]);
    }
    at_every_call(
        &world.off(),
        |world| world.with(|r| r.revoke(admin(), id).map(|gone| gone.epoch)),
        |world, done: Option<Told>, what| {
            let is_gone = world.is_removed(&id);
            match done {
                Some(Ok(_)) => assert!(is_gone, "{what}"),
                Some(Err(Error::NotNow(_))) => assert!(!is_gone, "{what}"),
                _ => {}
            }
            let again = world.with(|r| r.revoke(admin(), id)).unwrap();
            match is_gone {
                true => assert_eq!(again, Err(Error::Removed), "{what}"),
                false => assert!(again.is_ok(), "{what}"),
            }
            assert!(world.is_removed(&id), "{what}");
            assert!(programs.iter().all(|p| world.is_removed(p)), "{what}");
            assert!(is_noted(world, Note::Removed(id)), "{what}");
        },
    );
}

/// So many programs of a node.
fn with_programs(world: &mut World, node: Uuid, count: u64) -> Vec<ObjectId> {
    let made = |n| made_id(node, n, Class::PRINCIPAL);
    let programs: Vec<_> = (0..count).map(made).collect();
    for some in programs.chunks(35) {
        let write = |id| world::principal(id, PrincipalKind::SERVICE, &[]);
        world.make(&REGISTRY, some.iter().map(write).collect::<Vec<_>>());
    }
    programs
}

/// A node with so many programs that it takes two sets to remove it. **"Not
/// now" says that nothing was changed,** and "unsigned" that all of it is
/// stored. After the first set neither would be true.
#[test]
fn a_removal_in_two_sets() {
    let (mut world, _) = World::with_founder(10);
    let node = world.member("workload", "spare");
    let id = node_object(node.uuid()).unwrap();
    let programs = with_programs(&mut world, node.uuid(), 70);
    let left = |world: &mut World| {
        let left = programs.iter().filter(|id| !world.is_removed(id)).count();
        left + usize::from(!world.is_removed(&id))
    };
    let revoke = |world: &mut World| world.with(|r| r.revoke(admin(), id));
    at_every_call(&world.off(), revoke, |world, done, what| {
        let left = left(world);
        match done {
            Some(Ok(gone)) => assert_eq!((left, gone.ended), (0, 70), "{what}"),
            Some(Err(Error::Unsigned(_))) => assert_eq!(left, 0, "{what}"),
            Some(Err(Error::Unfinished)) | None => {}
            Some(Err(e)) => assert_eq!(left, 71, "{e:?}: {what}"),
        }
        let again = revoke(world).unwrap();
        match left {
            0 => assert_eq!(again, Err(Error::Removed), "{what}"),
            // It counts those that this call ended.
            _ => assert_eq!(again.unwrap().ended, left - 1, "{what}"),
        }
        assert!(is_noted(world, Note::Removed(id)), "{what}");
    });
}

/// The root is stored and never signed in time: the answer says so, and there
/// is a line for whatever was done.
#[test]
fn a_signature_that_is_late() {
    let (mut world, _) = World::with_founder(11);
    let new = Uuid::v8_from_hash(&[9; 16]);
    world.at().unsigned = true;
    let done = world.with(|r| r.admit(admin(), new, "new", 7)).unwrap();
    assert!(matches!(done, Err(Error::Unsigned(_))), "{done:?}");
    assert!(is_noted(&world, Note::Approved(new)));
    let done = world.with(|r| r.withdraw(admin(), new)).unwrap();
    assert!(matches!(done, Err(Error::Unsigned(_))), "{done:?}");
    assert!(is_noted(&world, Note::Withdrawn(new)));
    let service = made_id(common::node(), 0x30_0000, Class::PRINCIPAL);
    world.adds(&service, PrincipalKind::SERVICE, &[]);
    let done = world.with(|r| r.revoke(admin(), service)).unwrap();
    assert!(matches!(done, Err(Error::Unsigned(_))), "{done:?}");
    assert!(is_noted(&world, Note::Removed(service)));

    // The first of two sets: the node isn't removed yet, and nobody says so.
    world.at().unsigned = false;
    let node = world.member("workload", "spare");
    let id = node_object(node.uuid()).unwrap();
    with_programs(&mut world, node.uuid(), 70);
    world.at().unsigned = true;
    let revoke = |world: &mut World| world.with(|r| r.revoke(admin(), id)).unwrap();
    assert_eq!(revoke(&mut world), Err(Error::Unfinished));
    assert!(!world.is_removed(&id));
    assert!(!is_noted(&world, Note::Removed(id)));
    assert!(matches!(revoke(&mut world), Err(Error::Unsigned(_))));
    assert!(world.is_removed(&id));
    assert!(is_noted(&world, Note::Removed(id)));
}

/// The start itself, with a certificate that isn't in the tree yet: a start
/// that is stopped at any call is followed by one that ends well.
#[test]
fn a_start() {
    let (mut world, _) = World::with_founder(7);
    let node = world.member("workload", "spare");
    world.pass(31);
    let octets = node.request("peer", world.today());
    // The program ends right before the set is sent.
    world.at().fates = Box::new(|_, call| {
        (call == Call::Submit).then_some(Fate::Crash {
            done: false,
            power: true,
        })
    });
    let from = From::Node(node.uuid());
    assert!(world.ask(Way::Renew, from, &octets).is_none());
    world.at().fates = Box::new(|_, _| None);
    let off = world.off();

    let count = {
        let world = World::start_from(off.clone(), 78);
        let count = world.at().calls.len();
        assert!(count > 32);
        count
    };
    let mut bound = Bound::new(2_000, 150);
    for at in 0..count + 8 {
        for fate in FATES {
            bound.step();
            let mut world = World::start_from(off.clone(), 78);
            world.restart(true);
            world.at().calls.clear();
            world.at().fates = Box::new(move |n, _| (n == at).then_some(fate));
            world.start();
            world.pass(70);
            world.at().fates = Box::new(|_, _| None);
            world.pass(70);
            let what = format!("call {at}, {fate:?}");
            assert_eq!(world.certificates(node.uuid()).len(), 2, "{what}");
            let got = world.asks(&node, "peer").unwrap();
            assert!(got.is_ok(), "{what}");
            assert_eq!(world.certificates(node.uuid()).len(), 2, "{what}");
        }
    }
}

/// Something doesn't answer for a whole minute, whatever it is. The node hears
/// `not_now` in time, and gets its certificate when all is well.
#[test]
fn a_service_that_never_answers() {
    let (mut world, _) = World::with_founder(8);
    let node = world.member("workload", "spare");
    world.pass(31);
    let octets = node.request("peer", world.today());
    let off = world.off();
    let all = [
        Call::Reach,
        Call::Submit,
        Call::Sign,
        Call::May,
        Call::WriteRow,
        Call::Random,
        Call::Date,
        Call::Newest,
        Call::Trust,
        Call::File,
        Call::Prove,
    ];
    for silent in all {
        for done in [false, true] {
            let mut world = World::start_from(off.clone(), 79);
            world.at().fates =
                Box::new(move |_, call| (call == silent).then_some(Fate::Lost { done }));
            let began = world.now();
            let got = world.ask(Way::Renew, From::Node(node.uuid()), &octets);
            let took = (world.now() - began) / SECOND;
            assert!(took <= 80, "{silent:?}: {took} s");
            let got = got.unwrap().map(|_| ());
            // The tree's own answers may do for a lost one.
            let may_do = done && matches!(silent, Call::Submit | Call::WriteRow);
            if !(may_do && got.is_ok()) {
                assert_eq!(got, Err(Refusal::NotNow), "{silent:?}, {done}");
            }
            world.at().fates = Box::new(|_, _| None);
            let what = format!("{silent:?}, {done}");
            whole(&mut world, &node, "peer", 1, Some(got), &what);
        }
    }
}
