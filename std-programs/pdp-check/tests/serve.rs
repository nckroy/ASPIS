// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server of `aspis.pdp/1` on a model of the kernel, with a clock that
//! moves only when a test says so. **Nothing here says how long anything takes
//! on ASPIS.**

mod common;
#[expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "another workspace's helpers: they parse numbers, and print seeds"
)]
#[path = "../../../crates/tree-replica/tests/common/mod.rs"]
mod replica;
mod site;

use std::{
    cell::RefCell,
    collections::{BTreeSet, VecDeque},
    rc::Rc,
};

use aspis_authzen::Asked;
use aspis_object_id::Class;
use aspis_pdp::{
    Piece, cost,
    serve::{Ended, State, Task},
};
use aspis_policy::grants::Moment;
use aspis_policy_load::tree::{STATICS, Stopped};
use aspis_session::{Stop, Until};
use aspis_tree::{
    Key, Path,
    record::{Entry, SchemaFragment, encode},
};
use aspis_tree_replica::{Pins, Replica, Roots, Seen, Time, source::Refused};
use aspis_x509::EnterpriseNumber;
use common::*;
use idl_rt::view::Unknown;
use serde_json::json;
use shared::realm::Flat;
use site::*;

const S: u64 = 1_000;
const MINUTE: u64 = 60 * S;

fn ms(time: std::time::Duration) -> u64 {
    time.as_millis() as u64
}

/// A fragment under an interface's ID that is made from `n`.
fn fragment(n: usize, text: &str) -> (Path, Vec<u8>) {
    let interface = shared::realm::id(0x50_0000 + n as u64, Class::INTERFACE);
    let record = encode(&Entry::Schema(SchemaFragment {
        interface: interface.octets(),
        major: 1,
        minor: 0,
        text: text.into(),
        unknown_: Unknown::default(),
    }));
    (Key::schema(&interface, 1).path(), record.unwrap())
}

/// A tree with the schema of the tests.
fn with_schema(mut tree: Flat) -> Flat {
    let texts = [shared::committed(), shared::fixtures()].concat();
    for (n, text) in texts.iter().enumerate() {
        tree.put(fragment(n, text));
    }
    tree
}

/// The realm of [`Realm::new`], with these static policies.
fn tree(policies: &[(&str, &str)]) -> Flat {
    let mut realm = Realm::new(&[]);
    for (name, text) in policies {
        realm.tree.put(policy(name, text));
    }
    with_schema(realm.tree)
}

/// The slowest calls that are answered, until the caller has used up all.
fn drain(site: &Site, client: &mut Client) {
    let cost = ms(cost::QUESTION);
    site.says.borrow_mut().costs.insert(Piece::Static, cost);
    let mut calls = 0;
    while client.one(&asked(LOOK)).is_ok() {
        calls += 1;
        assert!(calls < 10, "it never ends");
    }
    site.says.borrow_mut().costs.clear();
}

fn everybody() -> String {
    text("permit", "true")
}

fn nobody() -> String {
    text("forbid", "true")
}

/// The decision, from the tree of this epoch.
#[track_caller]
fn decision(answer: Result<String, Heard>, epoch: u64) -> bool {
    let answer = answer.unwrap();
    let read = aspis_authzen::decision(&answer, &Asked { min_epoch: None });
    one(&read.unwrap(), epoch).is_some()
}

fn hears(name: &str, after: Option<u64>) -> Result<String, Heard> {
    let name = name.to_owned();
    Err(Heard { name, after })
}

fn overloaded(after: u64) -> Result<String, Heard> {
    hears("Overloaded", Some(after))
}

fn stale(after: u64) -> Result<String, Heard> {
    hears("TreeTooStale", Some(after))
}

fn reading() -> Result<String, Heard> {
    overloaded(ms(cost::READING))
}

fn bad(fault: &str) -> Result<String, Heard> {
    hears(&format!("bad {fault}"), None)
}

fn broken_text() -> String {
    "permit (principal, action, resource) when { ".to_owned()
}

// ---- The four methods, and who may call them -------------------------------

#[test]
fn each_method_answers() {
    let (site, _) = ready(tree(&[("all", &everybody())]), 7);
    let mut client = site.client(0);
    assert!(decision(client.one(&asked(LOOK)), 7));

    let two = batch(&[object(1), object(2)], "execute_all");
    let answer = client.ask(Ask::Batch, &two.to_string()).unwrap();
    assert_eq!(answer.matches("\"decision\":true").count(), 2);

    let answer = client.ask(Ask::Who, &who().to_string()).unwrap();
    assert_eq!(aspis_authzen::subjects(&answer).unwrap().results.count(), 2);
    let answer = client.ask(Ask::What, &what().to_string()).unwrap();
    assert!(aspis_authzen::actions(&answer).unwrap().results.count() > 0);

    let counts = site.pdp.borrow().counts();
    assert_eq!((counts.calls, counts.readings), (4, 1));
    assert!(counts.questions > 5, "{counts:?}");
    assert_eq!(site.pdp.borrow().state(), State::Ready);
    assert_eq!(site.ended.get(), None);
}

/// A request and an answer that are too long for a message of the kernel's.
#[test]
fn long_messages() {
    let (site, _) = ready(tree(&[("all", &everybody())]), 7);
    let mut client = site.client(0);
    let many: Vec<_> = (0..64).map(object).collect();
    let request = batch(&many, "execute_all").to_string();
    assert!(request.len() > 4_096);
    let answer = client.ask(Ask::Batch, &request).unwrap();
    assert!(answer.len() > 4_096);
    assert_eq!(answer.matches("\"decision\":true").count(), 64);
}

/// The role is the grant's. A message can't say another one.
#[test]
fn who_may_bind() {
    let (site, _) = ready(tree(&[("all", &everybody())]), 7);
    let refused = |grant, groups| site.manager(grant).open(groups).err();
    let no = Some("BindRefused".to_owned());
    // A role that isn't in the table, and none at all.
    for grant in [3, 4] {
        for groups in [None, Some(&["decide"][..]), Some(&["search"][..])] {
            assert_eq!(refused(grant, groups), no);
        }
    }
    // One that may not search.
    assert_eq!(refused(1, None), no);
    assert_eq!(refused(1, Some(&["search"])), no);
    assert_eq!(refused(1, Some(&["decide", "search"])), no);
    let mut decides = site.manager(1).open(Some(&["decide"])).unwrap();
    assert!(decision(decides.one(&asked(LOOK)), 7));
    let calls = site.pdp.borrow().counts().calls;
    for (how, text) in [(Ask::Who, who()), (Ask::What, what())] {
        assert!(decides.ask(how, &text.to_string()).is_err());
    }
    // The runtime refused these.
    assert_eq!(site.pdp.borrow().counts().calls, calls);

    // One that manages other objects gets a denial, whatever the policies say.
    let mut other = site.client(2);
    assert!(!decision(other.one(&asked(LOOK)), 7));
    let none = other.ask(Ask::Who, &who().to_string()).unwrap();
    assert_eq!(aspis_authzen::subjects(&none).unwrap().results.count(), 0);
}

// ---- Refusals, and their order ---------------------------------------------

#[test]
fn a_request_that_cant_be_read() {
    let (site, _) = ready(tree(&[("all", &everybody())]), 7);
    let mut client = site.client(0);
    assert_eq!(client.ask(Ask::One, "{"), bad("1"));
    assert_eq!(client.ask(Ask::One, "{}"), bad("2"));
    let many: Vec<_> = (0..65).map(object).collect();
    let many = batch(&many, "execute_all").to_string();
    assert_eq!(client.ask(Ask::Batch, &many), bad("3"));
    // Over its time.
    site.says.borrow_mut().costs.insert(Piece::Static, 5 * S);
    assert_eq!(client.one(&asked(LOOK)), bad("3"));
    let counts = site.pdp.borrow().counts();
    assert_eq!((counts.bad, counts.over_limit), (4, 2));
    assert_eq!(counts.longest_call.as_secs(), 5);
    // The last one was decided, and too late. Nobody was told what.
    assert_eq!((counts.questions, counts.denials), (1, 0));
}

/// Everything is wrong at once, and then one thing after the other isn't.
#[test]
fn the_order_of_refusals() {
    let (site, copied) = ready(tree(&[("all", &everybody())]), 7);
    let mut client = site.client(0);
    drain(&site, &mut client);

    // Its account is empty, new policies are read, and this is no request.
    let texts: Vec<_> = (0..10).map(|n| (n.to_string(), everybody())).collect();
    let texts: Vec<_> = texts.iter().map(|(n, t)| (&**n, &**t)).collect();
    copied.borrow_mut().coming = Some((tree(&texts), 8));
    let mut after = 0;
    for n in 0.. {
        assert!(n < 5, "the new tree never comes");
        let is_reading = site.pdp.borrow().state() == State::Reading;
        let heard = client.ask(Ask::One, "{").unwrap_err();
        assert_eq!(heard.name, "Overloaded");
        after = heard.after.unwrap();
        assert_ne!(after, ms(cost::READING));
        if is_reading {
            break;
        }
    }
    let counts = site.pdp.borrow().counts();
    assert!(counts.over_account > 1 && counts.while_reading == 0);
    // It has something again when it was told, and not before.
    site.node.pass(after - 2);
    assert_eq!(client.ask(Ask::One, "{"), overloaded(2));
    site.node.pass(2);
    assert_eq!(client.ask(Ask::One, "{"), reading());
    // The tree gets too old. What is half read is still in the way, once.
    copied.borrow_mut().stale = Some(2_500);
    assert_eq!(client.ask(Ask::One, "{"), reading());
    // Then a caller hears of the tree, before anybody reads its request.
    assert_eq!(client.ask(Ask::One, "{"), stale(2_500));
    copied.borrow_mut().stale = None;
    site.settle();
    assert_eq!(client.ask(Ask::One, "{"), bad("1"));
    let mut newer = asked(LOOK);
    newer["context"]["aspis"]["min_epoch"] = json!("9");
    assert_eq!(client.one(&newer), stale(1_000));
    newer["context"]["aspis"]["min_epoch"] = json!("8");
    assert!(decision(client.one(&newer), 8));
    let counts = site.pdp.borrow().counts();
    assert_eq!((counts.while_reading, counts.stale, counts.bad), (2, 2, 1));
}

#[test]
fn a_tree_that_is_too_old() {
    let (site, copied) = ready(tree(&[("all", &everybody())]), 7);
    let mut client = site.client(0);
    copied.borrow_mut().stale = Some(17_000);
    for (how, text) in [
        (Ask::One, asked(LOOK)),
        (Ask::Batch, batch(&[object(1)], "execute_all")),
        (Ask::Who, who()),
        (Ask::What, what()),
    ] {
        assert_eq!(client.ask(how, &text.to_string()), stale(17_000));
    }
    // It is confirmed again. Nothing has to be read.
    copied.borrow_mut().stale = None;
    assert!(decision(client.one(&asked(LOOK)), 7));
    assert_eq!(site.pdp.borrow().counts().readings, 1);
    assert_eq!(site.pdp.borrow().counts().stale, 4);
}

/// `min_epoch` above the tree's: an error at once, with no call within the
/// turn, and the replica looks for a new root in the step after it. **A caller
/// can't have it look all the time.**
#[test]
fn a_caller_that_has_seen_a_newer_tree() {
    let (site, copied) = ready(tree(&[("all", &everybody())]), 7);
    let mut client = site.client(0);
    let mut newer = asked(LOOK);
    newer["context"]["aspis"]["min_epoch"] = json!("8");
    let (steps, changes) = (copied.borrow().steps, copied.borrow().changes);
    let seen = Rc::new(RefCell::new(None));
    // What was done when the request was being read.
    let at = (copied.clone(), seen.clone());
    site.anew();
    site.says.borrow_mut().in_piece = Some((
        0,
        Box::new(move || *at.1.borrow_mut() = Some(at.0.borrow().steps)),
    ));
    assert_eq!(client.one(&newer), stale(1_000));
    assert_eq!(*seen.borrow(), Some(steps));
    assert_eq!(copied.borrow().changes, changes + 1);
    // The step after it is the replica's.
    assert_eq!(site.works(), [Task::Tree]);
    for _ in 0..20 {
        site.node.pass(40);
        client.one(&newer).unwrap_err();
    }
    assert_eq!(copied.borrow().changes, changes + 1);
    site.node.pass(S);
    copied.borrow_mut().coming = Some((tree(&[("all", &everybody())]), 8));
    client.one(&newer).unwrap_err();
    assert_eq!(copied.borrow().changes, changes + 2);
    assert!(decision(client.one(&newer), 8));
    // A search and a batch have it too.
    newer["context"]["aspis"]["min_epoch"] = json!("9");
    let mut all = who();
    all["context"] = newer["context"].clone();
    assert_eq!(
        client.ask(Ask::Who, &all.to_string()).unwrap_err().name,
        "TreeTooStale"
    );
}

/// **A caller that makes up an epoch** is heard more and more seldom, also when
/// each look takes a second. What it says keeps nobody else's from being heard.
#[test]
fn a_caller_that_makes_up_an_epoch() {
    let (site, copied) = ready(tree(&[("all", &everybody())]), 7);
    let mut client = site.client(0);
    let mut other = site.manager(1).open(Some(&["decide"])).unwrap();
    let with = |epoch: u64| {
        let mut request = asked(LOOK);
        request["context"]["aspis"]["min_epoch"] = json!(epoch.to_string());
        request
    };
    site.says.borrow_mut().tasks.insert(Task::Tree, S);
    site.anew();
    let changes = copied.borrow().changes;
    let end = site.node.now() + 5 * MINUTE;
    let mut answers = 0;
    // It waits as long as it is told, and the other asks all the time.
    let mut again = 0;
    while site.node.now() < end {
        if site.node.now() >= again {
            let heard = client.one(&with(u64::MAX)).unwrap_err();
            assert_eq!(heard.name, "TreeTooStale");
            let after = heard.after.unwrap();
            assert!((S..=30 * S).contains(&after), "{after}");
            again = site.node.now() + after;
        }
        assert!(decision(other.one(&asked(LOOK)), 7));
        answers += 1;
        site.node.pass(100);
        assert!(answers < 10_000, "the clock stands still");
    }
    // After 1, 2, 4, 8 and 16 seconds, and then each 30.
    let looks = copied.borrow().changes - changes;
    assert!((10..=15).contains(&looks), "{looks}");
    let steps = site.works().iter().filter(|t| **t == Task::Tree).count();
    assert!(steps <= looks + 11, "{steps}");
    assert!(answers > 2_600, "{answers}");

    // The other has really seen one, and is heard within a second.
    site.node.pass(S);
    let changes = copied.borrow().changes;
    copied.borrow_mut().at = Time(u64::MAX);
    assert_eq!(other.one(&with(8)), stale(1_000));
    assert_eq!(copied.borrow().changes, changes + 1);
}

/// When the service tells of a new root, the replica looks for it at once, in
/// the round that hears of it, and not when it would have looked anyway.
#[test]
fn the_service_tells_of_a_new_root() {
    let (site, copied) = ready(tree(&[("all", &everybody())]), 7);
    let changes = copied.borrow().changes;
    site.anew();
    let before = site.node.now();
    site.advance();
    site.round();
    assert_eq!(copied.borrow().changes, changes + 1);
    assert_eq!(site.works(), [Task::Tree]);
    assert!(site.node.now() < before + 1_000);
}

/// The caller's own deadline ends its question in the middle.
#[test]
fn the_deadline_of_a_caller() {
    let texts: Vec<_> = (0..6)
        .map(|n| (n.to_string(), text("forbid", "false")))
        .collect();
    let texts: Vec<_> = texts.iter().map(|(n, t)| (&**n, &**t)).collect();
    let (site, _) = ready(tree(&texts), 7);
    let mut client = site.client(0);
    site.says.borrow_mut().costs.insert(Piece::Static, 100);
    site.anew();
    let until = Until::At(site.node.now() + 250);
    let heard = client.ask_until(Ask::One, &asked(LOOK).to_string(), until);
    assert_eq!(heard.unwrap_err().name, "DeadlinePassed");
    let begun = site.says.borrow().begun.clone();
    let statics = begun.iter().filter(|p| **p == Piece::Static).count();
    assert_eq!(statics, 3, "{begun:?}");
    assert_eq!(site.pdp.borrow().counts().over_limit, 1);
}

/// **A call can take seconds.** If the tree got too old meanwhile, or the token
/// or the grant that it permits by ended, there is no permit any more.
#[test]
fn an_answer_that_comes_too_late() {
    let slow = 3 * S;
    // The static policies are the last of each call but the one by a grant.
    let site_with = |policies: &[(&str, &str)], ends: Option<i64>| {
        let mut realm = Realm::new(policies);
        if let Some(ends) = ends {
            let reader = realm.reader();
            let ends = Some((NOW.seconds + ends, 0));
            realm.grant_that(Place(1, 1, 0, 0), person(1), reader, 0, ends);
        }
        let (site, copied) = ready(with_schema(realm.tree), 7);
        // The date is as in the tests of the library from now on.
        site.node.pass(MINUTE);
        site.settle();
        site.says.borrow_mut().costs.insert(Piece::Entities, slow);
        (site, copied)
    };
    let all = [("all", &*everybody())];
    let with_token = |ends: i64| {
        let mut request = asked(LOOK);
        request["context"]["aspis"]["token"] = token(NOW.seconds + ends);
        request
    };

    // The tree.
    let (site, copied) = site_with(&all, None);
    let mut client = site.client(0);
    assert!(decision(client.one(&asked(LOOK)), 7));
    site.anew();
    site.says.borrow_mut().in_piece =
        Some((2, Box::new(move || copied.borrow_mut().stale = Some(2_500))));
    assert_eq!(client.one(&asked(LOOK)), stale(2_500));

    // A token, and a grant, that end two seconds after the call begins.
    let (site, _) = site_with(&all, None);
    let mut client = site.client(0);
    assert_eq!(client.one(&with_token(2)), bad("3"));
    assert!(!decision(client.one(&with_token(2)), 7));
    // One that lasts.
    let (site, _) = site_with(&all, None);
    let mut client = site.client(0);
    assert!(decision(client.one(&with_token(20)), 7));
    let (site, _) = site_with(&[], Some(2));
    let mut client = site.client(0);
    assert_eq!(client.one(&asked(LOOK)), bad("3"));
    assert!(!decision(client.one(&asked(LOOK)), 7));
    let (site, _) = site_with(&[], Some(20));
    let mut client = site.client(0);
    assert!(decision(client.one(&asked(LOOK)), 7));
    // A page of a search names people who may, so it is the same with it.
    let (site, _) = site_with(&[], Some(2));
    let mut client = site.client(0);
    assert_eq!(client.ask(Ask::Who, &who().to_string()), bad("3"));

    // The date gets too old: nobody knows any more whether it ended.
    let (site, _) = site_with(&all, None);
    let mut client = site.client(0);
    site.says.borrow_mut().date = None;
    site.node.pass(ms(cost::DATE_KEPT) - S);
    assert_eq!(client.one(&with_token(1_000)), bad("3"));
    // Without a token nothing ends.
    assert!(decision(client.one(&asked(LOOK)), 7));
    // And a denial is one, whatever ended.
    let (site, _) = site_with(&[("none", &nobody())], None);
    let mut client = site.client(0);
    assert!(!decision(client.one(&with_token(2)), 7));
}

// ---- New policies ----------------------------------------------------------

/// 48 texts are read, one after each call. Each call hears `overloaded`, and
/// the old policies are gone from the first step on.
#[test]
fn calls_come_while_the_policies_are_read() {
    let (site, copied) = ready(tree(&[("all", &everybody())]), 7);
    let mut client = site.client(0);
    assert!(decision(client.one(&asked(LOOK)), 7));

    let texts: Vec<_> = (0..STATICS).map(|n| (n.to_string(), nobody())).collect();
    let texts: Vec<_> = texts.iter().map(|(n, t)| (&**n, &**t)).collect();
    copied.borrow_mut().coming = Some((tree(&texts), 8));
    site.anew();
    // The last answer by the old ones, and then the new tree is there.
    assert!(decision(client.one(&asked(LOOK)), 7));
    assert_eq!(site.works(), [Task::Tree]);
    for n in 0..STATICS {
        assert_eq!(site.pdp.borrow().state(), State::Reading, "{n}");
        assert_eq!(client.one(&asked(LOOK)), reading(), "{n}");
        site.node.pass(1);
    }
    let read = site.works().iter().filter(|t| **t == Task::Read).count();
    // The schema is the old one, since no fragment changed.
    assert_eq!(read, STATICS);
    assert_eq!(site.pdp.borrow().state(), State::Ready);
    assert!(!decision(client.one(&asked(LOOK)), 8));
    let counts = site.pdp.borrow().counts();
    assert_eq!((counts.while_reading, counts.readings), (48, 2));
}

/// An epoch that changes neither the static policies nor the schema.
#[test]
fn an_epoch_in_the_middle() {
    let texts = [("all", &*everybody())];
    let (site, copied) = ready(tree(&texts), 7);
    let mut client = site.client(0);
    let mut newer = tree(&texts);
    newer.put(active(person(3), &[]));
    copied.borrow_mut().coming = Some((newer.clone(), 8));
    site.anew();
    assert!(decision(client.one(&asked(LOOK)), 7));
    assert!(decision(client.one(&asked(LOOK)), 8));
    let found = client.ask(Ask::Who, &who().to_string()).unwrap();
    assert_eq!(aspis_authzen::subjects(&found).unwrap().results.count(), 3);
    assert_eq!(site.works(), [Task::Tree]);

    // A fork has the same number and other policies.
    let mut fork = newer.clone();
    fork.put(policy("none", &nobody()));
    copied.borrow_mut().coming = Some((fork, 8));
    client.one(&asked(LOOK)).unwrap();
    assert_eq!(client.one(&asked(LOOK)), reading());
    assert_eq!(client.one(&asked(LOOK)), reading());
    assert!(!decision(client.one(&asked(LOOK)), 8));

    // The policies change again while they are read. Nothing is left of either.
    copied.borrow_mut().coming = Some((tree(&[("none", &nobody()), ("n", &nobody())]), 9));
    client.one(&asked(LOOK)).unwrap();
    assert_eq!(client.one(&asked(LOOK)), reading());
    copied.borrow_mut().coming = Some((tree(&texts), 10));
    site.settle();
    assert!(decision(client.one(&asked(LOOK)), 10));
    assert_eq!(site.pdp.borrow().counts().readings, 3);
}

/// Another fragment changes the schema, so everything is read.
#[test]
fn a_new_fragment() {
    let texts = [("all", &*everybody())];
    let (site, copied) = ready(tree(&texts), 7);
    let mut client = site.client(0);
    let mut newer = tree(&texts);
    newer.put(fragment(
        999,
        "namespace org::example::other { entity thing; }",
    ));
    copied.borrow_mut().coming = Some((newer, 8));
    site.anew();
    assert!(decision(client.one(&asked(LOOK)), 7));
    assert_eq!(client.one(&asked(LOOK)), reading());
    assert_eq!(client.one(&asked(LOOK)), reading());
    assert!(decision(client.one(&asked(LOOK)), 8));
    assert_eq!(site.works(), [Task::Tree, Task::Read, Task::Read]);
    // Without any fragment nobody knows what the question is about.
    let mut realm = Realm::new(&[]);
    realm.tree.put(policy("all", &everybody()));
    copied.borrow_mut().coming = Some((realm.tree, 9));
    site.settle();
    assert!(!decision(client.one(&asked(LOOK)), 9));
}

/// A text that stops the reading denies everything, until another tree comes.
#[test]
fn a_text_that_cant_be_read() {
    let (site, copied) = ready(tree(&[("all", &everybody())]), 7);
    let mut client = site.client(0);
    let mut many = tree(&[]);
    for n in 0..=STATICS {
        many.put(policy(&n.to_string(), &everybody()));
    }
    let mut broken = tree(&[("all", &everybody())]);
    broken.put(policy("broken", &broken_text()));
    let mut fragments = tree(&[("all", &everybody())]);
    fragments.put(fragment(0, "namespace {"));
    for (n, bad_tree) in [broken, many, fragments].into_iter().enumerate() {
        let epoch = 8 + 2 * n as u64;
        copied.borrow_mut().coming = Some((bad_tree, epoch));
        site.settle();
        {
            let pdp = site.pdp.borrow();
            let State::Stopped(why) = pdp.state() else {
                panic!("{:?}", pdp.state());
            };
            let expected = match n {
                0 => matches!(why, Stopped::Policy(..)),
                1 => *why == Stopped::TooMany,
                _ => matches!(why, Stopped::Fragment(..)),
            };
            assert!(expected, "{why}");
        }
        let denials = site.pdp.borrow().counts().denials;
        assert!(!decision(client.one(&asked(LOOK)), epoch));
        for (semantic, answers) in [
            ("execute_all", 3),
            ("deny_on_first_deny", 1),
            ("permit_on_first_permit", 3),
        ] {
            let three = batch(&[object(1), object(2), object(3)], semantic);
            let answer = client.ask(Ask::Batch, &three.to_string()).unwrap();
            assert!(grammar::matches("authzen-decisions", &answer));
            assert_eq!(answer.matches("\"decision\":false").count(), answers);
        }
        let found = client.ask(Ask::Who, &who().to_string()).unwrap();
        let page = aspis_authzen::subjects(&found).unwrap();
        assert!(page.next.is_none() && page.results.count() == 0);
        let found = client.ask(Ask::What, &what().to_string()).unwrap();
        assert_eq!(aspis_authzen::actions(&found).unwrap().results.count(), 0);
        assert_eq!(site.pdp.borrow().counts().denials, denials + 6);
        // What can't be read isn't denied, and an old tree is still old.
        assert_eq!(client.ask(Ask::One, "{"), bad("1"));
        let mut newer = asked(LOOK);
        newer["context"]["aspis"]["min_epoch"] = json!((epoch + 1).to_string());
        assert_eq!(client.one(&newer).unwrap_err().name, "TreeTooStale");
        // It isn't read again and again.
        site.anew();
        site.node.pass(MINUTE);
        site.settle();
        assert!(!site.works().contains(&Task::Read));

        copied.borrow_mut().coming = Some((tree(&[("all", &everybody())]), epoch + 1));
        site.settle();
        assert!(decision(client.one(&asked(LOOK)), epoch + 1));
    }
}

/// While the policies are read, the tree gets too old. Callers hear that, and
/// the reading begins again.
#[test]
fn a_tree_that_gets_too_old_while_it_is_read() {
    let texts = [
        ("a", &*everybody()),
        ("b", &*everybody()),
        ("c", &*everybody()),
    ];
    let (site, copied) = ready(tree(&[]), 7);
    let mut client = site.client(0);
    copied.borrow_mut().coming = Some((tree(&texts), 8));
    site.round();
    assert_eq!(site.pdp.borrow().state(), State::Reading);
    site.round();
    assert_eq!(site.pdp.borrow().state(), State::Reading);
    copied.borrow_mut().stale = Some(3_000);
    site.round();
    assert_eq!(site.pdp.borrow().state(), State::Waiting);
    assert_eq!(client.one(&asked(LOOK)), stale(3_000));
    copied.borrow_mut().stale = None;
    assert_eq!(client.one(&asked(LOOK)), reading());
    site.settle();
    assert!(decision(client.one(&asked(LOOK)), 8));
}

// ---- The end ---------------------------------------------------------------

/// **A restore at each point ends the server, and nothing is answered.** Also
/// when nobody can say any more whether there was one.
#[test]
fn a_restore() {
    let texts = [("a", &*everybody()), ("b", &*text("forbid", "false"))];
    // How many pieces a call has.
    let pieces = {
        let (site, _) = ready(tree(&texts), 7);
        let mut client = site.client(0);
        site.anew();
        assert!(decision(client.one(&asked(LOOK)), 7));
        site.says.borrow().begun.len()
    };
    assert_eq!(pieces, 4);
    for after in [Some(4), None] {
        // Before a call, and in each piece of one.
        for piece in std::iter::once(None).chain((0..pieces).map(Some)) {
            let (site, _) = ready(tree(&texts), 7);
            let mut client = site.client(0);
            let octets = client.octets(&asked(LOOK));
            site.anew();
            let restores = site.restores.clone();
            match piece {
                None => restores.set(after),
                Some(n) => {
                    let happens = Box::new(move || restores.set(after));
                    site.says.borrow_mut().in_piece = Some((n, happens));
                }
            }
            let heard = client.one(&asked(LOOK));
            assert_eq!(heard, hears("Internal", None), "{piece:?}");
            assert_eq!(site.ended.get(), Some(Ended::Restored));
            // In front of a call it doesn't even begin.
            let begun = site.says.borrow().begun.len();
            assert_eq!(begun, piece.map_or(0, |_| pieces));
            // It does nothing more, also when the count is what it was.
            site.restores.set(Some(3));
            let posted = client.post(&octets);
            site.round();
            assert_eq!(client.ended(posted), None, "it takes no message");
            assert_eq!(site.works(), []);
        }
        // In each step of its own work.
        let mut seen = BTreeSet::new();
        for step in 0..5 {
            let (site, copied) = ready(tree(&texts), 7);
            let two = [("c", &*everybody()), ("d", &*everybody())];
            copied.borrow_mut().coming = Some((tree(&two), 8));
            site.node.pass(MINUTE);
            site.anew();
            let restores = site.restores.clone();
            let happens = Box::new(move || restores.set(after));
            site.says.borrow_mut().in_task = Some((step, happens));
            for n in 0..=step {
                assert_eq!(site.ended.get(), None, "{n} of {step}");
                site.round();
            }
            assert_eq!(site.ended.get(), Some(Ended::Restored), "{step}");
            assert_eq!(site.works().len(), step + 1);
            seen.extend(site.works().last().copied());
        }
        assert_eq!(seen.len(), 3, "{seen:?}");
    }
}

/// The tree in memory isn't what it was.
#[test]
fn a_damaged_tree() {
    let texts = [("a", &*text("forbid", "false"))];
    let (site, copied) = ready(tree(&texts), 7);
    let mut client = site.client(0);
    copied.borrow_mut().is_broken = true;
    assert_eq!(client.one(&asked(LOOK)), hears("Internal", None));
    assert_eq!(site.ended.get(), Some(Ended::Damaged));

    // Found by a step, before anybody asks.
    let (site, copied) = ready(tree(&texts), 7);
    let mut client = site.client(0);
    let octets = client.octets(&asked(LOOK));
    copied.borrow_mut().is_broken = true;
    copied.borrow_mut().coming = Some((tree(&texts), 8));
    site.round();
    assert_eq!(site.ended.get(), Some(Ended::Damaged));
    let posted = client.post(&octets);
    site.round();
    assert_eq!(client.ended(posted), None);
}

/// What `aspis-session` stops with goes to the program. It isn't the end of the
/// server, which may go on.
#[test]
fn a_cancel() {
    let (site, _) = ready(tree(&[("all", &everybody())]), 7);
    let mut client = site.client(0);
    site.cancel_at(site.node.now() + 1);
    site.round();
    assert_eq!(site.ended.take(), Some(Ended::Stopped(Stop::Canceled)));
    assert!(decision(client.one(&asked(LOOK)), 7));
    assert_eq!(site.ended.get(), None);
}

// ---- The root server --------------------------------------------------------

/// It is answered at any time, and it takes nobody's time away.
#[test]
fn the_root_server_asks_whether_it_is_alive() {
    let texts: Vec<_> = (0..STATICS).map(|n| (n.to_string(), nobody())).collect();
    let texts: Vec<_> = texts.iter().map(|(n, t)| (&**n, &**t)).collect();
    let (site, copied) = site(tree(&[("all", &everybody())]), 7);
    let mut client = site.client(0);
    // There is no tree yet.
    copied.borrow_mut().stale = Some(17_000);
    assert_eq!(site.alive(), Ok(()));
    assert_eq!(client.one(&asked(LOOK)), stale(17_000));
    assert_eq!(site.alive(), Ok(()));
    copied.borrow_mut().stale = None;
    site.settle();
    assert!(decision(client.one(&asked(LOOK)), 7));
    // It gets too old.
    copied.borrow_mut().stale = Some(17_000);
    assert_eq!(site.alive(), Ok(()));
    copied.borrow_mut().stale = None;

    // A caller has used up its time, and waits as long as before.
    drain(&site, &mut client);
    let before = client.one(&asked(LOOK)).unwrap_err();
    let calls = site.pdp.borrow().counts().calls;
    for _ in 0..50 {
        assert_eq!(site.alive(), Ok(()));
    }
    assert_eq!(client.one(&asked(LOOK)), Err(before));
    assert_eq!(site.pdp.borrow().counts().calls, calls + 1);

    // Between two texts of new policies: each question lets one be read.
    site.node.pass(MINUTE);
    site.settle();
    copied.borrow_mut().coming = Some((tree(&texts), 8));
    site.anew();
    assert_eq!(site.alive(), Ok(()));
    assert_eq!(site.works(), [Task::Tree]);
    for n in 0..STATICS {
        assert_eq!(site.pdp.borrow().state(), State::Reading, "{n}");
        assert_eq!(site.alive(), Ok(()), "{n}");
    }
    assert_eq!(site.pdp.borrow().state(), State::Ready);
    assert!(!decision(client.one(&asked(LOOK)), 8));

    // And when it can't read them at all.
    copied.borrow_mut().coming = Some((tree(&[("broken", &broken_text())]), 9));
    site.settle();
    assert!(matches!(site.pdp.borrow().state(), State::Stopped(_)));
    assert_eq!(site.alive(), Ok(()));
}

/// It has nothing to finish. Its callers have their answers until it ends,
/// which is the root server's to do.
#[test]
fn the_root_server_stops_it() {
    let (site, _) = ready(tree(&[("all", &everybody())]), 7);
    let mut client = site.client(0);
    assert_eq!(site.stop(), Ok(()));
    assert_eq!(site.stop(), Ok(()), "it may be asked twice");
    assert_eq!(site.ended.get(), None);
    assert!(decision(client.one(&asked(LOOK)), 7));
    assert_eq!(site.alive(), Ok(()));
    site.cancel_at(site.node.now() + 1);
    site.round();
    assert_eq!(site.ended.take(), Some(Ended::Stopped(Stop::Canceled)));
}

/// **A session is of one interface.** The two have methods of the same
/// numbers, so nothing but the session tells them apart.
#[test]
fn neither_interface_opens_the_other() {
    let (site, _) = ready(tree(&[("all", &everybody())]), 7);
    for grant in 0..GRANTS.len() {
        let manager = site.manager(grant);
        assert_eq!(manager.open_lifecycle(), Err("BindRefused".into()));
    }
    site.anew();
    for (how, text, name) in [
        (Ask::One, asked(LOOK), "Malformed"),
        (Ask::Batch, batch(&[object(1)], "execute_all"), "Malformed"),
        (Ask::Who, who(), "NoSuchMethod"),
        (Ask::What, what(), "NoSuchMethod"),
    ] {
        assert_eq!(site.misled(how, &text.to_string()), hears(name, None));
    }
    assert!(site.says.borrow().begun.is_empty(), "it decided something");
    assert_eq!(site.pdp.borrow().counts().calls, 0);
    let mut client = site.client(0);
    for heard in client.misled() {
        assert_eq!(heard.unwrap_err().name, "Malformed");
    }
    assert!(decision(client.one(&asked(LOOK)), 7));
}

// ---- Time ------------------------------------------------------------------

/// What the handling of a message costs, of which no account knows.
const HANDLING: u64 = 5;

/// Who asks, in the order in which the server gets it.
struct Asker {
    client: Client,
    octets: Vec<u8>,
    /// What each piece of its question costs.
    cost: u64,
    waits: Option<(usize, u64)>,
    /// How much of the server's time its questions had, and how many answers
    /// it got.
    used: u64,
    answers: usize,
    longest_wait: u64,
}

/// Callers that ask without end for so long, and do as they like with what they
/// hear.
fn contest(site: &Site, askers: &mut [Asker], time: u64) {
    let end = site.node.now() + time;
    let mut queue = VecDeque::new();
    let mut rounds = 0;
    while site.node.now() < end {
        rounds += 1;
        assert!(rounds < 2_000_000, "the clock stands still");
        for (n, asker) in askers.iter_mut().enumerate() {
            if asker.waits.is_none() {
                let posted = asker.client.post(&asker.octets);
                asker.waits = Some((posted, site.node.now()));
                queue.push_back(n);
            }
        }
        let n = queue.pop_front().expect("somebody asks");
        let asker = &mut askers[n];
        site.says
            .borrow_mut()
            .costs
            .insert(Piece::Static, asker.cost);
        let before = site.node.now();
        let refused = site.pdp.borrow().counts().over_account;
        let steps = site.works().len();
        site.node.pass(HANDLING);
        site.round();
        let now = site.node.now();
        let (posted, since) = asker.waits.take().unwrap();
        asker.longest_wait = asker.longest_wait.max(now - since);
        if site.pdp.borrow().counts().over_account == refused {
            // Without the step after it, which takes a second here.
            asker.used += now - before - S * (site.works().len() - steps) as u64;
        }
        let ended = asker.client.ended(posted).expect("an answer");
        asker.answers += usize::from(ended.is_ok());
    }
}

/// Two callers that ask without end and don't wait when they are told to, one of
/// them the slowest questions. **They share half of the time equally,** and
/// whoever comes next waits for one call and one step.
#[test]
fn two_callers() {
    let texts: Vec<_> = (0..40)
        .map(|n| (n.to_string(), text("forbid", "false")))
        .collect();
    let mut texts: Vec<_> = texts.iter().map(|(n, t)| (&**n, &**t)).collect();
    let all = everybody();
    texts.push(("all", &all));
    let (site, _) = ready(tree(&texts), 7);
    // Its own steps are slow as well, and the date is due as often as it can be.
    {
        let mut says = site.says.borrow_mut();
        says.date = None;
        says.tasks.insert(Task::Date, S);
        says.tasks.insert(Task::Tree, S);
    }
    let piece = 400;
    let mut askers: Vec<_> = [(0, piece), (1, 2)]
        .into_iter()
        .map(|(grant, cost)| {
            let mut client = site.manager(grant).open(Some(&["decide"])).unwrap();
            let octets = client.octets(&asked(LOOK));
            Asker {
                client,
                octets,
                cost,
                waits: None,
                used: 0,
                answers: 0,
                longest_wait: 0,
            }
        })
        .collect();
    site.anew();
    let time = 10 * MINUTE;
    contest(&site, &mut askers, time);
    let [hostile, other] = &askers[..] else {
        unreachable!()
    };
    // Both have half of the time, what they had at once, and one call each.
    let one_call = ms(cost::QUESTION) + piece;
    let handling = HANDLING * other.answers as u64;
    let most = time / 2 + ms(cost::ACCOUNT) + 2 * one_call + handling;
    let both = hostile.used + other.used;
    assert!(both <= most, "{both} of {time}");
    // Each has its part of that. The slow one has no answer: none is ready in
    // time.
    for asker in [hostile, other] {
        let its = time / 4 - time / 50..=time / 4 + time / 50 + one_call;
        assert!(its.contains(&asker.used), "{} of {time}", asker.used);
    }
    assert_eq!(hostile.answers, 0);
    assert!(other.answers as u64 >= time / 5 / 100, "{}", other.answers);
    // One round is one call and one step. So `alive`, which the kernel puts
    // before all others, waits no longer than that.
    let round = site.rounds.borrow().iter().copied().max().unwrap();
    assert!(round > one_call, "{round}");
    assert!(round <= one_call + S, "{round}");
    // This kernel has no priorities, and hands out in turn.
    assert!(other.longest_wait <= 2 * (one_call + S + HANDLING));
}

/// Callers whose waiting calls the server gets by their priority, as ASPIS's
/// kernel hands them out: the first comes first. Each waits as long as it is
/// told, and `rest` after an answer. Says how long the last one waited for an
/// answer at most, and how much of the time the others had together.
fn by_priority(slow: usize, rest: u64, time: u64) -> (u64, u64) {
    let mut texts: Vec<_> = (0..40)
        .map(|n| (n.to_string(), text("forbid", "false")))
        .collect();
    texts.push(("all".into(), everybody()));
    let texts: Vec<_> = texts.iter().map(|(n, t)| (&**n, &**t)).collect();
    let (site, _) = ready(tree(&texts), 7);
    let grants = [0, 1, 5].into_iter().take(slow).chain([6]);
    let mut askers: Vec<_> = grants
        .map(|grant| {
            let mut client = site.manager(grant).open(Some(&["decide"])).unwrap();
            let octets = client.octets(&asked(LOOK));
            (client, octets)
        })
        .collect();
    site.anew();
    let began = site.node.now();
    let end = began + time;
    let mut next = vec![began; askers.len()];
    let (mut since, mut longest, mut others) = (began, 0, 0);
    for rounds in 0.. {
        assert!(rounds < 1_000_000, "the clock stands still");
        let now = site.node.now();
        if now >= end {
            break;
        }
        let Some(n) = next.iter().position(|at| *at <= now) else {
            site.node.pass(next.iter().min().unwrap() - now);
            continue;
        };
        let is_last = n == slow;
        let cost = if is_last { 1 } else { 90 };
        site.says.borrow_mut().costs.insert(Piece::Static, cost);
        let (client, octets) = &mut askers[n];
        let posted = client.post(octets);
        site.node.pass(HANDLING);
        site.round();
        let ended = client.ended(posted).expect("an answer");
        let then = site.node.now();
        others += if is_last { 0 } else { then - now };
        next[n] = match ended {
            Ok(()) => then + if is_last { rest } else { 0 },
            Err(after) => then + after.expect("a time").div_ceil(1_000_000),
        };
        if is_last && ended.is_ok() {
            longest = longest.max(then - since);
            since = next[n];
        }
    }
    (longest.max(end.saturating_sub(since)), others)
}

/// **However many ask slow questions without end, and whatever their
/// priorities:** a caller with the lowest priority of all gets its answers.
#[test]
fn slow_callers_leave_time_for_others() {
    let time = 10 * MINUTE;
    let one_call = ms(cost::QUESTION);
    for slow in 1..=3 {
        for rest in [0, S] {
            let (longest, others) = by_priority(slow, rest, time);
            // What all have at once, one call of each past that, and as much
            // again, since half comes back meanwhile.
            let most = 2 * (ms(cost::ACCOUNT) + slow as u64 * one_call) + S;
            assert!(longest <= most, "{slow}, {rest}: {longest}");
            assert!(others <= (time + most) / 2 + S, "{slow}, {rest}: {others}");
            // They aren't shut out either.
            assert!(others >= time / 4, "{slow}, {rest}: {others}");
        }
    }
}

/// **An account:** 8 seconds at once, and half of what passes comes back, up to
/// that.
#[test]
fn an_account() {
    let (site, _) = ready(tree(&[("all", &everybody())]), 7);
    // Both sessions are one caller's.
    let (mut one, mut two) = (site.client(0), site.client(0));
    let mut other = site.manager(1).open(Some(&["decide"])).unwrap();
    for _ in 0..2 {
        // After these it has used 4, 6, 8, 9.5 and 11.75 seconds. Before the
        // next one it has got back half of what the last one took.
        for (n, cost) in [4_000, 4_000, 4_000, 3_500, 4_000].into_iter().enumerate() {
            site.says.borrow_mut().costs.insert(Piece::Static, cost);
            let client = if n % 2 == 0 { &mut one } else { &mut two };
            assert!(decision(client.one(&asked(LOOK)), 7), "{n}");
        }
        site.says.borrow_mut().costs.clear();
        // So it is 1.75 seconds over, with either session.
        assert_eq!(one.one(&asked(LOOK)), overloaded(3_502));
        assert_eq!(two.one(&asked(LOOK)), overloaded(3_502));
        assert!(decision(other.one(&asked(LOOK)), 7));
        site.node.pass(3_500);
        assert_eq!(one.one(&asked(LOOK)), overloaded(2));
        site.node.pass(1);
        assert!(decision(two.one(&asked(LOOK)), 7));
        // A long rest gives no more than 8 seconds.
        site.node.pass(10 * MINUTE);
        site.settle();
    }
}

/// The date comes every ten seconds. If it is slow, or there is none, the tree
/// has its turn all the same.
#[test]
fn the_steps_take_turns() {
    let (site, copied) = ready(tree(&[("all", &everybody())]), 7);
    let mut client = site.client(0);
    {
        let mut says = site.says.borrow_mut();
        says.date = None;
        // Longer than it waits after a failure.
        says.tasks.insert(Task::Date, 6 * S);
    }
    site.node.pass(MINUTE);
    site.anew();
    for _ in 0..20 {
        copied.borrow_mut().hurried = true;
        client.one(&asked(LOOK)).unwrap();
        site.node.pass(6 * S);
    }
    let works = site.works();
    let trees = works.iter().filter(|t| **t == Task::Tree).count();
    assert_eq!((works.len(), trees), (20, 10), "{works:?}");
    // And so have policies that never come to an end.
    site.anew();
    for n in 0..30 {
        let texts = [("a", &*everybody()), ("b", &*everybody())];
        let more = n.to_string();
        let mut next = tree(&texts);
        next.put(policy(&more, &everybody()));
        copied.borrow_mut().coming = Some((next, 8 + n));
        site.node.pass(6 * S);
        site.round();
    }
    for task in [Task::Read, Task::Date, Task::Tree] {
        let n = site.works().iter().filter(|t| **t == task).count();
        assert!(n >= 9, "{task:?}: {n}");
    }
}

/// A grant that ends, against a date that goes on with the node's count.
#[test]
fn the_date_goes_on() {
    let mut realm = Realm::new(&[]);
    let template = realm.reader();
    let ends = Some((NOW.seconds + 40, 0));
    realm.grant_that(Place(1, 1, 0, 0), person(1), template, 0, ends);
    let (site, _) = ready(with_schema(realm.tree), 7);
    let mut client = site.client(0);
    let permits = |client: &mut Client| decision(client.one(&asked(LOOK)), 7);
    // Nobody says it any more. It is kept for 30 seconds.
    site.says.borrow_mut().date = None;
    let began = site.node.now();
    while permits(&mut client) {
        site.node.pass(S);
        assert!(site.node.now() < began + MINUTE, "it is kept for ever");
    }
    let lasted = site.node.now() - began;
    assert!((30 * S..=31 * S).contains(&lasted), "{lasted}");
    // It is there again, two seconds before the grant ends.
    site.says.borrow_mut().date = Some(Moment {
        seconds: NOW.seconds + 38,
        nanos: 0,
    });
    site.settle();
    assert!(permits(&mut client));
    site.anew();
    site.node.pass(1_999);
    assert!(permits(&mut client));
    // The grant ends without another look at the date.
    site.node.pass(1);
    assert!(!permits(&mut client));
    assert!(!site.works().contains(&Task::Date));
}

// ---- The node's copy of a tree ---------------------------------------------

/// The same server with `aspis-tree-replica`, over a model of the tree's
/// service.
#[test]
fn with_a_replica() {
    use replica::authz::{
        papers::{DOMAIN, ROOT_CER},
        records::{Ask as Change, Asks, realm},
    };
    let model = replica::model::Model::new(replica::papers::Papers::first());
    // Its first tree has records of other tests.
    let old = model.at().plain().records.clone();
    let mut set = Vec::new();
    for (path, record) in &old {
        if !matches!(Key::parse(path), Some(Key::Realm | Key::IssuerHead(_))) {
            set.push(Change::delete(*path, record));
        }
    }
    for (path, record) in tree(&[("all", &everybody())]).records {
        let was = old.get(&path).cloned();
        set.push(Change::put(path, record, was));
    }
    for some in Asks::new(set).changes.chunks(8) {
        model.at().make(&Asks::new(some.iter().cloned()));
    }
    let epoch = model.at().epoch();

    let pins = Pins {
        realm: realm(),
        domain: DOMAIN,
        root_certificate: ROOT_CER,
        seen: Seen::default(),
    };
    let number = Some(EnterpriseNumber::example());
    let roots = Roots::new(model.clone(), number, &pins, 1).unwrap();
    let gone = |_: &mut _, _, _| replica::model::Fate::Refused(Refused::NotNow);
    model.hook(gone);
    let site = Site::new(|_| Replica::new(roots, replica::BOUNDS, 1));
    let mut client = site.client(0);
    // It has nothing yet.
    let heard = client.one(&asked(LOOK)).unwrap_err();
    assert_eq!(heard.name, "TreeTooStale");
    assert_eq!(site.pdp.borrow().state(), State::Waiting);
    model.all_well();
    site.advance();
    for _ in 0..200 {
        site.round();
    }
    assert_eq!(site.pdp.borrow().state(), State::Ready);
    assert!(decision(client.one(&asked(LOOK)), epoch));

    // A new epoch, of which the service tells.
    let (path, record) = active(person(3), &[]);
    let set = Asks::new([Change::put(path, record, None)]);
    model.at().make(&set);
    site.advance();
    site.anew();
    for _ in 0..20 {
        site.round();
    }
    assert!(decision(client.one(&asked(LOOK)), epoch + 1));
    assert_eq!(site.pdp.borrow().counts().readings, 1);

    // Another one, of which a caller tells.
    let (path, record) = policy("none", &nobody());
    let set = Asks::new([Change::put(path, record, None)]);
    model.at().make(&set);
    let mut newer = asked(LOOK);
    newer["context"]["aspis"]["min_epoch"] = json!((epoch + 2).to_string());
    assert_eq!(client.one(&newer), stale(1_000));
    let mut tries = 0;
    let answer = loop {
        tries += 1;
        assert!(tries < 20, "it never comes");
        match client.one(&newer) {
            Ok(answer) => break answer,
            Err(e) => assert!(["TreeTooStale", "Overloaded"].contains(&&*e.name)),
        }
    };
    assert!(!decision(Ok(answer), epoch + 2));

    // The service is gone for longer than the realm allows.
    model.hook(gone);
    let now = Time(site.node.now() * 1_000_000);
    let staleness = {
        let pdp = site.pdp.borrow();
        let tree = pdp.trees().decide_on(now).unwrap();
        u64::from(tree.staleness_s())
    };
    site.node.pass(staleness * S);
    let heard = client.one(&newer).unwrap_err();
    assert_eq!(heard.name, "TreeTooStale");
    assert!((S..=30 * S).contains(&heard.after.unwrap()));
    model.all_well();
    site.settle();
    assert!(!decision(client.one(&newer), epoch + 2));
    assert_eq!(site.pdp.borrow().counts().readings, 2);
}
