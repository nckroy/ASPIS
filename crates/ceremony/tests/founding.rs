// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a realm is founded, from a new node to its results, and what a run
//! makes of what others left.

mod common;
mod node;

use std::{cell::RefCell, rc::Rc};

use aspis_authz::service::Phase;
use aspis_ceremony::{
    questions::{KeyState, Purpose},
    run::{End, Known, Step, Stop},
    world::{SECOND, SetError},
};
use node::{
    Call, Fate, HOUR, Node, Outcome, keys,
    person::Person,
    rows, sim,
    watch::{is_whole, realm},
};

fn new() -> Node {
    let mut node = Node::new(21);
    node.search = 5 * SECOND;
    node
}

fn ready() -> (Node, Person) {
    let mut node = new();
    let mut person = Person::new();
    person.prepare(&mut node);
    (node, person)
}

#[track_caller]
fn founds(node: &mut Node, person: &mut Person) -> aspis_object_id::ObjectId {
    let end = person.attend(node);
    let End::Founded { realm, .. } = end else {
        panic!("{end}\n{}", node.told());
    };
    is_whole(node, &realm);
    realm
}

/// A run that stops without a realm.
#[track_caller]
fn stopped(node: &mut Node) -> (Step, Stop) {
    match node.run().end() {
        End::Stopped {
            step,
            why,
            realm: Known::NotMade,
        } => (step, why),
        end => panic!("{end}\n{}", node.told()),
    }
}

#[test]
fn a_new_node_founds_a_realm() {
    let mut node = new();
    let mut person = Person::new();
    founds(&mut node, &mut person);
    // Two of the questions name the realm, and wait for its name.
    assert_eq!(person.asked, [1, 2, 3, 4, 5]);
    // Each step has its line, and the run says how it ended.
    for step in 1..=10 {
        assert!(node.logged(&format!("ceremony: step {step}: ")), "{step}");
    }
    let last = node.log.last().unwrap();
    assert!(last.contains("was founded. Its fingerprint is "));
    assert!(last.ends_with("It counts from the node's next start."));
    // The first list is number 1, and the first epoch 1.
    assert_eq!(node.authz.status().crl_number, 1);
    assert_eq!(node.authz.status().epoch, 1);
}

/// What `tests/data/genesis-golden.py --tree` reads: a whole run's first tree
/// and the top that its signed root has. All of it is public.
#[test]
#[ignore = "writes the file that TREE names"]
fn write_a_whole_tree() {
    let mut node = new();
    founds(&mut node, &mut Person::new());
    let hex = |octets: &[u8]| -> String { octets.iter().map(|o| format!("{o:02x}")).collect() };
    let state = node.files.look().durable_state().unwrap();
    let top = state.realm.unwrap().body.contents().tree;
    let mut lines = vec![format!("top {}\n", hex(&top.octets()))];
    let tree = node.watch.tree.iter();
    lines.extend(tree.map(|(path, record)| format!("{} {}\n", hex(path), hex(record))));
    let file = std::env::var_os("TREE").expect("TREE names a file");
    std::fs::write(file, lines.concat()).unwrap();
}

/// The longest name that a realm can have.
#[test]
fn a_realm_with_the_longest_name() {
    let mut node = new();
    let mut person = Person::called(&common::longest_name());
    founds(&mut node, &mut person);
    assert!(node.calls.len() < node::MOST_CALLS / 4);
}

/// Without the last yes nothing happens, however often it runs.
#[test]
fn a_no_founds_nothing() {
    let (mut node, mut person) = with_leftovers();
    person.yes = false;
    let before = node.machine.see().disk.keys();
    for _ in 0..3 {
        let end = node.run().end();
        assert!(matches!(end, End::Open(_)), "{end}");
        person.answer(&mut node);
    }
    assert!(node.logged("it isn't yes"));
    assert!(node.machine.see().disk.keys() == before);
    assert_eq!(realm(&node), None);
}

// ---- The commit ----------------------------------------------------------

/// **`unsigned` is no refusal:** the realm exists.
#[test]
fn an_unsigned_realm_is_there() {
    let (mut node, mut person) = ready();
    node.deaf_until.set(node.now() + 60 * SECOND);
    let founded = founds(&mut node, &mut person);
    assert_eq!(realm(&node), Some(founded));
    let founds = |call: &&Call| **call == Call::Found;
    assert_eq!(node.calls.iter().filter(founds).count(), 1);
}

/// The storage server doesn't say whether it stored the realm. The service
/// finds out, and the run asks it.
#[test]
fn an_unfinished_commit_is_found_out() {
    for done in [false, true] {
        for times in [1, 2, 3] {
            let (mut node, mut person) = ready();
            let mut left = times;
            node.files.sim().reset(move |_, op| {
                if op == sim::Op::Commit && left > 0 {
                    left -= 1;
                    return sim::Fate::Silent { done };
                }
                sim::Fate::Well(SECOND / 1000)
            });
            match node.run().end() {
                End::Founded { realm, .. } => {
                    assert!(done || times < 3);
                    is_whole(&mut node, &realm);
                }
                End::Stopped {
                    step: Step::Commit,
                    why: Stop::NotStored,
                    realm: Known::NotMade,
                } => {
                    assert!(!done && times == 3);
                    assert_eq!(realm(&node), None);
                    node.boot();
                    founds(&mut node, &mut person);
                }
                end => panic!("{done}, {times}: {end}"),
            }
        }
    }
}

/// The volume has no room for a realm. Nothing is there, and the next run
/// asks about the keys that this one left.
#[test]
fn a_refused_realm_leaves_keys_that_question_6_shows() {
    let (mut node, mut person) = ready();
    node.files.sim().reset(|_, op| match op {
        sim::Op::Create(sim_file) if sim_file != aspis_authz::world::File::State => sim::Fate::Full,
        _ => sim::Fate::Well(SECOND / 1000),
    });
    let (step, why) = stopped(&mut node);
    assert_eq!(
        (step, why),
        (Step::Commit, Stop::Refused(SetError::NoSpace))
    );
    node.boot();
    person.asked.clear();
    founds(&mut node, &mut person);
    assert!(person.asked.contains(&6) && person.asked.contains(&7));
}

// ---- What others left ----------------------------------------------------

/// A node whose last run ended just before the commit: three keys of a realm
/// that never was, and its root key's file.
fn with_leftovers() -> (Node, Person) {
    let (mut node, person) = ready();
    node.fates = Box::new(|_, call| match call {
        Call::Found => Fate::Crash {
            done: false,
            power: true,
        },
        _ => Fate::Well,
    });
    assert_eq!(node.run(), Outcome::Crashed);
    assert_eq!(rows(&node).len(), 0, "it is starting");
    node.idle(node.now() + 30 * SECOND, |_| false);
    assert_eq!(rows(&node).len(), 4);
    (node, person)
}

fn row_of(node: &Node, purpose: Purpose) -> usize {
    let all = rows(node);
    let row = all.iter().find(|row| row.purpose == Some(purpose));
    row.unwrap().row.into()
}

/// Leftovers in each state that a row can have. Question 6 shows them all,
/// and they are gone afterwards.
#[test]
fn leftovers_of_every_state() {
    type Change = fn(&mut keys::Sim, usize);
    let cases: [(&str, KeyState, Change); 3] = [
        ("damaged, with its name", KeyState::DAMAGED, |sim, row| {
            let page = &mut sim.disk.table_mut()[row];
            let last = page.iter().rposition(|octet| *octet != 0).unwrap();
            page[last] ^= 1;
        }),
        ("damaged, without a name", KeyState::DAMAGED, |sim, row| {
            sim.disk.table_mut()[row] = [0x5a; 4096];
        }),
        ("unreadable", KeyState::DAMAGED, |sim, row| {
            sim.disk.unreadable.insert(row);
        }),
    ];
    for (what, state, change) in cases {
        let (mut node, mut person) = with_leftovers();
        let row = row_of(&node, Purpose::TREE);
        change(&mut node.machine.sim(), row);
        node.boot();
        node.idle(node.now() + 30 * SECOND, |_| false);
        let found = rows(&node).into_iter().find(|r| usize::from(r.row) == row);
        assert_eq!(found.unwrap().state, state, "{what}");
        founds(&mut node, &mut person);
        assert!(
            node.all_logs
                .iter()
                .any(|line| line.contains("it is damaged"))
        );
    }
}

/// The keys for a realm's tokens and sessions, which this ceremony doesn't
/// make, are a realm's keys too. So those of a realm that is gone are shown,
/// and are destroyed before another one is founded.
#[test]
fn the_keys_of_tokens_and_sessions_are_leftovers() {
    let (mut node, mut person) = with_leftovers();
    let mut ids = Vec::new();
    for purpose in [Purpose::TOKEN, Purpose::SESSION] {
        node.watch.more_keys += 1;
        let has_spare = |node: &Node| node.keys.borrow().status().spare;
        node.idle(node.now() + 5 * node::MINUTE, has_spare);
        let made = node.keys.borrow_mut().create(node::to_purpose(purpose));
        ids.push(made.unwrap());
    }
    assert_eq!(rows(&node).len(), 6);
    founds(&mut node, &mut person);
    for (id, is_for) in ids.iter().zip(["a realm's tokens", "a realm's logins"]) {
        let shown = |line: &&String| line.contains(is_for) && line.contains(&id.to_string());
        assert!(node.all_logs.iter().any(|line| shown(&line)), "{is_for}");
        assert!(rows(&node).iter().all(|row| row.key != Some(*id)));
    }
}

/// A damaged row can be read again at the next start. The yes was for what
/// question 6 showed, so it is asked again.
#[test]
fn a_row_that_can_be_read_again_is_asked_about_again() {
    let (mut node, mut person) = with_leftovers();
    let row = row_of(&node, Purpose::TREE);
    node.machine.sim().disk.unreadable.insert(row);
    node.boot();
    person.prepare(&mut node);
    node.machine.sim().disk.unreadable.clear();
    node.boot();
    let end = node.run().end();
    let End::Open(open) = end else {
        panic!("{end}");
    };
    assert!(open.iter().any(|question| question.number as u8 == 6));
    person.answer(&mut node);
    founds(&mut node, &mut person);
}

/// Rows of a later version stay. With too few others, no question is asked.
#[test]
fn rows_of_a_later_version_stay() {
    for (many, has_room) in [(1, true), (4, true), (5, false)] {
        let (mut node, mut person) = ready();
        {
            let mut sim = node.machine.sim();
            let mut page = [0; 4096];
            // A row of 5 octets, whose format is 2.
            page[..6].copy_from_slice(&[0, 0, 0, 5, 0, 2]);
            let table = sim.disk.table_mut();
            for row in table.iter_mut().rev().take(many) {
                *row = page;
            }
        }
        node.boot();
        if has_room {
            person.attend(&mut node);
            let unknown = |row: &&aspis_ceremony::questions::Row| row.state == KeyState::UNKNOWN;
            assert_eq!(rows(&node).iter().filter(unknown).count(), many);
            assert!(realm(&node).is_some());
            assert!(node.logged("is of a later version, and stays as it is"));
        } else {
            let (step, why) = stopped(&mut node);
            assert_eq!(step, Step::Ask);
            assert!(matches!(why, Stop::Questions(_)), "{why}");
        }
    }
}

/// The machine is copied while a run goes on. The copy's keys are locked,
/// the node has another identity, and every answer is asked for again.
#[test]
fn a_copy_is_another_node() {
    for at in [Call::Make, Call::Found] {
        let (mut node, mut person) = ready();
        let mut done = false;
        node.fates = Box::new(move |_, call| {
            let now = call == at && !done;
            done |= now;
            if now { Fate::Copied } else { Fate::Well }
        });
        let before = node.keys.borrow().status().node;
        // Nobody can sign the realm that was handed in to a copy.
        let end = node.run().end();
        if at == Call::Found {
            let End::Unsigned { realm: there } = end else {
                panic!("{end}");
            };
            node.idle(node.now() + 60 * SECOND, |_| false);
            node.boot();
            let end = node.run().end();
            let want = Stop::Restored(Some(there));
            assert!(
                matches!(&end, End::Stopped { why, realm: Known::NotMade, .. } if *why == want),
                "{end}"
            );
            continue;
        }
        assert!(matches!(end, End::Stopped { .. }), "{end}");
        node.idle(node.now() + 60 * SECOND, |_| false);
        node.boot();
        person.asked.clear();
        founds(&mut node, &mut person);
        assert_ne!(node.keys.borrow().status().node, before);
        // The disk still has the state that says that there was no realm, so
        // question 8 doesn't come.
        assert_eq!(person.asked, [1, 2, 3, 4]);
        // The former identity's own key stays.
        assert_eq!(rows(&node).len(), 5);
    }
}

// ---- An earlier realm ----------------------------------------------------

/// Nobody knows whether there was a realm, since the disk has no state. A
/// person says that there was none.
#[test]
fn a_person_says_that_there_was_no_realm() {
    let (mut node, mut person) = ready();
    node.files.sim().wipe();
    node.become_a_copy();
    let end = node.run().end();
    assert!(matches!(end, End::Open(_)), "{end}");
    assert_eq!(node.authz.phase(), Phase::Unknown);
    assert!(node.logged("Question 8"));
    person.answer(&mut node);
    founds(&mut node, &mut person);
}

/// They name an authority under which there is nothing, and then the right
/// answer.
#[test]
fn a_wrong_authority_changes_nothing() {
    let (mut node, mut person) = ready();
    let own = node.keys.borrow().status().node.unwrap();
    node.files.sim().wipe();
    node.become_a_copy();
    person.was = Some(own);
    person.prepare(&mut node);
    if !person.asked.contains(&8) {
        panic!("question 8 doesn't come:\n{}", node.told());
    }
    let (step, why) = stopped(&mut node);
    assert_eq!((step, why), (Step::Clear, Stop::Settle(SetError::NoState)));
    assert_eq!(realm(&node), None);
    person.was = None;
    person.write(&mut node);
    founds(&mut node, &mut person);
}

/// The disk was copied twice, so nothing knows of its realm. A person names
/// the authority that it was founded under, and the realm is found: it waits
/// for a new key, and no second one is founded.
#[test]
fn a_realm_under_an_old_authority_is_found() {
    let (mut node, mut person) = ready();
    let first = founds(&mut node, &mut person);
    let own = node.keys.borrow().status().node.unwrap();
    let state = node.files.look().durable.clone();
    node.become_a_copy();
    let want = Stop::Restored(Some(first));
    let restored = |node: &mut Node| match node.run().end() {
        End::Stopped { step, why, .. } => {
            assert_eq!(why, want);
            step
        }
        end => panic!("{end}"),
    };
    assert_eq!(restored(&mut node), Step::Look);
    node.files.sim().durable = state;
    node.become_a_copy();
    node.run();
    assert_eq!(node.authz.phase(), Phase::Unknown);
    let realms = |node: &Node| {
        let mut keys = node.machine.see().disk.keys();
        keys.retain(|(_, row)| row.about().purpose != aspis_keys::Purpose::Operational);
        keys
    };
    let keys = realms(&node);
    assert_eq!(keys.len(), 3);
    person.was = Some(own);
    person.answer(&mut node);
    person.prepare(&mut node);
    assert_eq!(restored(&mut node), Step::Clear);
    // Nothing was destroyed.
    assert!(realms(&node) == keys);
}

// ---- A new passphrase, and a forgotten one -------------------------------

/// A new passphrase changes nothing on the disk that a run can see.
#[test]
fn a_new_passphrase_changes_nothing() {
    let (mut node, mut person) = ready();
    let disk = node.copy();
    node.set_back(&disk);
    person.asked.clear();
    founds(&mut node, &mut person);
    assert_eq!(person.asked, []);
}

/// A forgotten one before the commit: another node, no realm and no keys.
/// The ceremony's disk still has a root key, of a realm that never was.
#[test]
fn a_forgotten_passphrase_before_the_commit() {
    let (mut node, mut person) = with_leftovers();
    let before = node.keys.borrow().status().node;
    node.forget();
    person.asked.clear();
    founds(&mut node, &mut person);
    assert_ne!(node.keys.borrow().status().node, before);
    // The policy number is the realm's, and not a node's.
    assert_eq!(person.asked, [1, 2, 3, 7, 4]);
    assert!(
        !node
            .all_logs
            .iter()
            .any(|line| line.contains("has the results of"))
    );
}

/// After the commit the realm was real. The log says which one it was, and
/// question 7 protects its root key.
#[test]
fn a_forgotten_passphrase_after_the_commit() {
    let (mut node, mut person) = ready();
    let first = founds(&mut node, &mut person);
    node.forget();
    person.asked.clear();
    let end = node.run().end();
    assert!(matches!(end, End::Open(_)), "{end}");
    assert!(node.logged(&format!(
        "the results of the realm {first}, called realm.test"
    )));
    assert!(node.logged("which this one isn't"));
    assert!(node.logged("Whatever else was locked with this root key"));
    // The old file is there until somebody agrees.
    node::watch::opens(&node, &first);
    person.answer(&mut node);
    let second = founds(&mut node, &mut person);
    assert_ne!(first, second, "another realm, with the same name");
    assert!(person.asked.contains(&7) && !person.asked.contains(&6));
}

/// Somebody puts an old copy of the node's disk back, from before the commit
/// and after the keys were made.
#[test]
fn a_disk_that_was_set_back() {
    let (mut node, mut person) = ready();
    let copy = node::copier(&node);
    let copied = Rc::new(RefCell::new(None));
    let to = copied.clone();
    node.fates = Box::new(move |_, call| {
        if call == Call::Found {
            *to.borrow_mut() = Some(copy());
        }
        Fate::Well
    });
    let first = founds(&mut node, &mut person);
    let disk = copied.take().unwrap();
    node.set_back(&disk);
    person.asked.clear();
    let end = node.run().end();
    assert!(matches!(end, End::Open(_)), "{end}");
    assert!(node.logged(&format!("the results of the realm {first}")));
    assert!(node.logged("founded by this node"));
    person.answer(&mut node);
    let second = founds(&mut node, &mut person);
    assert_ne!(first, second);
    assert!(person.asked.contains(&6) && person.asked.contains(&7));
}

// ---- The clock -----------------------------------------------------------

/// A clock that nobody vouched for, an hour off. The person says so once,
/// and a crash at any call doesn't add the hour twice.
#[test]
fn a_wrong_clock_is_corrected_once() {
    for ahead in [-HOUR, HOUR, 700, -700] {
        let make = || {
            let mut node = new();
            node.time.borrow_mut().ahead = Some(ahead);
            let mut person = Person::new();
            person.looks_at_the_clock = true;
            person.is_there = false;
            person.prepare(&mut node);
            (node, person)
        };
        corrected(make);
    }
}

/// A clock that somebody vouched for wrongly, and that is ahead. **Such an
/// answer is for one use:** nothing would show that it was used.
#[test]
fn an_answer_for_one_use_is_used_once() {
    for ahead in [HOUR, 700] {
        let make = || {
            let mut node = new();
            node.run();
            let now = node.now();
            let wrong = node.time.borrow().truth(now + ahead as u64 * SECOND);
            let confirmed = node.time.borrow_mut().confirm(wrong, now, false, now);
            confirmed.unwrap();
            node.idle(now + 30 * SECOND, |_| false);
            let mut person = Person::new();
            person.looks_at_the_clock = true;
            person.is_there = false;
            person.prepare(&mut node);
            assert!(person.offset < 0, "{}", person.offset);
            (node, person)
        };
        corrected(make);
    }
}

/// A crash of the ceremony at each call up to the first key, and then runs to
/// the end. `node/watch.rs` compares each time that is confirmed with the
/// true one.
#[track_caller]
fn corrected(make: impl Fn() -> (Node, Person)) {
    let (mut node, mut person) = make();
    founds(&mut node, &mut person);
    let is_later = |call: &Call| matches!(call, Call::Make | Call::Reserve);
    let first = node.calls.iter().position(is_later).unwrap();
    let from = node.calls.iter().position(|call| call.changes()).unwrap();
    drop(node);
    for n in from..first {
        for (done, power) in [(false, false), (true, false), (true, true)] {
            let (mut node, mut person) = make();
            assert_eq!(
                node.run_with(n, Fate::Crash { done, power }),
                Outcome::Crashed
            );
            founds(&mut node, &mut person);
        }
    }
}
