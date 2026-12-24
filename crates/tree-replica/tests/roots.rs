// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whom a reader trusts, and how old what it knows is.

mod common;

use aspis_crypto::hash::sha3_256;
use aspis_tree_replica::{Next, Pins, Problem, Roots, Seen, Time, source::Refused};
use aspis_x509::EnterpriseNumber;
use common::{
    SECOND, at,
    authz::{papers::*, records::*},
    model::*,
    papers::Papers,
    rest,
};

const DAY: i64 = 86_400;

fn number() -> Option<EnterpriseNumber> {
    Some(EnterpriseNumber::example())
}

fn pins(root: &[u8]) -> Pins<'_> {
    Pins {
        realm: realm(),
        domain: DOMAIN,
        root_certificate: root,
        seen: Seen::default(),
    }
}

fn pinned(model: &Model) -> Roots<Model> {
    Roots::new(model.clone(), number(), &pins(ROOT_CER), 1).unwrap()
}

/// The same program after a restart, with what it had seen.
fn again(model: &Model, seen: Seen) -> Roots<Model> {
    let pins = Pins {
        seen,
        ..pins(ROOT_CER)
    };
    Roots::new(model.clone(), number(), &pins, 1).unwrap()
}

fn on_trust(model: &Model) -> Roots<Model> {
    Roots::on_this_node(model.clone(), number(), 1)
}

fn epoch(roots: &Roots<Model>) -> Option<u64> {
    roots.newest().map(|root| root.body().epoch().get())
}

fn person(n: u64) -> Asks {
    Asks::new([Ask::put(person_path(n), person_record(n, true), None)])
}

#[test]
fn it_takes_the_newest_root_and_asks_again_within_thirty_seconds() {
    let model = Model::new(Papers::first());
    for mut roots in [pinned(&model), on_trust(&model)] {
        assert_eq!((epoch(&roots), roots.confirmed()), (None, None));
        assert_eq!(rest(&mut roots, at(5)), None);
        let newest = model.at().epoch();
        assert_eq!(
            (epoch(&roots), roots.confirmed()),
            (Some(newest), Some(at(5)))
        );
        assert_eq!(roots.next(), Next::At(at(35)));
        assert_eq!(roots.realm().unwrap().1.as_str(), DOMAIN);
        let root = *roots.newest().unwrap();
        let seen = Seen {
            generation: 1,
            crl_number: 1,
            accepted: Some(sha3_256(TREE_CER)),
            root: Some((root.body().epoch(), *root.hash())),
            forked: false,
        };
        assert_eq!(roots.seen(), seen);
        // Nothing happens before that, unless the eventcount advances.
        model.all_well();
        roots.step(at(34));
        assert!(model.calls().is_empty());
        model.at().make(&person(newest));
        roots.changed();
        roots.step(at(34));
        assert_eq!(
            (epoch(&roots), roots.confirmed()),
            (Some(newest + 1), Some(at(34)))
        );
        // The papers are known, so that took one call.
        assert_eq!(model.calls(), [Call::Newest]);
        roots.step(at(64));
        assert_eq!(roots.confirmed(), Some(at(64)));
    }
}

/// **The difference between the two ways to begin.** Nobody may take the
/// second for the first.
#[test]
fn a_forged_anchor_is_refused_by_pins_and_believed_on_this_node() {
    let forged = Model::new(Papers::forged());
    let mut roots = pinned(&forged);
    assert_eq!(rest(&mut roots, at(5)), Some(Problem::Crl));
    assert_eq!((epoch(&roots), roots.confirmed()), (None, None));
    // The same without a clock, which takes nothing on trust but dates.
    forged.at().date = None;
    roots.changed();
    assert_eq!(rest(&mut roots, at(9)), Some(Problem::Crl));

    let mut roots = on_trust(&forged);
    assert_eq!(rest(&mut roots, at(5)), None);
    assert_eq!(epoch(&roots), Some(1), "the service is believed");

    // Once a realm is known, not even such a program takes another root.
    let model = Model::new(Papers::first());
    let mut roots = on_trust(&model);
    assert_eq!(rest(&mut roots, at(5)), None);
    model.at().papers = Papers {
        generation: 2,
        crl_number: 2,
        ..Papers::forged()
    };
    model.at().make(&person(1));
    roots.changed();
    assert_eq!(rest(&mut roots, at(6)), Some(Problem::Crl));
    assert_eq!((epoch(&roots), roots.confirmed()), (Some(1), Some(at(5))));
}

#[test]
fn pins_of_another_realm_or_no_root_are_refused() {
    let model = Model::new(Papers::first());
    let new = |pins: &Pins<'_>| Roots::new(model.clone(), number(), pins, 1).err();
    assert_eq!(new(&pins(ROOT_CER)), None);
    for bad in [
        pins(TREE_CER),
        pins(OTHER_ROOT_CER),
        pins(b"nothing"),
        Pins {
            domain: "other.test",
            ..pins(ROOT_CER)
        },
    ] {
        assert_eq!(new(&bad), Some(Problem::Anchor));
    }
    // The right root and another realm's ID.
    let other = Pins {
        realm: object(1),
        ..pins(ROOT_CER)
    };
    let mut roots = Roots::new(model.clone(), number(), &other, 1).unwrap();
    assert_eq!(rest(&mut roots, at(1)), Some(Problem::Root));
    // ASPIS has no number yet, so a production build trusts nobody.
    let mut roots = Roots::on_this_node(model, None, 1);
    assert_eq!(rest(&mut roots, at(1)), Some(Problem::NoNumber));
    assert_eq!(roots.newest(), None);
}

#[test]
fn only_a_current_answer_makes_it_younger() {
    let model = Model::new(Papers::first());
    let mut roots = pinned(&model);
    rest(&mut roots, at(5));
    model.at().make(&person(1));
    model.at().make(&person(2));
    model.at().waiting = 1;
    roots.changed();
    // Epoch 2 is signed, and is taken. Epoch 3 may be a revocation.
    assert_eq!(rest(&mut roots, at(20)), Some(Problem::Waiting));
    assert_eq!((epoch(&roots), roots.confirmed()), (Some(2), Some(at(5))));
    assert!(roots.is_fresh(Time(at(5).0 + 600 * SECOND - 1), 600));
    assert!(!roots.is_fresh(at(605), 600));
    // It doesn't wait for 30 s now.
    assert!(roots.next() <= Next::At(at(22)));
    // The time counts from when the request went out, and the papers of a new
    // CRL take many steps more.
    model.at().waiting = 0;
    model.at().part = 1_000;
    model.at().replace(Papers::of(1, TREE, 2), &Asks::default());
    model.at().papers.tree = TREE_CER.to_vec();
    roots.changed();
    let mut now = at(30);
    roots.step(now);
    while roots.next() == Next::Now {
        now = now.after(SECOND);
        roots.step(now);
    }
    assert!(now > at(33), "{now:?}");
    assert_eq!((epoch(&roots), roots.confirmed()), (Some(4), Some(at(30))));
}

/// The eventcount advances while the papers for a root come: once they are
/// here, it asks again at once.
#[test]
fn a_change_while_papers_come_is_not_forgotten() {
    let model = Model::new(Papers::first());
    model.at().part = 1_000;
    let mut roots = pinned(&model);
    roots.step(at(5));
    assert_eq!(roots.next(), Next::Now);
    model.at().make(&person(1));
    roots.changed();
    assert_eq!(rest(&mut roots, at(5)), None);
    assert_eq!(epoch(&roots), Some(2));
    // Once, and then every 30 s as before.
    assert_eq!(roots.next(), Next::At(at(35)));
}

/// No answer of these kinds confirms anything, and each is tried again.
#[test]
fn a_bad_answer_confirms_nothing() {
    let model = Model::new(Papers::first());
    let bad: [(Call, Fate, Problem); 4] = [
        (
            Call::Newest,
            Fate::Refused(Refused::NotNow),
            Problem::NoAnswer,
        ),
        (Call::Newest, Fate::Wrong, Problem::Root),
        (Call::Trust, Fate::Wrong, Problem::Certificate),
        (
            Call::File(aspis_interfaces::aspis::tree::v1::types::FileKind::CRL),
            Fate::Wrong,
            Problem::Crl,
        ),
    ];
    for (call, fate, problem) in bad {
        for mut roots in [pinned(&model), on_trust(&model)] {
            model.hook(move |_, _, now| if now == call { fate } else { Fate::Well });
            assert_eq!(rest(&mut roots, at(5)), Some(problem), "{call:?}");
            assert_eq!((epoch(&roots), roots.confirmed()), (None, None));
            let mut wait = 0;
            for _ in 0..8 {
                let Next::At(next) = roots.next() else {
                    panic!("it asks without end");
                };
                roots.step(Time(next.0 - 1));
                assert_eq!(roots.next(), Next::At(next), "too soon");
                rest(&mut roots, next);
                let Next::At(then) = roots.next() else {
                    unreachable!()
                };
                wait = then.since(next);
            }
            assert!((24 * SECOND..=30 * SECOND).contains(&wait), "{wait}");
            // Nothing of it is left.
            model.all_well();
            roots.changed();
            assert_eq!(rest(&mut roots, at(500)), None, "after {call:?}");
            assert_eq!(epoch(&roots), Some(1));
        }
    }
    // No root is no answer either, as after a restore.
    model.all_well();
    model.at().serves = false;
    let mut roots = on_trust(&model);
    assert_eq!(rest(&mut roots, at(5)), Some(Problem::NoRoot));
    assert_eq!(model.calls(), [Call::Newest]);
}

#[test]
fn a_fork_stops_it_until_a_new_generation() {
    let model = Model::new(Papers::first());
    let mut roots = pinned(&model);
    rest(&mut roots, at(5));
    let honest = model.at().epochs[0].root.clone();
    model.at().fork();
    assert_eq!(rest(&mut roots, at(35)), Some(Problem::Fork));
    assert_eq!((epoch(&roots), roots.confirmed()), (None, None));
    // Neither history is taken any more, nor what comes after it.
    model.at().epochs[0].root = honest;
    roots.changed();
    assert_eq!(rest(&mut roots, at(36)), Some(Problem::Fork));
    model.at().make(&person(1));
    roots.changed();
    assert_eq!(rest(&mut roots, at(37)), Some(Problem::Fork));
    assert_eq!((epoch(&roots), roots.confirmed()), (None, None));
    model.at().replace(Papers::of(2, NEXT, 2), &Asks::default());
    roots.changed();
    assert_eq!(rest(&mut roots, at(38)), None);
    assert_eq!((epoch(&roots), roots.confirmed()), (Some(3), Some(at(38))));
}

#[test]
fn a_crl_that_revokes_the_key_stops_it_until_a_new_generation() {
    let model = Model::new(Papers::first());
    let revoking = Papers {
        crl: crl_from(7, MADE, 90, &[(1, TREE)]).to_vec(),
        crl_number: 7,
        ..Papers::first()
    };
    for mut roots in [pinned(&model), on_trust(&model)] {
        rest(&mut roots, at(5));
        let before = model.at().papers.clone();
        model.at().papers = revoking.clone();
        assert_eq!(rest(&mut roots, at(35)), Some(Problem::Revoked));
        assert_eq!((epoch(&roots), roots.confirmed()), (None, None));
        // Also if the source goes back to the list from before.
        model.at().papers = before.clone();
        roots.changed();
        assert_eq!(rest(&mut roots, at(36)), Some(Problem::OldCrl));
        // A new program refuses the key from the start.
        model.at().papers = revoking.clone();
        let mut new = on_trust(&model);
        assert_eq!(rest(&mut new, at(5)), Some(Problem::Revoked));

        let next = Papers {
            crl: crl_from(8, MADE, 90, &[(1, TREE)]).to_vec(),
            ..Papers::of(2, NEXT, 8)
        };
        model.at().replace(next, &Asks::default());
        roots.changed();
        assert_eq!(rest(&mut roots, at(37)), None);
        assert_eq!(roots.confirmed(), Some(at(37)));
        // For the other one.
        model.at().epochs.pop();
        model.at().papers = before;
    }
}

/// A restart is no way to show a node an older tree, or to make it forget
/// that the key signed two histories.
#[test]
fn a_restart_forgets_nothing() {
    let model = Model::new(Papers::first());
    let mut roots = pinned(&model);
    let mut old = Vec::new();
    for n in 1..=3 {
        model.at().make(&person(n));
        old.push(model.at().epochs.last().unwrap().root.clone());
    }
    rest(&mut roots, at(5));
    let seen = roots.seen();
    assert_eq!(seen.root.unwrap().0.get(), 4);
    let shows = |octets: &Vec<u8>, seen| {
        model.at().epochs.last_mut().unwrap().root = octets.clone();
        let mut roots = again(&model, seen);
        let problem = rest(&mut roots, at(5));
        (problem, epoch(&roots), roots.seen())
    };
    // The root before it, by the same key and with the same papers.
    let older = (Some(Problem::Older), None, seen);
    assert_eq!(shows(&old[0], seen), older);
    assert_eq!(shows(&old[1], seen), older);
    assert_eq!(shows(&old[2], seen), (None, Some(4), seen));

    // Another history: another root of that epoch, and one after it.
    let forked = Seen {
        forked: true,
        ..seen
    };
    let fork = (Some(Problem::Fork), None, forked);
    model.at().fork();
    let other = model.at().epochs.last().unwrap().root.clone();
    assert_eq!(shows(&other, seen), fork);
    model.at().make(&person(4));
    let after = model.at().epochs.last().unwrap().root.clone();
    assert_eq!(shows(&after, seen), fork);
    // Once it is known, no root of this generation is taken again.
    for octets in [&old[2], &other, &after] {
        assert_eq!(shows(octets, forked), fork);
    }
    // One that runs says so too.
    roots.changed();
    assert_eq!(rest(&mut roots, at(6)), Some(Problem::Fork));
    assert_eq!(roots.seen(), forked);

    // A newer generation ends it.
    model.at().replace(Papers::of(2, NEXT, 2), &Asks::default());
    let mut roots = again(&model, forked);
    assert_eq!(rest(&mut roots, at(7)), None);
    let seen = roots.seen();
    assert_eq!((seen.generation, seen.forked), (2, false));
    assert_eq!(seen.root.map(|(epoch, _)| epoch.get()), epoch(&roots));
}

/// What was seen once is never gone back from.
#[test]
fn older_keys_and_lists_are_refused() {
    let model = Model::new(Papers::first());
    model.at().replace(Papers::of(2, NEXT, 5), &Asks::default());
    let mut roots = pinned(&model);
    assert_eq!(rest(&mut roots, at(5)), None);
    let seen = roots.seen();
    assert_eq!((seen.generation, seen.crl_number), (2, 5));
    let good = model.at().papers.clone();

    let second = model.at().epochs.pop().unwrap();
    roots.changed();
    assert_eq!(
        rest(&mut roots, at(6)),
        Some(Problem::OldKey),
        "the first root"
    );
    model.at().epochs.push(second);

    // A lower number, by either way of saying it.
    model.at().papers = Papers {
        crl: crl(4).to_vec(),
        crl_number: 4,
        ..good.clone()
    };
    roots.changed();
    assert_eq!(rest(&mut roots, at(7)), Some(Problem::OldCrl));
    model.at().papers.crl_number = 6;
    roots.changed();
    assert_eq!(rest(&mut roots, at(8)), Some(Problem::OldCrl));
    // Two lists with one number.
    let mut new = pinned(&model);
    model.at().papers = good.clone();
    assert_eq!(rest(&mut new, at(9)), None);
    model.at().papers.crl = crl_from(5, MADE, 100, &[]).to_vec();
    model.at().replace(
        Papers {
            tree: tree(3, LATER).to_vec(),
            generation: 3,
            key: LATER,
            crl: crl_from(5, MADE, 100, &[]).to_vec(),
            ..good.clone()
        },
        &Asks::default(),
    );
    new.changed();
    assert_eq!(rest(&mut new, at(10)), Some(Problem::Crl));
    assert_eq!(epoch(&new), Some(2));

    // Another key under a generation that is known.
    let model = Model::new(good.clone());
    let mut roots = pinned(&model);
    assert_eq!(rest(&mut roots, at(5)), None);
    model.at().papers = Papers::of(2, LATER, 6);
    roots.changed();
    assert_eq!(rest(&mut roots, at(6)), Some(Problem::Certificate));

    // A node that comes back with what it had seen.
    let model = Model::new(Papers::first());
    let start = |generation, crl_number| {
        let seen = Seen {
            generation,
            crl_number,
            ..Seen::default()
        };
        let mut roots = again(&model, seen);
        rest(&mut roots, at(5))
    };
    assert_eq!(start(1, 1), None);
    assert_eq!(start(2, 1), Some(Problem::OldKey));
    assert_eq!(start(1, 2), Some(Problem::OldCrl));
}

/// An expiry stops nothing that runs, a restart included. Whoever never saw
/// the papers refuses them.
#[test]
fn expired_papers_are_refused_by_those_who_never_saw_them() {
    let short_root = root(MADE, 100);
    let of = |root: &[u8], tree: &[u8], crl: &[u8]| Papers {
        root: root.to_vec(),
        tree: tree.to_vec(),
        crl: crl.to_vec(),
        ..Papers::first()
    };
    let year = tree_from(ROOT_CER, 1, TREE, MADE, 365);
    let long = crl_from(1, MADE, 365, &[]);
    let cases = [
        // The tree's certificate ends on day 50, then the root's on day 100,
        // then the CRL on day 50.
        (
            of(ROOT_CER, tree_from(ROOT_CER, 1, TREE, MADE, 50), long),
            Problem::Certificate,
        ),
        (
            of(short_root, tree_from(short_root, 1, TREE, MADE, 90), long),
            Problem::Certificate,
        ),
        (of(ROOT_CER, year, crl_from(1, MADE, 50, &[])), Problem::Crl),
    ];
    for (papers, problem) in cases {
        let model = Model::new(papers.clone());
        let new = || Roots::new(model.clone(), number(), &pins(&papers.root), 1).unwrap();
        let mut runs = new();
        assert_eq!(rest(&mut runs, at(5)), None);

        model.at().date = Some(MADE + 200 * DAY);
        // The one that runs goes on, and takes the next epoch.
        model.at().make(&person(1));
        runs.changed();
        assert_eq!(rest(&mut runs, at(35)), None);
        assert_eq!(epoch(&runs), Some(2));
        // So does one that starts again and has kept what it saw.
        let kept = Pins {
            seen: runs.seen(),
            ..pins(&papers.root)
        };
        let mut again = Roots::new(model.clone(), number(), &kept, 1).unwrap();
        assert_eq!(rest(&mut again, at(5)), None);
        // On the founding node the service's own acceptance counts.
        assert_eq!(rest(&mut on_trust(&model), at(5)), None);
        // One that never saw them refuses them.
        assert_eq!(rest(&mut new(), at(5)), Some(problem));
        // Without a clock nobody can say.
        model.at().date = None;
        assert_eq!(rest(&mut new(), at(5)), None);
        // They may also not have begun.
        model.at().date = Some(MADE - DAY);
        let begun = rest(&mut new(), at(5));
        assert!(matches!(begun, Some(Problem::Certificate | Problem::Crl)));
    }

    // One that has kept what it saw still checks what is new to it.
    let model = Model::new(Papers::first());
    let mut roots = pinned(&model);
    rest(&mut roots, at(5));
    model.at().date = Some(MADE + 200 * DAY);
    let ended = Papers {
        crl: crl_from(2, MADE, 50, &[]).to_vec(),
        ..Papers::of(1, TREE, 2)
    };
    model.at().papers = ended;
    roots.changed();
    assert_eq!(rest(&mut roots, at(6)), Some(Problem::Crl));
    model.at().papers = Papers {
        tree: tree_from(ROOT_CER, 2, NEXT, MADE, 50).to_vec(),
        ..Papers::of(2, NEXT, 3)
    };
    model.at().make(&Asks::default());
    roots.changed();
    assert_eq!(rest(&mut roots, at(7)), Some(Problem::Certificate));
    assert_eq!((epoch(&roots), roots.confirmed()), (Some(1), Some(at(5))));
}

/// The CRL is replaced between two of its parts. Its signature doesn't hold
/// then, and the next try has a whole one.
#[test]
fn a_torn_crl_is_read_again() {
    let model = Model::new(Papers::first());
    model.at().part = 1_500;
    let mut roots = pinned(&model);
    // The two lists have the same length.
    let other = Papers {
        crl: crl(2).to_vec(),
        crl_number: 2,
        ..Papers::first()
    };
    model.at().papers.crl = crl(1).to_vec();
    model.hook(move |s, number, _| {
        if number == 3 {
            s.papers = other.clone();
        }
        Fate::Well
    });
    assert_eq!(rest(&mut roots, at(5)), Some(Problem::Crl));
    assert_eq!(rest(&mut roots, at(7)), None);
    assert_eq!(roots.seen().crl_number, 2);
}

/// The same with a new key: the root is the old one's, and its papers are the
/// new one's.
#[test]
fn a_key_that_changes_between_two_calls_takes_one_more_try() {
    let model = Model::new(Papers::first());
    let mut roots = pinned(&model);
    model.hook(|s, number, _| {
        if number == 1 {
            s.replace(Papers::of(2, NEXT, 2), &Asks::default());
        }
        Fate::Well
    });
    assert_eq!(rest(&mut roots, at(5)), Some(Problem::OldKey));
    assert_eq!((epoch(&roots), roots.confirmed()), (None, None));
    assert_eq!(rest(&mut roots, at(7)), None);
    assert_eq!((epoch(&roots), roots.confirmed()), (Some(2), Some(at(7))));
}

/// A first root that doesn't fit is forgotten with the realm that it named.
#[test]
fn nothing_is_kept_of_a_first_answer_that_doesnt_fit() {
    let model = Model::new(Papers::first());
    let honest = model.at().epochs[0].root.clone();
    // Another realm's ID, which only the signature could show.
    model.at().epochs[0].root[20] ^= 1;
    let mut roots = on_trust(&model);
    assert_eq!(rest(&mut roots, at(5)), Some(Problem::Root));
    assert!(roots.realm().is_none());
    model.at().epochs[0].root = honest;
    assert_eq!(rest(&mut roots, at(7)), None);
    assert_eq!(roots.realm().map(|(id, _)| *id), Some(realm()));
}

#[test]
fn what_is_too_long_or_empty_is_refused() {
    let model = Model::new(Papers::first());
    let refused = |change: &dyn Fn(&mut Inner)| {
        let before = model.at().papers.clone();
        let root = model.at().epochs[0].root.clone();
        change(&mut model.at());
        model.at().calls.clear();
        let problem = rest(&mut pinned(&model), at(5));
        let calls = model.calls().len();
        model.at().papers = before;
        model.at().epochs[0].root = root;
        (problem, calls)
    };
    let malformed = Some(Problem::Malformed);
    assert_eq!(
        refused(&|s| s.epochs[0].root = vec![0; 10_000]),
        (malformed, 1)
    );
    assert_eq!(
        refused(&|s| s.papers.tree = vec![0; 10_241]),
        (malformed, 2)
    );
    assert_eq!(refused(&|s| s.papers.crl = vec![0; 65_537]), (malformed, 2));
    assert_eq!(refused(&|s| s.papers.crl.clear()), (malformed, 2));
    // Parts without octets would never come to an end.
    model.at().part = 0;
    assert_eq!(rest(&mut pinned(&model), at(5)), malformed);
}
