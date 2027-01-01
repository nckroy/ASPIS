// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The policies that ship, who the administrators are, and each way in which
//! a set could take away the last one.

mod common;

use aspis_object_id::{Class, ObjectId};
use aspis_policy::{
    Change, Denial, No, People,
    administrators::{active as administrators, group as administrators_group},
    keeps_an_administrator,
    limits::DEPENDS,
    records::Nothing,
    shipped::{ADMINISTRATORS_ASK, ADMINISTRATORS_CHANGE, Kept, Names, SHIPPED, Same, Shipped},
};
use aspis_tree::{
    Key, Path, Prefix,
    record::{PrincipalKind as Kind, PrincipalState as State},
};
use common::*;

const ADMINS: u64 = 0;

fn admins() -> ObjectId {
    group(ADMINS)
}

/// A realm with both policies, and one administrator among others.
fn realm() -> Flat {
    let mut tree = Flat::default();
    tree.put(realm_record(id(0, Class::REALM)))
        .put(shipped(&ADMINISTRATORS_ASK, admins()))
        .put(shipped(&ADMINISTRATORS_CHANGE, admins()))
        .put(group_record(admins(), &[]))
        .put(group_record(group(1), &[]))
        .put(active(person(1), &[admins()]))
        .put(active(person(2), &[group(1)]))
        .put(active(person(3), &[]));
    tree
}

fn keeps(tree: &Flat, changes: impl IntoIterator<Item = Change<'static>>) -> Result<bool, No> {
    keeps_an_administrator(tree, &set(changes))
}

/// The same with records.
fn keeps_with(
    tree: &Flat,
    records: &[(Path, Vec<u8>)],
    others: &[Change<'static>],
) -> Result<bool, No> {
    let puts = records.iter().map(put);
    keeps_an_administrator(tree, &set(puts.chain(others.iter().copied())))
}

#[test]
fn the_shipped_texts_are_known_again() {
    let names_of = SHIPPED.map(|s| s.name);
    // What a text names, and how often, and whether it may be taken away: none that keeps the
    // realm safe, and the others by somebody who insists.
    let table = [
        ("token-ceiling", "", Kept::Protected),
        ("external-principals", "", Kept::Protected),
        ("administrators-ask", "group", Kept::Protected),
        ("administrators-change", "group", Kept::Protected),
        ("nodes-certify", "", Kept::Needed),
        ("administrators-operate", "group", Kept::Needed),
        ("people-look", "", Kept::Needed),
        ("administrators-directories", "both", Kept::Needed),
        ("administrators-people", "group", Kept::Needed),
        ("people-me", "", Kept::Needed),
        ("administrators-settings", "twice", Kept::Needed),
        ("people-settings", "group", Kept::Needed),
    ];
    assert_eq!(names_of, table.map(|(name, ..)| name));
    let realm = names(admins());
    for (shipped, (_, whom, kept)) in SHIPPED.into_iter().zip(table) {
        assert_eq!(shipped.kept, kept, "{}", shipped.name);
        assert_eq!(Shipped::named(shipped.name), Some(shipped));
        let text = shipped.text(&realm);
        assert!(text.starts_with("// SPDX-FileCopyrightText:"));
        assert!(!text.contains("{{") && text.ends_with("\n"), "{text}");
        let same = Same {
            administrators: (!whom.is_empty()).then_some(realm.administrators),
            root_directory: (whom == "both").then_some(realm.root_directory),
        };
        assert_eq!(shipped.same(&text), Some(same));
        assert_eq!(shipped.written() == text, whom.is_empty());
        // Another realm's is known too, by whom it names.
        let other = Names {
            administrators: group(7),
            root_directory: root_directory(3),
        };
        let same = Same {
            administrators: same.administrators.map(|_| other.administrators),
            root_directory: same.root_directory.map(|_| other.root_directory),
        };
        assert_eq!(shipped.same(&shipped.text(&other)), Some(same));
        for (kind, id, there) in [
            ("group", realm.administrators, same.administrators),
            ("directory", realm.root_directory, same.root_directory),
        ] {
            let id = id.to_string();
            let named = format!("aspis::{kind}::\"{id}\"");
            let times = match there {
                Some(_) if whom == "twice" => 2,
                there => usize::from(there.is_some()),
            };
            assert_eq!(text.matches(&id).count(), times);
            assert_eq!(text.matches(&named).count(), text.matches(&id).count());
            assert_eq!(
                text.matches(&format!("aspis::{kind}::")).count(),
                text.matches(&id).count()
            );
            if there.is_none() {
                continue;
            }
            for no_such in [
                person(1).to_string(),
                // The one in the other's place.
                other.administrators.to_string(),
                other.root_directory.to_string(),
                // A directory of a node that isn't its root.
                id_of_a_directory().to_string(),
                id.to_uppercase(),
                format!("{id}\", aspis::{kind}::\"{id}"),
                id[..id.len() - 1].to_string(),
                String::new(),
                "é".repeat(36),
                "{{administrators}}".into(),
                "{{root_directory}}".into(),
            ] {
                let fits = match kind {
                    "group" => no_such == other.administrators.to_string(),
                    _ => no_such == other.root_directory.to_string(),
                };
                let found = shipped.same(&text.replace(&id, &no_such));
                assert_eq!(found.is_some(), fits, "{no_such}");
                // Whoever is named twice is the same both times.
                let one = shipped.same(&text.replacen(&id, &no_such, 1));
                assert_eq!(one.is_some(), fits && times == 1, "{no_such}");
            }
        }
        // Any other text isn't it.
        for other in [
            text.replacen("principal", "principal ", 1),
            format!("{text}\n"),
            text.trim_end().to_string(),
            text.replace("SPDX", "spdx"),
            String::new(),
        ] {
            assert_eq!(shipped.same(&other), None);
        }
        for other in SHIPPED {
            assert_eq!(other.same(&text).is_some(), other == shipped);
        }
    }
    assert_eq!(Shipped::named("administrators"), None);
}

fn id_of_a_directory() -> ObjectId {
    id(0x50_0000, Class::DIRECTORY)
}

/// A text may name one object twice, and no two in its place.
#[test]
fn an_object_that_is_named_twice_is_the_same_one() {
    let text = "a {{administrators}} b {{root_directory}} c {{administrators}}";
    let twice = Shipped::new("twice", text, Kept::Needed);
    let realm = names(admins());
    let text = twice.text(&realm);
    let same = Same {
        administrators: Some(realm.administrators),
        root_directory: Some(realm.root_directory),
    };
    assert_eq!(twice.same(&text), Some(same));
    let one = text.replacen(&admins().to_string(), &group(7).to_string(), 1);
    assert_eq!(twice.same(&one), None);
}

/// `administrators-change` does, and no other policy. A text that isn't the
/// shipped one is no answer.
#[test]
fn one_policy_names_the_administrators() {
    let no = Err(No::Denied(Denial::Administrators));
    let mut tree = Flat::default();
    assert_eq!(administrators_group(&tree), no);
    tree.put(shipped(&ADMINISTRATORS_ASK, admins()));
    assert_eq!(administrators_group(&tree), no);
    tree.put(shipped(&ADMINISTRATORS_CHANGE, group(1)));
    assert_eq!(administrators_group(&tree), Ok(group(1)));
    tree.put(shipped(&ADMINISTRATORS_CHANGE, admins()));
    assert_eq!(administrators_group(&tree), Ok(admins()));

    // It is there and says nothing clear, whatever the other one says.
    let (path, _) = shipped(&ADMINISTRATORS_CHANGE, admins());
    let changed = ADMINISTRATORS_CHANGE.text(&names(admins())) + " ";
    tree.put(policy(ADMINISTRATORS_CHANGE.name, &changed));
    assert_eq!(administrators_group(&tree), no);
    // The text of the other one under this name.
    let other = ADMINISTRATORS_ASK.text(&names(admins()));
    tree.put(policy(ADMINISTRATORS_CHANGE.name, &other));
    assert_eq!(administrators_group(&tree), no);
    tree.put((path, vec![1]));
    assert_eq!(administrators_group(&tree), no);
    tree.revoke(Prefix::whole(&path));
    assert_eq!(administrators_group(&tree), no);
}

/// Each way to lose the last administrator is a no.
#[test]
fn the_last_administrator_stays() {
    let tree = realm();
    assert_eq!(administrators(&tree, 9), Ok(vec![person(1)]));
    assert_eq!(keeps(&tree, []), Ok(true));
    assert_eq!(keeps(&tree, [revoke(&person(2))]), Ok(true));

    let no = Ok(false);
    assert_eq!(keeps(&tree, [revoke(&person(1))]), no);
    let path = Key::Principal(person(1)).path();
    assert_eq!(keeps(&tree, [Change::Delete { path }]), no);
    let authority = Prefix::new(&path, 8 * 17).unwrap();
    assert_eq!(keeps(&tree, [Change::Revoke { prefix: authority }]), no);
    assert_eq!(keeps(&tree, [revoke(&admins())]), no);
    let path = Key::Principal(admins()).path();
    assert_eq!(keeps(&tree, [Change::Delete { path }]), no);
    for record in [
        // Suspended, not yet in use, or in a state that nobody knows.
        principal(person(1), Kind::PERSON, State::SUSPENDED, &[admins()]),
        principal(person(1), Kind::PERSON, State::ADMITTED, &[admins()]),
        principal(person(1), Kind::PERSON, State(9), &[admins()]),
        // No longer a person.
        principal(person(1), Kind::SERVICE, State::ACTIVE, &[admins()]),
        principal(person(1), Kind::EXTERNAL, State::ACTIVE, &[admins()]),
        // Taken out of the group, or put into one beside it that is gone, so
        // that the person is denied everything.
        active(person(1), &[]),
        active(person(1), &[group(1)]),
        active(person(1), &[admins(), group(9)]),
        // A record that nobody can read.
        (Key::Principal(person(1)).path(), vec![7; 40]),
    ] {
        assert_eq!(keeps_with(&tree, &[record], &[]), no);
    }
    // The policy for another group: its members are the administrators then,
    // whoever `administrators-ask` names. One that nobody is in is a no.
    for (other, want) in [(1, Ok(true)), (2, no)] {
        let one = [
            shipped(&ADMINISTRATORS_CHANGE, group(other)),
            group_record(group(other), &[]),
        ];
        assert_eq!(keeps_with(&tree, &one, &[]), want);
    }
    // None, or a text of somebody's own.
    let unclear = Err(No::Denied(Denial::Administrators));
    let own = ADMINISTRATORS_CHANGE.text(&names(admins())) + " ";
    let own = [policy(ADMINISTRATORS_CHANGE.name, &own)];
    assert_eq!(keeps_with(&tree, &own, &[]), unclear);
    let path = Key::policy(ADMINISTRATORS_CHANGE.name).path();
    let gone = Change::Revoke {
        prefix: Prefix::whole(&path),
    };
    assert_eq!(keeps(&tree, [gone]), unclear);
    // `administrators-ask` lets nobody write it back.
    assert_eq!(keeps(&tree, [Change::Delete { path }]), unclear);
    let mut never = tree.clone();
    never.records.remove(&path);
    assert_eq!(keeps(&never, []), unclear);
    // One that nobody could read may be put right, and not taken away.
    let mut unread = tree.clone();
    unread.put((path, vec![1]));
    assert_eq!(keeps(&unread, [Change::Delete { path }]), unclear);
    let right = [shipped(&ADMINISTRATORS_CHANGE, admins())];
    assert_eq!(keeps_with(&unread, &right, &[]), Ok(true));
    // The other one may go, since whoever may change policies is left.
    let path = Key::policy(ADMINISTRATORS_ASK.name).path();
    assert_eq!(keeps(&tree, [Change::Delete { path }]), Ok(true));
    // A set that the tree wouldn't take.
    let twice = [revoke(&person(3)), revoke(&person(3))];
    let refused = Err(No::Denied(Denial::Changes));
    assert_eq!(keeps_an_administrator(&tree, &twice), refused);
}

/// Another one who is left is enough, and has to be left by the whole set.
#[test]
fn one_who_is_left_is_enough() {
    let mut tree = realm();
    tree.put(active(person(4), &[admins()]));
    assert_eq!(administrators(&tree, 9), Ok(vec![person(1), person(4)]));
    assert_eq!(administrators(&tree, 1), Ok(vec![person(1)]));
    assert_eq!(keeps(&tree, [revoke(&person(1))]), Ok(true));
    assert_eq!(keeps(&tree, [revoke(&person(4))]), Ok(true));
    // Two in one set.
    let both = [revoke(&person(1)), revoke(&person(4))];
    assert_eq!(keeps(&tree, both), Ok(false));
    let out = [active(person(1), &[])];
    assert_eq!(keeps_with(&tree, &out, &[revoke(&person(4))]), Ok(false));

    // A new one in the same set as the last one leaves.
    let tree = realm();
    let new = [active(person(3), &[admins()])];
    assert_eq!(keeps_with(&tree, &new, &[revoke(&person(1))]), Ok(true));
    // A new group for the administrators, with both policies.
    let new = [
        shipped(&ADMINISTRATORS_ASK, group(1)),
        shipped(&ADMINISTRATORS_CHANGE, group(1)),
    ];
    assert_eq!(keeps_with(&tree, &new, &[revoke(&admins())]), Ok(true));
}

/// Through groups in the administrators' group, as many levels as count.
#[test]
fn an_administrator_may_be_in_a_group_in_the_group() {
    let mut tree = realm();
    tree.put(active(person(1), &[]))
        .put(group_record(group(1), &[admins()]));
    assert_eq!(administrators(&tree, 9), Ok(vec![person(2)]));
    // The link between the groups goes, or the group between them.
    let cut = [group_record(group(1), &[])];
    assert_eq!(keeps_with(&tree, &cut, &[]), Ok(false));
    assert_eq!(keeps(&tree, [revoke(&group(1))]), Ok(false));

    // The administrators at the eighth level, and at the ninth.
    for (between, want) in [(7, true), (8, false)] {
        let mut tree = realm();
        for n in 10..10 + between {
            let above = if n + 1 == 10 + between {
                admins()
            } else {
                group(n + 1)
            };
            tree.put(group_record(group(n), &[above]));
        }
        tree.put(active(person(1), &[group(10)]));
        assert_eq!(keeps(&tree, []), Ok(want), "{between}");
    }
    // A circle around them does no harm.
    let mut tree = realm();
    tree.put(group_record(admins(), &[group(1)]))
        .put(group_record(group(1), &[admins()]));
    assert_eq!(administrators(&tree, 9), Ok(vec![person(1), person(2)]));
}

/// Each person's groups are counted for themselves: many people don't use up
/// the bound of one answer.
#[test]
fn the_last_of_many_is_found() {
    let mut tree = realm();
    tree.put(active(person(1), &[]));
    for n in 0..600 {
        tree.put(group_record(group(100 + n), &[]));
        tree.put(active(person(100 + n), &[group(100 + n)]));
    }
    assert_eq!(administrators(&tree, 9), Ok(vec![]));
    tree.put(active(person(5_000), &[admins()]));
    assert_eq!(administrators(&tree, 9), Ok(vec![person(5_000)]));
}

/// Somebody counts exactly as long as the same person may ask something: the
/// record of the person takes one of the paths that an answer may rest on.
#[test]
fn who_counts_may_ask() {
    let with = |groups: usize| {
        let mut tree = realm();
        // A record names at most 256 groups, so three of them are above more.
        let hubs = [group(10), group(11), group(12)];
        let more: Vec<_> = (0..groups - 4).map(|n| group(100 + n as u64)).collect();
        for g in &more {
            tree.put(group_record(*g, &[]));
        }
        for (n, hub) in hubs.iter().enumerate() {
            let part = more.chunks(200).nth(n).unwrap_or(&[]);
            tree.put(group_record(*hub, part));
        }
        tree.put(active(person(1), &[&[admins()], &hubs[..]].concat()));
        let mut people = People::new(&tree);
        let asks = people.subject(&person(1), "aspis.policy/1/put_policy");
        let asks = asks.map(|p| p.all.len());
        (keeps(&tree, []), asks)
    };
    let most = DEPENDS - 1;
    assert_eq!(with(most), (Ok(true), Ok(most)));
    for groups in [DEPENDS, DEPENDS + 1] {
        assert_eq!(with(groups), (Ok(false), Err(No::Limit)), "{groups}");
    }
}

/// A realm's first set makes its administrators itself.
#[test]
fn the_first_set_brings_its_own() {
    let first: Vec<_> = realm().records.into_iter().collect();
    let changes = set(first.iter().map(put));
    assert_eq!(keeps_an_administrator(&Nothing, &changes), Ok(true));
    let (person, _) = active(person(1), &[]);
    let without: Vec<_> = changes
        .iter()
        .filter(|c| c.place() != Prefix::whole(&person))
        .copied()
        .collect();
    assert_eq!(keeps_an_administrator(&Nothing, &without), Ok(false));
}
