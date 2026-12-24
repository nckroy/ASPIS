// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which grants count: the principal and its groups, generations, expiry with
//! and without a date, chains of three, and each way a chain can be broken.
//! And how many grants an object may have.

mod common;

use std::{cell::Cell, collections::BTreeMap, num::NonZeroU8};

use aspis_object_id::{Class, ObjectId, Random};
use aspis_policy::{
    Denial, No, People, Records,
    grants::{
        Asked, Counting, Counts, Moment, TemplateAt, again, count, counting, is_of_another_type,
    },
    limits,
    principals::Principal,
    records::Each,
    roles::Managed,
};
use aspis_tree::{Hash, Key, Path, Prefix, key::ObjectKey};
use aspis_tree_replica::{Damaged, tree::Held};
use common::*;

const LOOK: &str = "org.example.shelf/1/look";
const READ: &str = "org.example.shelf/1/@read";
const SHAKE: &str = "org.example.shelf/1/shake";
/// What covers `look`.
const NAMES: [&str; 2] = [LOOK, READ];

const NOW: Moment = Moment {
    seconds: 1_000,
    nanos: 500,
};

/// A tree with one object, a person in a group in a group, and somebody else.
struct Shop {
    tree: Flat,
    read: Hash,
}

const OBJECT: u64 = 1;

impl Shop {
    fn new() -> Self {
        let mut tree = Flat::default();
        tree.put(head(object(OBJECT), 2))
            .put(active(person(1), &[group(1)]))
            .put(active(person(2), &[]))
            .put(group_record(group(1), &[group(2)]))
            .put(group_record(group(2), &[]))
            .put(group_record(group(3), &[]));
        let mut shop = Self {
            tree,
            read: Hash::from_octets([0; 32]),
        };
        shop.read = shop.template("read", &[READ], None);
        shop
    }

    fn template(&mut self, name: &str, actions: &[&str], narrows: Option<Hash>) -> Hash {
        let (path, record, hash) = template(name, actions, narrows);
        self.tree.put((path, record));
        hash
    }

    /// A first grant for person 1 that nobody may pass on.
    fn grant(&self, first: u32) -> GrantAt {
        GrantAt {
            object: object(OBJECT),
            at: At(2, first, 0, 0),
            grantee: person(1),
            template: self.read,
            passes: 0,
            expires: None,
        }
    }

    fn put(&mut self, grant: &GrantAt) -> &mut Self {
        self.tree.put(grant.record());
        self
    }

    fn who(&self) -> Principal {
        let mut people = People::new(&self.tree);
        people.subject(&person(1), LOOK).unwrap().clone()
    }

    fn ask(
        &self,
        now: Option<Moment>,
        narrows: impl FnMut(&TemplateAt<'_>, &TemplateAt<'_>) -> Result<bool, No>,
    ) -> Result<Vec<Counting<'_>>, No> {
        self.ask_about(&object(OBJECT), now, narrows)
    }

    fn ask_about(
        &self,
        object: &ObjectId,
        now: Option<Moment>,
        mut narrows: impl FnMut(&TemplateAt<'_>, &TemplateAt<'_>) -> Result<bool, No>,
    ) -> Result<Vec<Counting<'_>>, No> {
        let who = self.who();
        let asked = Asked {
            object,
            who: &who,
            names: &NAMES,
            now,
        };
        let found = counting(&self.tree, &asked, &mut narrows)?;
        self.read_again(&asked, &found);
        Ok(found)
    }

    /// Every grant of the tree by itself: the same as among all of them, where
    /// each template narrows the one above.
    fn read_again(&self, asked: &Asked<'_>, found: &[Counting<'_>]) {
        let said = |c: &Counting<'_>| (c.path, format!("{c:?}"));
        let all = counting(&self.tree, asked, &mut |_, _| Ok(true)).unwrap();
        let all: BTreeMap<_, _> = all.iter().map(said).collect();
        for path in self.tree.records.keys() {
            let one = again(&self.tree, asked, path).unwrap();
            assert_eq!(one.as_ref().map(said).as_ref().map(|s| &s.1), all.get(path));
        }
        assert!(found.iter().map(said).all(|(p, s)| all.get(&p) == Some(&s)));
    }

    /// The levels of the grants that count, where nothing narrows anything.
    #[track_caller]
    fn counts(&self) -> Vec<(u32, u16, u16)> {
        let found = self
            .ask(Some(NOW), |_, _| panic!("nothing narrows here"))
            .unwrap();
        found
            .iter()
            .map(|c| (c.levels.first(), c.levels.second(), c.levels.third()))
            .collect()
    }
}

#[test]
fn a_grant_is_for_a_principal_or_its_groups() {
    let mut shop = Shop::new();
    for (first, grantee) in [
        (1, person(1)),
        (2, person(2)),
        (3, group(1)),
        (4, group(2)),
        (5, group(3)),
    ] {
        let grant = GrantAt {
            grantee,
            ..shop.grant(first)
        };
        shop.put(&grant);
    }
    assert_eq!(shop.counts(), [(1, 0, 0), (3, 0, 0), (4, 0, 0)]);
    // Taken out of the group, the person keeps the first alone.
    shop.tree.put(active(person(1), &[]));
    assert_eq!(shop.counts(), [(1, 0, 0)]);
}

/// A template names the method, or a group that the method is in.
#[test]
fn a_template_names_the_action() {
    let mut shop = Shop::new();
    let templates = [
        shop.template("look", &[SHAKE, LOOK], None),
        shop.template("shake", &[SHAKE], None),
        shop.template("nothing", &[], None),
        shop.template("everything", &["org.example.shelf/1/*"], None),
        shop.read,
    ];
    for (n, template) in templates.into_iter().enumerate() {
        let grant = GrantAt {
            template,
            ..shop.grant(1 + n as u32)
        };
        shop.put(&grant);
    }
    assert_eq!(shop.counts(), [(1, 0, 0), (5, 0, 0)]);
    let found = shop.ask(Some(NOW), |_, _| Ok(true)).unwrap();
    assert_eq!(found[0].template.hash, templates[0]);
    assert_eq!(found[0].template.path, Key::template(&templates[0]).path());
    assert_eq!(&*found[0].template.record.name, "look");
}

/// A template that is missing, was revoked, or isn't the one that the grant
/// names, by the one octet of its hash that a key doesn't hold.
#[test]
fn a_grant_without_its_template_gives_nothing() {
    let mut shop = Shop::new();
    let grant = shop.grant(1);
    shop.put(&grant);
    let mut last = shop.read.octets();
    last[31] ^= 1;
    for template in [Hash::from_octets(last), Hash::from_octets([7; 32])] {
        let other = GrantAt {
            template,
            ..shop.grant(2)
        };
        shop.put(&other);
        assert_eq!(shop.counts(), [(1, 0, 0)]);
    }
    let path = Key::template(&shop.read).path();
    let kept = shop.tree.clone();
    shop.tree.records.remove(&path);
    assert_eq!(shop.counts(), []);
    shop.tree = kept;
    shop.tree.revoke(Prefix::whole(&path));
    assert_eq!(shop.counts(), []);
}

/// Only the generation that the head names counts, and only with a head that
/// is there and about this object.
#[test]
fn only_the_current_generation_counts() {
    let mut shop = Shop::new();
    for generation in 1..=3 {
        let grant = GrantAt {
            at: At(generation, u32::from(generation), 0, 0),
            ..shop.grant(1)
        };
        shop.put(&grant);
    }
    assert_eq!(shop.counts(), [(2, 0, 0)]);
    shop.tree.put(head(object(OBJECT), 3));
    assert_eq!(shop.counts(), [(3, 0, 0)]);
    // A generation that was revoked, and one with nothing in it.
    let branch = Prefix::new(&At(3, 1, 0, 0).path(&object(OBJECT)), 8 * 26).unwrap();
    shop.tree.revoke(branch);
    assert_eq!(shop.counts(), []);
    shop.tree.put(head(object(OBJECT), 4));
    assert_eq!(shop.counts(), []);
    // Without a head nobody knows the generation.
    let head_path = Key::Head(ObjectKey::of(&object(OBJECT))).path();
    shop.tree.records.remove(&head_path);
    assert_eq!(shop.counts(), []);
    shop.tree.put((head_path, vec![1, 2, 3]));
    assert_eq!(shop.counts(), []);
    // Revoked for good.
    shop.tree.revoke(Prefix::new(&head_path, 8 * 25).unwrap());
    assert_eq!(shop.counts(), []);
}

/// Two IDs that share their first 24 octets have the same keys, so the whole
/// ID is compared.
#[test]
fn another_object_with_the_same_key_gets_nothing() {
    let mut shop = Shop::new();
    let one = object(OBJECT);
    let twin = ObjectId::from_parts(
        one.authority(),
        one.sequence(),
        1,
        one.class(),
        Random::from_octets([9; 5]),
    );
    assert_eq!(ObjectKey::of(&one), ObjectKey::of(&twin));
    let grant = shop.grant(1);
    shop.put(&grant);
    assert_eq!(shop.ask(None, |_, _| Ok(true)).unwrap().len(), 1);
    let about = |shop: &Shop, id| shop.ask_about(id, None, |_, _| Ok(true)).unwrap().len();
    assert_eq!(about(&shop, &twin), 0);
    // A grant for the twin beneath the head of the first is nobody's.
    let grant = GrantAt {
        object: twin,
        ..shop.grant(2)
    };
    shop.put(&grant);
    assert_eq!((about(&shop, &one), about(&shop, &twin)), (1, 0));
}

/// The type in a question is its asker's word, and the head of an object's
/// grants has the true one.
#[test]
fn an_object_of_another_type() {
    let shop = Shop::new();
    let one = object(OBJECT);
    let of = |id| Managed { name: "a", id };
    let is_other = |id, of| is_of_another_type(&shop.tree, &id, &of).unwrap();
    assert!(!is_other(one, of(Some(some_type()))));
    assert!(is_other(one, of(Some(id(0x40_0001, Class::TYPE)))));
    // A type without an ID has no object with a head.
    assert!(is_other(one, of(None)));
    // Nothing is known of an object without one, or of one whose key is that of
    // another object's head.
    let twin = Random::from_octets([9; 5]);
    let twin = ObjectId::from_parts(one.authority(), one.sequence(), 1, one.class(), twin);
    for unknown in [object(2), twin] {
        assert!(!is_other(unknown, of(Some(id(0x40_0001, Class::TYPE)))));
        assert!(!is_other(unknown, of(None)));
    }
}

/// A grant has expired when the latest that it can be now reaches its end.
/// Without a date, one that has an end gives nothing.
#[test]
fn a_grant_ends_on_time() {
    let mut shop = Shop::new();
    let ends = [
        None,
        Some((NOW.seconds, NOW.nanos + 1)),
        Some((NOW.seconds, NOW.nanos)),
        Some((NOW.seconds, NOW.nanos - 1)),
        Some((NOW.seconds + 1, 0)),
        Some((NOW.seconds - 1, 999_999_999)),
        Some((i64::MIN, 0)),
        Some((i64::MAX, 0)),
    ];
    for (n, expires) in ends.into_iter().enumerate() {
        let grant = GrantAt {
            expires,
            ..shop.grant(1 + n as u32)
        };
        shop.put(&grant);
    }
    assert_eq!(shop.counts(), [(1, 0, 0), (2, 0, 0), (5, 0, 0), (8, 0, 0)]);
    let undated = shop.ask(None, |_, _| Ok(true)).unwrap();
    assert_eq!(undated.len(), 1);
    assert_eq!((undated[0].levels.first(), undated[0].ends), (1, None));
}

/// A chain of three, where person 1 holds the last.
fn chain(shop: &Shop) -> [GrantAt; 3] {
    let link = |at, grantee, passes, end| GrantAt {
        at,
        grantee,
        passes,
        expires: Some((end, 0)),
        ..shop.grant(1)
    };
    [
        link(At(2, 1, 0, 0), person(50), 2, 5_000),
        link(At(2, 1, 7, 0), person(51), 1, 3_000),
        link(At(2, 1, 7, 9), person(1), 0, 4_000),
    ]
}

#[test]
fn a_chain_of_three_counts() {
    let mut shop = Shop::new();
    let chain = chain(&shop);
    chain.iter().for_each(|grant| {
        shop.put(grant);
    });
    let found = shop.ask(Some(NOW), |_, _| panic!("one template")).unwrap();
    assert_eq!(found.len(), 1);
    let found = &found[0];
    let template = Key::template(&shop.read).path();
    let path = |n: usize| chain[n].at.path(&object(OBJECT));
    assert_eq!(found.path, path(2));
    assert_eq!(found.above, [path(1), template, path(0), template]);
    let rests: Vec<&Path> = found.rests_on().collect();
    assert_eq!(rests.len(), 5);
    assert_eq!(rests[0], &template);
    // The one in the middle ends first.
    assert_eq!(
        found.ends,
        Some(Moment {
            seconds: 3_000,
            nanos: 0
        })
    );
    // The issuer and the holders above aren't even in the tree (the project
    // owner's answer Q15).
    assert!(shop.tree.records.keys().all(|path| {
        [50, 51, 999]
            .iter()
            .all(|n| *path != Key::Principal(person(*n)).path())
    }));
}

/// Each fault in one of the grants above, and nothing else changed.
#[test]
fn a_broken_chain_gives_nothing() {
    let whole = |shop: &mut Shop| {
        for grant in chain(shop) {
            shop.put(&grant);
        }
    };
    type Break = fn(&mut Shop, usize);
    let breaks: [(&str, Break); 8] = [
        ("missing", |shop, n| {
            let path = chain(shop)[n].at.path(&object(OBJECT));
            shop.tree.records.remove(&path);
        }),
        ("unreadable", |shop, n| {
            let path = chain(shop)[n].at.path(&object(OBJECT));
            shop.tree.put((path, vec![0; 9]));
        }),
        ("revoked", |shop, n| {
            let branch = chain(shop)[n].at.branch(&object(OBJECT));
            shop.tree.revoke(branch);
        }),
        ("expired", |shop, n| {
            let mut grant = chain(shop)[n];
            grant.expires = Some((NOW.seconds, NOW.nanos));
            shop.put(&grant);
        }),
        ("not to be passed on so often", |shop, n| {
            let mut grant = chain(shop)[n];
            grant.passes -= 1;
            shop.put(&grant);
        }),
        ("for another action", |shop, n| {
            let mut grant = chain(shop)[n];
            grant.template = shop.template("shake", &[SHAKE], None);
            shop.put(&grant);
        }),
        ("with another template", |shop, n| {
            let mut grant = chain(shop)[n];
            grant.template = shop.template("look too", &[LOOK], None);
            shop.put(&grant);
        }),
        ("another object's", |shop, n| {
            let mut grant = chain(shop)[n];
            let one = grant.object;
            let random = Random::from_octets([9; 5]);
            grant.object =
                ObjectId::from_parts(one.authority(), one.sequence(), 1, one.class(), random);
            shop.put(&grant);
        }),
    ];
    for (what, fault) in breaks {
        for n in 0..2 {
            let mut shop = Shop::new();
            whole(&mut shop);
            assert_eq!(shop.counts().len(), 1);
            fault(&mut shop, n);
            let found = shop.ask(Some(NOW), |_, _| Ok(true)).unwrap();
            assert_eq!(found.len(), 0, "{what}, grant {n}");
        }
    }
    // Without a date, one end anywhere is enough.
    let mut shop = Shop::new();
    for (n, mut grant) in chain(&shop).into_iter().enumerate() {
        grant.expires = (n == 0).then_some((5_000, 0));
        shop.put(&grant);
    }
    assert_eq!(shop.counts().len(), 1);
    assert_eq!(shop.ask(None, |_, _| Ok(true)).unwrap().len(), 0);
}

/// A lower template that isn't the upper one has to say that it narrows it,
/// and the comparison of the texts has to agree. It is asked with the lower
/// one first.
#[test]
fn a_narrower_template_is_compared() {
    let mut shop = Shop::new();
    let wide = shop.read;
    let narrow = shop.template("narrow", &[LOOK], Some(wide));
    let narrower = shop.template("narrower", &[LOOK], Some(narrow));
    let skips = shop.template("skips one", &[LOOK], Some(wide));
    let [mut first, mut second, mut third] = chain(&shop);
    (first.template, second.template, third.template) = (wide, narrow, narrower);
    shop.put(&first).put(&second).put(&third);

    let mut pairs = Vec::new();
    let found = shop.ask(Some(NOW), |lower, upper| {
        pairs.push((lower.hash, upper.hash));
        Ok(true)
    });
    let found = found.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].template.hash, narrower);
    assert_eq!(pairs, [(narrower, narrow), (narrow, wide)]);
    // Either comparison that fails is enough.
    for no in [wide, narrow] {
        let found = shop.ask(Some(NOW), |_, upper| Ok(upper.hash != no));
        assert_eq!(found.unwrap().len(), 0);
    }
    // A comparison that can't go on ends the question.
    let ended = shop.ask(Some(NOW), |_, _| Err(No::Limit)).map(|f| f.len());
    assert_eq!(ended, Err(No::Limit));
    // One that names the first grant's template, and not the one just above.
    third.template = skips;
    shop.put(&third);
    assert_eq!(shop.ask(Some(NOW), |_, _| Ok(true)).unwrap().len(), 0);
    // The reverse: a wider one beneath a narrower one.
    third.template = narrow;
    second.template = narrower;
    first.template = narrower;
    shop.put(&first).put(&second).put(&third);
    assert_eq!(shop.ask(Some(NOW), |_, _| Ok(true)).unwrap().len(), 0);
}

fn counted(tree: &Flat, generation: u8) -> Result<Counts, No> {
    count(tree, &object(OBJECT), NonZeroU8::new(generation).unwrap())
}

/// The marker of a revoked grant counts as one, whatever was beneath it.
#[test]
fn markers_are_counted() {
    let mut shop = Shop::new();
    let place = |shop: &mut Shop, at: At| {
        let grant = GrantAt {
            at,
            ..shop.grant(1)
        };
        shop.put(&grant);
    };
    for at in [
        At(2, 1, 0, 0),
        At(2, 1, 1, 0),
        At(2, 1, 1, 1),
        At(2, 1, 1, 2),
        At(2, 1, 2, 0),
        At(2, 2, 0, 0),
        At(2, 2, 1, 0),
        // Another generation's.
        At(1, 1, 0, 0),
        At(3, 1, 0, 0),
    ] {
        place(&mut shop, at);
    }
    let of = |all, passed_on, beneath_one| {
        Ok(Counts {
            all,
            passed_on,
            beneath_one,
        })
    };
    assert_eq!(counted(&shop.tree, 2), of(7, 5, 4));
    assert_eq!(counted(&shop.tree, 1), of(1, 0, 0));
    assert_eq!(counted(&shop.tree, 4), of(0, 0, 0));
    let mut revoke = |at: At| {
        shop.tree.revoke(at.branch(&object(OBJECT)));
        counted(&shop.tree, 2)
    };
    // A third level, a second with what is beneath it, and a first.
    assert_eq!(revoke(At(2, 1, 1, 1)), of(7, 5, 4));
    assert_eq!(revoke(At(2, 1, 1, 0)), of(5, 3, 2));
    assert_eq!(revoke(At(2, 1, 0, 0)), of(3, 1, 1));
    // The whole generation leaves one.
    let whole = Prefix::new(&At(2, 1, 0, 0).path(&object(OBJECT)), 8 * 26).unwrap();
    shop.tree.revoke(whole);
    assert_eq!(counted(&shop.tree, 2), of(1, 0, 0));
}

/// Each of the three numbers at its limit and one past it. Past the first,
/// nothing is read any more, and no decision is made either.
#[test]
fn an_object_has_room_for_so_many() {
    let limits = (
        limits::OBJECT_GRANTS,
        limits::PASSED_ON,
        limits::BENEATH_ONE,
    );
    assert_eq!(limits, (1_024, 768, 64));
    let mut shop = Shop::new();
    let grant = shop.grant(1);
    let put = |shop: &mut Shop, at: At, is_marker: bool| {
        if is_marker {
            shop.tree.revoke(at.branch(&object(OBJECT)));
        } else {
            shop.put(&GrantAt { at, ..grant });
        }
    };
    // 12 first grants with 64 beneath each, and 244 more: 1,024. Every fifth
    // is a marker, but for the 12.
    for first in 1..=256 {
        put(&mut shop, At(2, first, 0, 0), first > 12 && first % 5 == 0);
    }
    for first in 1..=12 {
        for second in 1..=64 {
            put(&mut shop, At(2, first, second, 0), second % 5 == 0);
        }
    }
    let full = counted(&shop.tree, 2).unwrap();
    assert_eq!((full.all, full.passed_on, full.beneath_one), limits);
    assert!(full.are_within_limits());
    // A full object is still decided on.
    let kept = shop.tree.clone();
    let who = shop.ask(Some(NOW), |_, _| Ok(true)).unwrap().len();
    // 12, and 244 of which 49 are markers. Passed-on grants give nothing
    // here, since nobody might pass the first ones on.
    assert_eq!(who, 12 + 244 - 49);

    // One more, a grant or a marker, is one past the first limit.
    for is_marker in [false, true] {
        shop.tree = kept.clone();
        put(&mut shop, At(2, 257, 0, 0), is_marker);
        assert_eq!(counted(&shop.tree, 2), Err(No::Limit));
        assert_eq!(
            shop.ask(Some(NOW), |_, _| Ok(true)).map(|f| f.len()),
            Err(No::Limit)
        );
        // Another generation is another count.
        assert_eq!(counted(&shop.tree, 3).unwrap().all, 0);
        shop.tree.put(head(object(OBJECT), 3));
        assert!(shop.ask(Some(NOW), |_, _| Ok(true)).unwrap().is_empty());
    }
    // One past the second, with room for it in the first.
    shop.tree = kept.clone();
    shop.tree
        .records
        .remove(&At(2, 256, 0, 0).path(&object(OBJECT)));
    put(&mut shop, At(2, 13, 1, 0), false);
    let past = counted(&shop.tree, 2).unwrap();
    assert_eq!(
        (past.all, past.passed_on, past.beneath_one),
        (1_024, 769, 64)
    );
    assert!(!past.are_within_limits());
    // One past the third, on an object with nothing else.
    shop.tree = Flat::default();
    put(&mut shop, At(2, 1, 0, 0), false);
    for n in 1..=65 {
        // Two ways down count alike.
        let at = if n <= 32 {
            At(2, 1, n, 0)
        } else {
            At(2, 1, 1, n)
        };
        put(&mut shop, at, false);
        let counts = counted(&shop.tree, 2).unwrap();
        assert_eq!(counts.beneath_one, usize::from(n));
        assert_eq!(counts.are_within_limits(), n <= 64);
    }
    assert_eq!(No::from(Denial::Parent), No::Denied(Denial::Parent));
}

/// Counts what a walk hands out.
struct Watched<'a>(&'a Flat, Cell<usize>);

impl Records for Watched<'_> {
    fn get(&self, path: &Path) -> Result<Held<'_>, Damaged> {
        self.0.get(path)
    }

    fn walk<'a>(
        &'a self,
        under: Prefix,
        after: Option<Path>,
        each: Each<'_, 'a>,
    ) -> Result<(), Damaged> {
        self.0.walk(under, after, &mut |place| {
            self.1.set(self.1.get() + 1);
            each(place)
        })
    }
}

/// However many grants an object has, one past the bound is the last that is
/// read.
#[test]
fn a_walk_ends_one_past_the_bound() {
    let mut shop = Shop::new();
    for first in 1..=2_000 {
        let grant = shop.grant(first);
        shop.put(&grant);
    }
    let who = shop.who();
    let watched = Watched(&shop.tree, Cell::new(0));
    let counts = count(&watched, &object(OBJECT), NonZeroU8::new(2).unwrap());
    assert_eq!((counts, watched.1.take()), (Err(No::Limit), 1_025));
    let asked = Asked {
        object: &object(OBJECT),
        who: &who,
        names: &NAMES,
        now: None,
    };
    let found = counting(&watched, &asked, &mut |_, _| Ok(true)).map(|f| f.len());
    assert_eq!((found, watched.1.take()), (Err(No::Limit), 1_025));
}
