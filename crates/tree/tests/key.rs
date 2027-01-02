// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Keys, and what may be marked (ADR 0084, rules 4 and 5). The golden
//! vectors fix the layouts; these tests cover the limits and refusals.

mod common;

use std::num::{NonZeroU8, NonZeroU32};

use aspis_object_id::{Class, ObjectId, Uuid, well_known};
use aspis_tree::{
    Hash, Key, Path, Prefix, hash,
    key::{IssuerPart, Levels, ObjectKey, TokenSlot, Unit, expiry_week},
};
use common::{Rng, id};

fn generation(n: u8) -> NonZeroU8 {
    NonZeroU8::new(n).unwrap()
}

fn week(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap()
}

fn token_key(slot: u8) -> Key {
    Key::TokenKey(TokenSlot::new(slot).unwrap())
}

fn node() -> Uuid {
    id(0x87, 0xf000, Class::NODE).authority()
}

fn object() -> ObjectKey {
    ObjectKey::of(&id(0x34, 0x1_0001, Class::FILE))
}

fn grant(levels: (u32, u16, u16)) -> Key {
    Key::Grant {
        object: object(),
        generation: generation(2),
        levels: Levels::new(levels.0, levels.1, levels.2).unwrap(),
    }
}

fn certificate() -> Key {
    Key::Certificate {
        issuer: IssuerPart::of(&id(9, 0x1_0002, Class::GENERAL)),
        week: week(2972),
        serial: [0x4f; 16],
    }
}

/// One key of each kind, and a grant at each level.
fn every_kind() -> Vec<Key> {
    vec![
        Key::Realm,
        token_key(1),
        token_key(4),
        Key::RealmSettings,
        Key::NodeSettings(node()),
        Key::Head(object()),
        grant((1, 0, 0)),
        grant((1, 2, 0)),
        grant((1, 2, 3)),
        Key::Principal(id(1, 0x1_0010, Class::PRINCIPAL)),
        Key::Principal(id(1, 0x1_0020, Class::GROUP)),
        Key::template(&hash::record(b"a template")),
        Key::policy("no-guests"),
        Key::schema(&well_known::rpc(), 1),
        Key::IssuerHead(IssuerPart::of(&id(9, 0x1_0002, Class::GENERAL))),
        certificate(),
    ]
}

/// `path` with one octet set.
fn with(path: &Path, at: usize, octet: u8) -> Path {
    let mut raw = path.octets();
    raw[at] = octet;
    Path::from_octets(raw).unwrap()
}

#[test]
fn keys_round_trip() {
    let mut keys = every_kind();
    let mut rng = Rng(0x6b65_7973);
    for _ in 0..2_000 {
        let object = ObjectKey {
            authority: Uuid::from_octets(rng.octets()),
            sequence: rng.next(),
        };
        let levels = Levels::new(
            1 + rng.below(Levels::MAX_FIRST.into()) as u32,
            1 + rng.below(0xffff) as u16,
            rng.next() as u16,
        );
        keys.extend([
            Key::Head(object),
            Key::Grant {
                object,
                generation: generation(1 + rng.below(255) as u8),
                levels: levels.unwrap(),
            },
            Key::Principal(ObjectId::from_octets(rng.octets())),
            Key::NodeSettings(Uuid::from_octets(rng.octets())),
            Key::Template(rng.octets()),
            Key::Policy(rng.octets()),
            Key::Schema(rng.octets()),
            Key::IssuerHead(IssuerPart(rng.octets())),
            Key::Certificate {
                issuer: IssuerPart(rng.octets()),
                week: week(1 + rng.below(u32::MAX.into()) as u32),
                serial: rng.octets(),
            },
        ]);
    }
    for key in keys {
        assert_eq!(Key::parse(&key.path()), Some(key));
    }
}

/// Every path is a key that writes the same path again, or is refused.
/// Most octets are 0, so that near misses are common.
#[test]
fn parsing_is_exact() {
    let mut rng = Rng(0x6578_6163);
    let (mut parsed, mut refused) = (0, 0);
    for _ in 0..200_000 {
        let mut path = if rng.below(2) == 0 {
            let kinds = every_kind();
            kinds[rng.below(kinds.len() as u64) as usize].path()
        } else {
            Path::new(rng.below(7) as u8, [0; 32]).unwrap()
        };
        for _ in 0..rng.below(4) {
            let octet = [0, 1, 2, 3, 4, 5, 0xff][rng.below(7) as usize];
            path = with(&path, 1 + rng.below(32) as usize, octet);
        }
        match Key::parse(&path) {
            Some(key) => {
                assert_eq!(key.path(), path);
                parsed += 1;
            }
            None => refused += 1,
        }
    }
    assert!(parsed > 50_000 && refused > 20_000, "{parsed}, {refused}");
}

#[test]
fn what_is_refused() {
    let refused = |path: Path| assert_eq!(Key::parse(&path), None, "{path:?}");
    // The realm: another first octet, and any octet after it.
    refused(Path::new(0, [0; 32]).unwrap());
    refused(with(&Key::Realm.path(), 1, 2));
    for at in 2..33 {
        refused(with(&Key::Realm.path(), at, 1));
    }
    // A key for tokens is in one of four slots, with zeros after it.
    for slot in (0..=u8::MAX).filter(|s| !(1..=4).contains(s)) {
        refused(with(&token_key(1).path(), 2, slot));
    }
    for at in 3..33 {
        refused(with(&token_key(1).path(), at, 1));
    }
    // Settings have zeros after the octet that says which they are, and a
    // node's after its authority.
    refused(with(&token_key(1).path(), 1, 3));
    for at in 2..33 {
        refused(with(&Key::RealmSettings.path(), at, 1));
    }
    for at in 18..33 {
        refused(with(&Key::NodeSettings(node()).path(), at, 1));
    }
    for kind in (0..=u8::MAX).filter(|k| !(1..=4).contains(k)) {
        refused(with(&Key::Realm.path(), 1, kind));
        refused(with(&Key::NodeSettings(node()).path(), 1, kind));
    }
    // An object's head has zeros after its generation, 0.
    for at in 26..33 {
        refused(with(&Key::Head(object()).path(), at, 1));
    }
    // A grant's first level isn't 0, and none follows a 0.
    let bare = with(&Key::Head(object()).path(), 25, 1);
    refused(bare);
    for at in 29..33 {
        refused(with(&bare, at, 1));
    }
    let first = grant((1, 0, 0)).path();
    refused(with(&first, 31, 1));
    refused(with(&first, 32, 1));
    // Tree 3's kinds are 1 to 3.
    for kind in (0..=u8::MAX).filter(|k| !(1..=3).contains(k)) {
        refused(with(&Key::policy("x").path(), 1, kind));
    }
    // Week 0 is an issuer's head, with no serial number.
    let head = Key::IssuerHead(IssuerPart([5; 12])).path();
    for at in 17..33 {
        refused(with(&head, at, 1));
    }
    // The catalog's keys are C51's, and the other trees have none.
    for tree in 5..=15 {
        for key in every_kind() {
            refused(with(&key.path(), 0, tree));
        }
    }
}

#[test]
fn levels() {
    for (levels, depth) in [
        ((1, 0, 0), 1),
        ((Levels::MAX_FIRST, 0, 0), 1),
        ((1, 1, 0), 2),
        ((1, 0xffff, 0xffff), 3),
    ] {
        let l = Levels::new(levels.0, levels.1, levels.2).unwrap();
        assert_eq!((l.first(), l.second(), l.third()), levels);
        assert_eq!(l.depth(), depth);
    }
    for (a, b, c) in [(0, 0, 0), (0, 1, 0), (0, 1, 1), (1, 0, 1), (1 << 24, 0, 0)] {
        assert_eq!(Levels::new(a, b, c), None, "{a} {b} {c}");
    }
}

#[test]
fn slots_for_token_keys() {
    let numbers: Vec<_> = TokenSlot::all().map(TokenSlot::get).collect();
    assert_eq!(numbers, [1, 2, 3, 4]);
    for number in 0..=u8::MAX {
        let slot = TokenSlot::new(number);
        assert_eq!(
            slot.map(TokenSlot::get),
            numbers.contains(&number).then_some(number)
        );
    }
    let mut path = [0; 33];
    (path[1], path[2]) = (2, 3);
    assert_eq!(token_key(3).path().octets(), path);
}

#[test]
fn a_certificates_week() {
    const WEEK: i64 = 604_800;
    assert_eq!(expiry_week(WEEK), Some(week(1)));
    assert_eq!(expiry_week(2 * WEEK - 1), Some(week(1)));
    assert_eq!(expiry_week(2 * WEEK), Some(week(2)));
    assert_eq!(expiry_week(1_797_897_600), Some(week(2972)));
    let last = WEEK * i64::from(u32::MAX);
    assert_eq!(expiry_week(last + WEEK - 1), Some(week(u32::MAX)));
    for never in [0, WEEK - 1, -1, -WEEK, i64::MIN, last + WEEK, i64::MAX] {
        assert_eq!(expiry_week(never), None, "{never}");
    }
}

/// Two IDs that share 24 octets share a key, which is why the head holds
/// the whole ID. Principals' keys are whole IDs, and can't.
#[test]
fn what_a_key_leaves_out() {
    let a = id(1, 0x1_0000, Class::FILE);
    let b = ObjectId::from_parts(a.authority(), a.sequence(), 1, Class::GENERAL, a.random());
    assert_ne!(a, b);
    assert_eq!(ObjectKey::of(&a), ObjectKey::of(&b));
    assert_ne!(Key::Principal(a).path(), Key::Principal(b).path());
}

#[test]
fn derived_keys_differ() {
    let interface = well_known::rpc();
    let keys = [
        Key::template(&Hash::from_octets([1; 32])),
        Key::policy(""),
        Key::policy("a"),
        Key::policy("A"),
        Key::schema(&interface, 1),
        Key::schema(&interface, 256),
        Key::schema(&well_known::catalog(), 1),
    ];
    for (i, a) in keys.iter().enumerate() {
        for b in &keys[i + 1..] {
            assert_ne!(a.path(), b.path());
        }
    }
}

/// What rule 5's table allows, for each kind of path, by length in octets.
fn markable(key: &Key) -> &'static [u16] {
    match key {
        Key::Realm => &[33],
        // A slot is used again, which a marker would end.
        Key::TokenKey(_) => &[],
        // So are settings, whose start values hold when there are none.
        Key::RealmSettings | Key::NodeSettings(_) => &[],
        Key::Head(_) => &[17, 25],
        Key::Grant { levels, .. } => match levels.depth() {
            1 => &[17, 25, 26, 29],
            2 => &[17, 25, 26, 29, 31],
            _ => &[17, 25, 26, 29, 31, 33],
        },
        Key::Principal(_) => &[17, 33],
        Key::Template(_) | Key::Policy(_) | Key::Schema(_) => &[33],
        Key::IssuerHead(_) => &[13],
        Key::Certificate { .. } => &[13, 17, 33],
    }
}

#[test]
fn units_are_the_records_table() {
    for key in every_kind() {
        let path = key.path();
        for bits in 0..=264 {
            let unit = Unit::parse(&Prefix::new(&path, bits).unwrap());
            let expect = bits % 8 == 0 && markable(&key).contains(&(bits / 8));
            assert_eq!(unit.is_some(), expect, "{key:?}, {bits} bits: {unit:?}");
        }
    }
}

#[test]
fn units_say_what_they_revoke() {
    let unit = |key: Key, octets: u16| Unit::parse(&Prefix::new(&key.path(), 8 * octets).unwrap());
    let (o, g) = (object(), generation(2));
    let deep = grant((1, 2, 3));
    let levels = |a, b, c| Levels::new(a, b, c).unwrap();
    assert_eq!(unit(deep, 17), Some(Unit::Objects(o.authority)));
    assert_eq!(unit(deep, 25), Some(Unit::Object(o)));
    assert_eq!(unit(deep, 26), Some(Unit::Generation(o, g)));
    assert_eq!(unit(deep, 29), Some(Unit::Grant(o, g, levels(1, 0, 0))));
    assert_eq!(unit(deep, 31), Some(Unit::Grant(o, g, levels(1, 2, 0))));
    assert_eq!(unit(deep, 33), Some(Unit::Grant(o, g, levels(1, 2, 3))));
    let person = id(1, 0x1_0010, Class::PRINCIPAL);
    let key = Key::Principal(person);
    assert_eq!(unit(key, 17), Some(Unit::Principals(person.authority())));
    assert_eq!(unit(key, 33), Some(Unit::Record(key)));
    let Key::Certificate { issuer, week, .. } = certificate() else {
        panic!()
    };
    assert_eq!(unit(certificate(), 13), Some(Unit::Issuer(issuer)));
    assert_eq!(unit(certificate(), 17), Some(Unit::Week(issuer, week)));
    assert_eq!(unit(certificate(), 33), Some(Unit::Record(certificate())));
    assert_eq!(unit(Key::Realm, 33), Some(Unit::Record(Key::Realm)));
}

/// The reserved authority's IDs name lasting roles, so neither it nor one
/// of its objects is ever marked, nor an object's last generation, after
/// which it could have no more grants. Their other grants are marked by
/// generation, and the last generation's one at a time.
#[test]
fn the_reserved_authority_is_never_marked() {
    let object = ObjectKey::of(&well_known::catalog());
    let key = Key::Grant {
        object,
        generation: generation(1),
        levels: Levels::new(1, 0, 0).unwrap(),
    };
    let unit = |path: Path, octets: u16| Unit::parse(&Prefix::new(&path, 8 * octets).unwrap());
    assert_eq!(unit(key.path(), 17), None);
    assert_eq!(unit(key.path(), 25), None);
    let one = generation(1);
    assert_eq!(unit(key.path(), 26), Some(Unit::Generation(object, one)));
    assert!(unit(key.path(), 29).is_some());
    let of = |object, last| Key::Grant {
        object,
        generation: generation(last),
        levels: Levels::new(1, 2, 3).unwrap(),
    };
    let one = generation(254);
    let marked = unit(of(object, 254).path(), 26);
    assert_eq!(marked, Some(Unit::Generation(object, one)));
    assert_eq!(unit(of(object, 255).path(), 26), None);
    for octets in [29, 31, 33] {
        assert!(unit(of(object, 255).path(), octets).is_some(), "{octets}");
    }
    // Another object's last generation ends it, and it gets a new ID.
    let other = self::object();
    let last = Unit::Generation(other, generation(255));
    assert_eq!(unit(of(other, 255).path(), 26), Some(last));
    let principal = Key::Principal(well_known::catalog()).path();
    assert_eq!(unit(principal, 17), None);
}

/// Every other tree and length, whatever the key holds.
#[test]
fn nothing_else_may_be_marked() {
    let mut rng = Rng(0x756e_6974);
    for _ in 0..2_000 {
        let path = rng.path();
        for bits in 0..=264u16 {
            let allowed = matches!(
                (path.tree(), bits / 8),
                (0 | 2 | 3 | 4, 33) | (1, 17 | 25 | 26 | 29 | 31 | 33) | (2, 17) | (4, 13 | 17)
            );
            if !allowed || bits % 8 != 0 {
                assert_eq!(Unit::parse(&Prefix::new(&path, bits).unwrap()), None);
            }
        }
    }
}
