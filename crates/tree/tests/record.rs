// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Stored records (ADR 0084, rules 9 and 10): each kind at its path, each
//! refusal, what a reader keeps without knowing it, and the size limits.

mod common;

use std::num::{NonZeroU8, NonZeroU32};

use aspis_object_id::{Class, ObjectId, Random, Uuid, authority, well_known};
use aspis_tree::{
    Key, Path, RECORD_MAX, hash,
    key::{IssuerPart, Levels, ObjectKey, TokenSlot},
    record::{
        Certificate, Date, Entry, Grant, GroupRecord, IssuerHead, NodeSettings, ObjectHead,
        PrincipalKind, PrincipalRecord, PrincipalState, RealmRecord, RealmSettings, RecordError,
        SchemaFragment, StaticPolicy, TOKEN_KEY_LEN, Template, TokenKey, are_about, check, decode,
        encode,
    },
    settings::{self, OfNode, OfRealm, Setting},
};
use common::{id, read};
use idl::{Limits, layout::Types};
use idl_rt::view::{Array, Bytes, Seq, Str, Unknown};

const WEEK: i64 = 604_800;

fn hash_of(octet: &'static [u8; 32]) -> Array<'static, u8, 32> {
    Array(Seq::Slice(octet))
}

fn object() -> ObjectId {
    id(1, 0x1_0001, Class::GENERAL)
}

/// The bind interface's ID, which is a reserved one.
fn reserved() -> ObjectId {
    well_known::interface(0x0003).unwrap()
}

fn person() -> ObjectId {
    id(1, 0x1_0010, Class::PRINCIPAL)
}

fn group(n: u64) -> ObjectId {
    id(1, 0x1_0020 + n, Class::GROUP)
}

fn issuer() -> ObjectId {
    id(1, 0x1_0030, Class::GENERAL)
}

static GENESIS: [u8; 2350] = [7; 2350];

fn node() -> ObjectId {
    let random = Random::from_octets([0; 5]);
    ObjectId::from_parts(authority::node(&GENESIS), 0xf000, 1, Class::NODE, random)
}

fn grant_path(first: u32, second: u16, third: u16) -> Path {
    let key = Key::Grant {
        object: ObjectKey::of(&object()),
        generation: NonZeroU8::MIN,
        levels: Levels::new(first, second, third).unwrap(),
    };
    key.path()
}

fn certificate_path(week: u32) -> Path {
    let key = Key::Certificate {
        issuer: IssuerPart::of(&issuer()),
        week: NonZeroU32::new(week).unwrap(),
        serial: [3; 16],
    };
    key.path()
}

fn head() -> ObjectHead<'static> {
    ObjectHead {
        object: object().octets(),
        object_type: id(9, 0x10, Class::TYPE).octets(),
        generation: 1,
        highest_grant: 4,
        unknown_: Unknown::default(),
    }
}

fn grant() -> Grant<'static> {
    Grant {
        object: object().octets(),
        grantee: person().octets(),
        template: hash_of(&[5; 32]),
        issuer: person().octets(),
        epoch: 1,
        may_pass_on: 0,
        highest_child: 0,
        expires: None,
        unknown_: Unknown::default(),
    }
}

fn principal(id: ObjectId, kind: PrincipalKind) -> PrincipalRecord<'static> {
    PrincipalRecord {
        principal: id.octets(),
        kind,
        state: PrincipalState::ACTIVE,
        groups: Seq::default(),
        issuer: None,
        genesis_key: None,
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: None,
        unknown_: Unknown::default(),
    }
}

fn node_record() -> PrincipalRecord<'static> {
    PrincipalRecord {
        genesis_key: Some(Bytes::Borrowed(&GENESIS)),
        ..principal(node(), PrincipalKind::NODE)
    }
}

fn group_record() -> GroupRecord<'static> {
    GroupRecord {
        group: group(1).octets(),
        name: "staff".into(),
        groups: Seq::default(),
        unknown_: Unknown::default(),
    }
}

fn template() -> Template<'static> {
    static ACTIONS: [Str<'static>; 1] = [Str::Borrowed("org.example.photos/1.view")];
    Template {
        name: "reader".into(),
        actions: Seq::Slice(&ACTIONS),
        text: "permit(principal == ?principal, action, resource == ?resource);".into(),
        narrows: None,
        unknown_: Unknown::default(),
    }
}

fn policy() -> StaticPolicy<'static> {
    StaticPolicy {
        name: "no-guests".into(),
        text: "".into(),
        unknown_: Unknown::default(),
    }
}

fn schema() -> SchemaFragment<'static> {
    SchemaFragment {
        interface: reserved().octets(),
        major: 1,
        minor: 0,
        text: "".into(),
        unknown_: Unknown::default(),
    }
}

fn date(seconds: i64) -> Date {
    Date { seconds, nanos: 0 }
}

fn certificate() -> Certificate<'static> {
    Certificate {
        issuer: issuer().octets(),
        serial: Array(Seq::Slice(&[3; 16])),
        principal: person().octets(),
        key: hash_of(&[5; 32]),
        signed_part: hash_of(&[6; 32]),
        not_before: date(0),
        not_after: date(3_000 * WEEK),
        profile: 1,
        unknown_: Unknown::default(),
    }
}

fn realm() -> RealmRecord<'static> {
    RealmRecord {
        realm: id(1, 0x1_0000, Class::REALM).octets(),
        domain: "example.org".into(),
        staleness_s: 600,
        keep_log_days: 365,
        emergency_key: None,
        founding_node: None,
        unknown_: Unknown::default(),
    }
}

fn template_path(entry: &Entry<'_>) -> Path {
    Key::template(&hash::record(&encode(entry).unwrap())).path()
}

fn realm_settings() -> RealmSettings<'static> {
    RealmSettings {
        login_s: None,
        lock_s: None,
        keep_days: None,
        keep_copies_days: None,
        unknown_: Unknown::default(),
    }
}

fn node_settings() -> NodeSettings<'static> {
    NodeSettings {
        node: node().octets(),
        windows: None,
        shells: None,
        unknown_: Unknown::default(),
    }
}

fn node_path() -> Path {
    Key::NodeSettings(node().authority()).path()
}

fn token_path(slot: u8) -> Path {
    Key::TokenKey(TokenSlot::new(slot).unwrap()).path()
}

fn token_key(slot: u8, key: &[u8]) -> Entry<'_> {
    Entry::TokenKey(TokenKey {
        slot,
        key: Bytes::Borrowed(key),
        unknown_: Unknown::default(),
    })
}

/// One good record of each kind, and a node, at its path.
fn samples() -> Vec<(Path, Entry<'static>)> {
    let template = Entry::Template(template());
    let interface = ObjectId::from_octets(schema().interface);
    vec![
        (Key::Realm.path(), Entry::Realm(realm())),
        (token_path(1), token_key(1, &GENESIS)),
        (token_path(4), token_key(4, &GENESIS)),
        (
            Key::RealmSettings.path(),
            Entry::RealmSettings(realm_settings()),
        ),
        (node_path(), Entry::NodeSettings(node_settings())),
        (
            Key::Head(ObjectKey::of(&object())).path(),
            Entry::Object(head()),
        ),
        (grant_path(1, 0, 0), Entry::Grant(grant())),
        (
            Key::Principal(person()).path(),
            Entry::Principal(principal(person(), PrincipalKind::PERSON)),
        ),
        (
            Key::Principal(node()).path(),
            Entry::Principal(node_record()),
        ),
        (
            Key::Principal(group(1)).path(),
            Entry::Group(group_record()),
        ),
        (template_path(&template), template),
        (Key::policy("no-guests").path(), Entry::Policy(policy())),
        (Key::schema(&interface, 1).path(), Entry::Schema(schema())),
        (
            Key::IssuerHead(IssuerPart::of(&issuer())).path(),
            Entry::Issuer(IssuerHead {
                issuer: issuer().octets(),
                unknown_: Unknown::default(),
            }),
        ),
        (certificate_path(3_000), Entry::Certificate(certificate())),
    ]
}

/// What `check` says of a record at a path.
fn at(path: Path, entry: Entry<'_>) -> Result<(), RecordError> {
    let octets = encode(&entry).unwrap();
    // The octets alone are always good.
    assert_eq!(decode(&octets).as_ref(), Ok(&entry));
    check(&path, &octets).map(|_| ())
}

#[test]
fn each_belongs_at_its_own_path() {
    let samples = samples();
    for (path, entry) in &samples {
        let octets = encode(entry).unwrap();
        assert_eq!(check(path, &octets).as_ref(), Ok(entry));
        for (other, _) in samples.iter().filter(|(p, _)| p != path) {
            assert_eq!(at(*other, entry.clone()), Err(RecordError::Place));
        }
        // Nor in the catalog's tree, whose keys aren't defined.
        let nowhere = Path::new(5, [1; 32]).unwrap();
        assert_eq!(at(nowhere, entry.clone()), Err(RecordError::Place));
        for n in 0..octets.len() {
            assert_eq!(decode(&octets[..n]), Err(RecordError::Malformed), "{n}");
        }
        let long = [&octets[..], &[0]].concat();
        assert_eq!(decode(&long), Err(RecordError::Malformed));
    }
}

#[test]
fn realms_and_heads() {
    let path = Key::Realm.path();
    let nameless = RealmRecord {
        domain: "".into(),
        ..realm()
    };
    assert_eq!(at(path, Entry::Realm(nameless)), Err(RecordError::Name));
    // Both ends of each setting's range, and just past them.
    for (staleness_s, keep_log_days, want) in [
        (119, 7, Err(RecordError::Staleness)),
        (120, 7, Ok(())),
        (86_400, u32::MAX, Ok(())),
        (86_401, 7, Err(RecordError::Staleness)),
        (0, 7, Err(RecordError::Staleness)),
        (u32::MAX, 7, Err(RecordError::Staleness)),
        (600, 6, Err(RecordError::KeepLog)),
        (600, 0, Err(RecordError::KeepLog)),
    ] {
        let record = RealmRecord {
            staleness_s,
            keep_log_days,
            ..realm()
        };
        let got = at(path, Entry::Realm(record));
        assert_eq!(got, want, "{staleness_s} s, {keep_log_days} days");
    }

    // An emergency key has one length.
    let key = [7; 1_217];
    for (len, want) in [
        (1_216, Ok(())),
        (1_215, Err(RecordError::EmergencyKey)),
        (0, Err(RecordError::EmergencyKey)),
    ] {
        let record = RealmRecord {
            emergency_key: Some(key[..len].into()),
            ..realm()
        };
        assert_eq!(at(path, Entry::Realm(record)), want, "{len} octets");
    }
    // The founding node is a node's object, and never a reserved one.
    let other = |class| id(1, 0xf000, class).octets();
    let mut reserved = node().octets();
    reserved[..16].fill(0xff);
    for (founding_node, want) in [
        (node().octets(), Ok(())),
        (other(Class::NODE), Ok(())),
        (other(Class::PRINCIPAL), Err(RecordError::FoundingNode)),
        (person().octets(), Err(RecordError::FoundingNode)),
        (reserved, Err(RecordError::FoundingNode)),
        ([0; 32], Err(RecordError::FoundingNode)),
    ] {
        let record = RealmRecord {
            founding_node: Some(founding_node),
            ..realm()
        };
        assert_eq!(at(path, Entry::Realm(record)), want, "{founding_node:02x?}");
    }
    let over = RealmRecord {
        emergency_key: Some(key[..].into()),
        ..realm()
    };
    assert!(encode(&Entry::Realm(over)).is_err());

    let path = Key::Head(ObjectKey::of(&object())).path();
    let head_with = |f: fn(&mut ObjectHead<'static>)| {
        let mut h = head();
        f(&mut h);
        at(path, Entry::Object(h))
    };
    assert_eq!(
        head_with(|h| h.generation = 0),
        Err(RecordError::Generation)
    );
    assert_eq!(head_with(|h| h.generation = 255), Ok(()));
    assert_eq!(head_with(|h| h.highest_grant = 0xff_ffff), Ok(()));
    let above = head_with(|h| h.highest_grant = 0x100_0000);
    assert_eq!(above, Err(RecordError::Level));
    // Another object with the same 24 octets. `are_about` compares the whole
    // ID with the one that was asked for (rule 6), so it is kept here.
    assert_eq!(head_with(|h| h.object[31] ^= 1), Ok(()));
    assert_eq!(head_with(|h| h.object[23] ^= 1), Err(RecordError::Place));
}

#[test]
fn grants() {
    let grant_with = |path, f: &dyn Fn(&mut Grant<'static>)| {
        let mut g = grant();
        f(&mut g);
        at(path, Entry::Grant(g))
    };
    let path = grant_path(1, 0, 0);
    let epoch = grant_with(path, &|g| g.epoch = 0);
    assert_eq!(epoch, Err(RecordError::Epoch));
    let zeros = grant_with(path, &|g| g.grantee = [0; 32]);
    assert_eq!(zeros, Err(RecordError::Grantee));
    assert_eq!(grant_with(path, &|g| g.grantee = group(1).octets()), Ok(()));
    let other = grant_with(path, &|g| g.object[0] ^= 1);
    assert_eq!(other, Err(RecordError::Place));
    // At depth 1 a grant may be passed on twice, and at depth 3 not at all.
    for (path, most) in [
        (grant_path(1, 0, 0), 2),
        (grant_path(1, 1, 0), 1),
        (grant_path(1, 1, 1), 0),
    ] {
        for passes in [0, 1, 2, 3, 255] {
            let want = if passes <= most {
                Ok(())
            } else {
                Err(RecordError::Passes)
            };
            assert_eq!(grant_with(path, &|g| g.may_pass_on = passes), want);
        }
    }
    for (nanos, want) in [
        (0, Ok(())),
        (999_999_999, Ok(())),
        (1_000_000_000, Err(RecordError::Date)),
        (u32::MAX, Err(RecordError::Date)),
    ] {
        let seconds = -1;
        let got = grant_with(path, &|g| g.expires = Some(Date { seconds, nanos }));
        assert_eq!(got, want);
    }
}

/// Two objects can share the 24 octets that a key holds, so both records
/// pass `check` at the paths of either. Neither's grant is the other's.
#[test]
fn a_twin_grants_nothing() {
    let object = object();
    let mut octets = object.octets();
    octets[31] ^= 1;
    let twin = ObjectId::from_octets(octets);
    let of = |id: ObjectId| {
        let head = ObjectHead {
            object: id.octets(),
            ..head()
        };
        let grant = Grant {
            object: id.octets(),
            ..grant()
        };
        let path = Key::Head(ObjectKey::of(&object)).path();
        assert_eq!(at(path, Entry::Object(head.clone())), Ok(()));
        let path = grant_path(1, 0, 0);
        assert_eq!(at(path, Entry::Grant(grant.clone())), Ok(()));
        (head, grant)
    };
    let (records, twins) = (of(object), of(twin));
    assert!(are_about(&object, &records.0, &records.1));
    assert!(are_about(&twin, &twins.0, &twins.1));
    for (asked, head, grant) in [
        (&twin, &records.0, &records.1),
        (&object, &twins.0, &records.1),
        (&object, &records.0, &twins.1),
        (&object, &twins.0, &twins.1),
    ] {
        assert!(!are_about(asked, head, grant));
    }
}

/// A principal's record at the path of its own ID.
fn principal_at(record: PrincipalRecord<'_>) -> Result<(), RecordError> {
    let id = ObjectId::from_octets(record.principal);
    at(Key::Principal(id).path(), Entry::Principal(record))
}

#[test]
fn principals_and_groups() {
    use PrincipalKind as K;
    let of = |kind| principal(person(), kind);
    assert_eq!(principal_at(of(K::SERVICE)), Ok(()));

    // A group's ID, and a reserved one.
    let grouped = principal(group(1), K::PERSON);
    assert_eq!(principal_at(grouped), Err(RecordError::Class));
    let service = principal(reserved(), K::SERVICE);
    assert_eq!(principal_at(service), Err(RecordError::Reserved));
    let group_at = |id: ObjectId, groups: &[[u8; 32]], name: &'static str| {
        let record = GroupRecord {
            group: id.octets(),
            name: name.into(),
            groups: Seq::Slice(groups),
            unknown_: Unknown::default(),
        };
        at(Key::Principal(id).path(), Entry::Group(record))
    };
    assert_eq!(group_at(person(), &[], "a"), Err(RecordError::Class));
    let random = Random::from_octets([0; 5]);
    let top = ObjectId::from_parts(well_known::RESERVED_AUTHORITY, 9, 1, Class::GROUP, random);
    assert_eq!(group_at(top, &[], "a"), Err(RecordError::Reserved));
    assert_eq!(group_at(group(1), &[], ""), Err(RecordError::Name));

    // The groups that each is in.
    let (one, two) = (group(1).octets(), group(2).octets());
    let three = group(3).octets();
    for (groups, in_person, in_two) in [
        (&[][..], true, true),
        (&[one], true, true),
        (&[one, three], true, true),
        (&[one, two, three], true, false),
        (&[two], true, false),
        (&[three, one], false, false),
        (&[one, one], false, false),
        (&[person().octets()], false, false),
        (&[one, node().octets()], false, false),
        (&[[0; 32]], false, false),
    ] {
        let want = |good| {
            if good {
                Ok(())
            } else {
                Err(RecordError::Groups)
            }
        };
        let record = PrincipalRecord {
            groups: Seq::Slice(groups),
            ..of(K::PERSON)
        };
        assert_eq!(principal_at(record), want(in_person), "{groups:02x?}");
        assert_eq!(group_at(group(2), groups, "b"), want(in_two));
    }

    // An issuer is an external principal's, and nobody else's.
    for kind in [K::PERSON, K::SERVICE, K::NODE, K::EXTERNAL] {
        let bare = if kind == K::NODE {
            node_record()
        } else {
            of(kind)
        };
        let issued = PrincipalRecord {
            issuer: Some(issuer().octets()),
            ..bare.clone()
        };
        let external = kind == K::EXTERNAL;
        let want = |good| {
            if good {
                Ok(())
            } else {
                Err(RecordError::Issuer)
            }
        };
        assert_eq!(principal_at(bare), want(!external));
        assert_eq!(principal_at(issued), want(external));
    }
}

#[test]
fn a_node_is_its_genesis_key() {
    let refused = Err(RecordError::GenesisKey);
    let with = |key: Option<&'static [u8]>| {
        principal_at(PrincipalRecord {
            genesis_key: key.map(Bytes::Borrowed),
            ..node_record()
        })
    };
    assert_eq!(with(Some(&GENESIS)), Ok(()));
    assert_eq!(with(None), refused);
    static OTHER: [u8; 2350] = [8; 2350];
    static LONG: [u8; 2351] = [7; 2351];
    assert_eq!(with(Some(&OTHER)), refused);
    assert_eq!(with(Some(&GENESIS[1..])), refused);
    assert_eq!(with(Some(&LONG)), refused);
    // The key gives the whole ID: the node object's.
    for octet in [0, 15, 23, 24, 31] {
        let mut moved = node_record();
        moved.principal[octet] ^= 1;
        assert_eq!(principal_at(moved), refused, "octet {octet}");
    }
    // Its class and its kind go together, so no other kind can hold a
    // node's ID and leave out the key.
    let classed = PrincipalRecord {
        principal: person().octets(),
        ..node_record()
    };
    assert_eq!(principal_at(classed), Err(RecordError::Class));
    for kind in [
        PrincipalKind::PERSON,
        PrincipalKind::SERVICE,
        PrincipalKind::EXTERNAL,
    ] {
        let external = kind == PrincipalKind::EXTERNAL;
        let hidden = PrincipalRecord {
            issuer: external.then(|| issuer().octets()),
            ..principal(node(), kind)
        };
        assert_eq!(principal_at(hidden), Err(RecordError::Class), "{kind:?}");
    }
    let proved = PrincipalRecord {
        genesis_proof: Some(hash_of(&[1; 32])),
        ..node_record()
    };
    assert_eq!(principal_at(proved), Ok(()));
    // Neither is another kind's.
    let person = || principal(person(), PrincipalKind::PERSON);
    let key = PrincipalRecord {
        genesis_key: Some(Bytes::Borrowed(&GENESIS)),
        ..person()
    };
    assert_eq!(principal_at(key), refused);
    let proof = PrincipalRecord {
        genesis_proof: Some(hash_of(&[1; 32])),
        ..person()
    };
    assert_eq!(principal_at(proof), refused);
}

/// An administrator approves a node by its UUID, before anybody has shown the
/// key. It needs the key for everything after that.
#[test]
fn an_approved_node_may_have_no_key_yet() {
    let refused = Err(RecordError::GenesisKey);
    let approved = || PrincipalRecord {
        state: PrincipalState::ADMITTED,
        genesis_key: None,
        ..node_record()
    };
    assert_eq!(principal_at(approved()), Ok(()));
    for state in [
        PrincipalState::ACTIVE,
        PrincipalState::SUSPENDED,
        PrincipalState(9),
    ] {
        let used = PrincipalRecord {
            state,
            ..approved()
        };
        assert_eq!(principal_at(used), refused, "{state:?}");
    }
    let proved = PrincipalRecord {
        genesis_proof: Some(hash_of(&[1; 32])),
        ..approved()
    };
    assert_eq!(principal_at(proved), refused);
    // It is the node's own object all the same, and no other of its class.
    for octet in [16, 23, 24, 31] {
        let mut moved = approved();
        moved.principal[octet] ^= 1;
        assert_eq!(principal_at(moved), refused, "octet {octet}");
    }
    // A key that is there is the right one.
    static OTHER: [u8; 2350] = [8; 2350];
    let wrong = PrincipalRecord {
        genesis_key: Some(Bytes::Borrowed(&OTHER)),
        ..approved()
    };
    assert_eq!(principal_at(wrong), refused);
}

/// A friendly name is a node's or a person's, and in its one form, which
/// `node-name` has. What a kind of a later version has isn't judged.
#[test]
fn only_a_node_or_a_person_has_a_friendly_name() {
    let named = |record: PrincipalRecord<'static>, name: &'static str| {
        principal_at(PrincipalRecord {
            name: Some(name.into()),
            ..record
        })
    };
    let refused = Err(RecordError::NodeName);
    let of = |kind| principal(person(), kind);
    const LONGEST: &str = "a23456789-123456789-123456789-123456789-123456789-123456789-123";
    assert_eq!(LONGEST.len(), 63);
    for whose in [node_record, || principal(person(), PrincipalKind::PERSON)] {
        for name in ["a", "7", "printer-2", "alice", LONGEST] {
            assert_eq!(named(whose(), name), Ok(()), "{name}");
        }
        for name in [
            "",
            "A",
            "-a",
            "a-",
            "a.b",
            "a b",
            "a_b",
            "caf\u{e9}",
            "alice\n",
            "878fbe57-ed34-8ffd-bad7-b61fbb89c97e",
        ] {
            assert_eq!(named(whose(), name), refused, "{name:?}");
        }
    }
    assert_eq!(named(of(PrincipalKind::SERVICE), "a"), refused);
    let external = PrincipalRecord {
        issuer: Some(issuer().octets()),
        ..of(PrincipalKind::EXTERNAL)
    };
    assert_eq!(named(external, "a"), refused);
    assert_eq!(named(of(PrincipalKind(77)), "A b"), Ok(()));
    // One octet too many isn't even written.
    static OVER: [u8; 64] = [b'a'; 64];
    let over = PrincipalRecord {
        name: Some(str::from_utf8(&OVER).unwrap().into()),
        ..of(PrincipalKind::PERSON)
    };
    let written = encode(&Entry::Principal(over));
    assert_eq!(written, Err(RecordError::Malformed));
}

/// Only an approval ends, and its end is a date.
#[test]
fn only_an_admitted_principal_ends() {
    let ends = |state, nanos| {
        principal_at(PrincipalRecord {
            state,
            expires: Some(Date { seconds: 9, nanos }),
            ..node_record()
        })
    };
    let refused = Err(RecordError::Expires);
    assert_eq!(ends(PrincipalState::ADMITTED, 999_999_999), Ok(()));
    let late = ends(PrincipalState::ADMITTED, 1_000_000_000);
    assert_eq!(late, Err(RecordError::Date));
    assert_eq!(ends(PrincipalState::ACTIVE, 0), refused);
    assert_eq!(ends(PrincipalState::SUSPENDED, 0), refused);
    // A state of a later version.
    assert_eq!(ends(PrincipalState(77), 0), Ok(()));
}

/// A key that signs tokens says which slot it is in, and has one length. No
/// other record belongs in a slot, and no slot takes a key of another.
#[test]
fn keys_for_tokens() {
    assert_eq!(TOKEN_KEY_LEN, 2_350);
    for slot in 1..=4 {
        for says in 0..=u8::MAX {
            let want = if says == slot {
                Ok(())
            } else {
                Err(RecordError::Place)
            };
            assert_eq!(at(token_path(slot), token_key(says, &GENESIS)), want);
        }
    }
    let key = |key: &[u8]| at(token_path(2), token_key(2, key));
    assert_eq!(key(&[0xff; TOKEN_KEY_LEN]), Ok(()));
    assert_eq!(key(&GENESIS[1..]), Err(RecordError::TokenKey));
    assert_eq!(key(&[]), Err(RecordError::TokenKey));
    // One octet too many isn't even written.
    let over = encode(&token_key(2, &[7; TOKEN_KEY_LEN + 1]));
    assert_eq!(over, Err(RecordError::Malformed));
}

/// Each setting at both ends of its bounds and one step past them, and the
/// numbers themselves as the record of decisions has them.
#[test]
fn settings_have_bounds() {
    // A setting, its numbers, and what puts a value into a record.
    type Row<T> = (Setting, (u32, u32, u32), fn(&mut T, u32));
    let realm: [Row<RealmSettings<'_>>; 4] = [
        (settings::LOGIN_S, (3_600, 86_400, 2_592_000), |r, v| {
            r.login_s = Some(v);
        }),
        (settings::LOCK_S, (60, 900, 3_600), |r, v| {
            r.lock_s = Some(v);
        }),
        (settings::KEEP_DAYS, (7, 30, 3_650), |r, v| {
            r.keep_days = Some(v);
        }),
        (settings::KEEP_COPIES_DAYS, (7, 30, 3_650), |r, v| {
            r.keep_copies_days = Some(v);
        }),
    ];
    let node: [Row<NodeSettings<'_>>; 2] = [
        (settings::WINDOWS, (1, 256, 384), |r, v| r.windows = Some(v)),
        (settings::SHELLS, (1, 256, 384), |r, v| r.shells = Some(v)),
    ];
    let want = |setting: &Setting, (least, start, most): (u32, u32, u32), value: u32| {
        let bounds = (*setting.bounds.start(), *setting.bounds.end());
        assert_eq!((bounds, setting.start), ((least, most), start));
        if (least..=most).contains(&value) {
            Ok(())
        } else {
            Err(RecordError::Settings)
        }
    };
    let values = |(least, start, most): (u32, u32, u32)| {
        [0, least - 1, least, start, most, most + 1, u32::MAX]
    };
    for (setting, numbers, set) in &realm {
        for value in values(*numbers) {
            let mut record = realm_settings();
            set(&mut record, value);
            let got = at(Key::RealmSettings.path(), Entry::RealmSettings(record));
            assert_eq!(got, want(setting, *numbers, value), "{numbers:?}: {value}");
        }
    }
    for (setting, numbers, set) in &node {
        for value in values(*numbers) {
            let mut record = node_settings();
            set(&mut record, value);
            let got = at(node_path(), Entry::NodeSettings(record));
            assert_eq!(got, want(setting, *numbers, value), "{numbers:?}: {value}");
        }
    }
}

/// What a record doesn't say has its start value, and so has everything where
/// there is no record.
#[test]
fn what_is_not_set_has_its_start_value() {
    let start = OfRealm {
        login_s: 86_400,
        lock_s: 900,
        keep_days: 30,
        keep_copies_days: 30,
    };
    assert_eq!(OfRealm::START, start);
    assert_eq!(OfRealm::of(&realm_settings()), Some(start));
    let record = RealmSettings {
        keep_days: Some(365),
        ..realm_settings()
    };
    let keep_days = 365;
    assert_eq!(OfRealm::of(&record), Some(OfRealm { keep_days, ..start }));
    let start = OfNode {
        windows: 256,
        shells: 256,
    };
    assert_eq!(OfNode::START, start);
    assert_eq!(OfNode::of(&node_settings()), Some(start));
    let record = NodeSettings {
        shells: Some(1),
        ..node_settings()
    };
    assert_eq!(OfNode::of(&record), Some(OfNode { shells: 1, ..start }));
    // A value that no stored record has gives nothing, and no start value.
    let record = NodeSettings {
        windows: Some(385),
        ..record
    };
    assert_eq!(OfNode::of(&record), None);
}

/// A node's settings are at its own authority, and name its own object.
#[test]
fn settings_of_a_node_are_its_own() {
    let named = |octets: [u8; 32]| {
        let record = NodeSettings {
            node: octets,
            ..node_settings()
        };
        at(node_path(), Entry::NodeSettings(record))
    };
    assert_eq!(named(node().octets()), Ok(()));
    for octet in 0..32 {
        let mut other = node().octets();
        other[octet] ^= 1;
        assert_eq!(named(other), Err(RecordError::Place), "octet {octet}");
    }
    // An authority that no node has: the reserved one, none at all, and one
    // that isn't made from a key.
    let own = node().authority().octets();
    let mut version = own;
    version[6] ^= 0x10;
    for authority in [[0xff; 16], [0; 16], version] {
        let mut object = node().octets();
        object[..16].copy_from_slice(&authority);
        let record = NodeSettings {
            node: object,
            ..node_settings()
        };
        let path = Key::NodeSettings(Uuid::from_octets(authority)).path();
        let got = at(path, Entry::NodeSettings(record));
        assert_eq!(got, Err(RecordError::Place), "{authority:02x?}");
    }
}

/// A person, and nobody else, may have a shorter time until the lock.
#[test]
fn only_a_person_has_a_lock_of_their_own() {
    use PrincipalKind as K;
    let locked = |record: PrincipalRecord<'static>, lock_s: u32| {
        principal_at(PrincipalRecord {
            lock_s: Some(lock_s),
            ..record
        })
    };
    let refused = Err(RecordError::Lock);
    let of = |kind| principal(person(), kind);
    for (value, want) in [
        (0, refused),
        (59, refused),
        (60, Ok(())),
        (900, Ok(())),
        (3_600, Ok(())),
        (3_601, refused),
        (u32::MAX, refused),
    ] {
        assert_eq!(locked(of(K::PERSON), value), want, "{value}");
    }
    assert_eq!(locked(of(K::SERVICE), 60), refused);
    assert_eq!(locked(node_record(), 60), refused);
    let external = PrincipalRecord {
        issuer: Some(issuer().octets()),
        ..of(K::EXTERNAL)
    };
    assert_eq!(locked(external, 60), refused);
    // What a kind of a later version has isn't judged.
    assert_eq!(locked(of(K(77)), 1), Ok(()));
}

/// The shorter of the two times counts, whichever it is.
#[test]
fn the_shorter_lock_counts() {
    let lock = |realm: Option<u32>, own: Option<u32>| {
        let realm = realm.map_or(OfRealm::START, |lock_s| OfRealm {
            lock_s,
            ..OfRealm::START
        });
        let person = PrincipalRecord {
            lock_s: own,
            ..principal(person(), PrincipalKind::PERSON)
        };
        settings::lock_s(&realm, &person)
    };
    assert_eq!(lock(None, None), 900);
    assert_eq!(lock(None, Some(60)), 60);
    assert_eq!(lock(None, Some(3_600)), 900);
    assert_eq!(lock(Some(3_600), None), 3_600);
    assert_eq!(lock(Some(3_600), Some(1_800)), 1_800);
    // The realm lowers its own, and nobody's record changes.
    assert_eq!(lock(Some(300), Some(1_800)), 300);
}

#[test]
fn policies() {
    // A template's key is its record's hash, so any change moves it.
    let entry = Entry::Template(template());
    let path = template_path(&entry);
    let changed = Template {
        narrows: Some(hash_of(&[1; 32])),
        ..template()
    };
    let changed = Entry::Template(changed);
    assert_eq!(at(path, changed.clone()), Err(RecordError::Place));
    assert_eq!(at(template_path(&changed), changed), Ok(()));
    let nameless = Entry::Template(Template {
        name: "".into(),
        ..template()
    });
    let path = template_path(&nameless);
    assert_eq!(at(path, nameless), Err(RecordError::Name));

    // A static policy's is its name's, so an edit replaces it.
    let path = Key::policy("no-guests").path();
    let edited = StaticPolicy {
        text: "forbid(principal, action, resource);".into(),
        ..policy()
    };
    assert_eq!(at(path, Entry::Policy(edited)), Ok(()));
    let renamed = |name: &'static str| {
        Entry::Policy(StaticPolicy {
            name: name.into(),
            ..policy()
        })
    };
    assert_eq!(at(path, renamed("no-guest")), Err(RecordError::Place));
    let path = Key::policy("").path();
    assert_eq!(at(path, renamed("")), Err(RecordError::Name));

    // A schema fragment's is its interface's and major's, not its minor's.
    let interface = ObjectId::from_octets(schema().interface);
    let path = Key::schema(&interface, 1).path();
    let (mut minor, mut major, mut other) = (schema(), schema(), schema());
    minor.minor = 9;
    major.major = 2;
    other.interface[31] ^= 1;
    assert_eq!(at(path, Entry::Schema(minor)), Ok(()));
    assert_eq!(at(path, Entry::Schema(major)), Err(RecordError::Place));
    assert_eq!(at(path, Entry::Schema(other)), Err(RecordError::Place));
}

#[test]
fn certificates() {
    // An issuer's head says whose the 12 octets of its key are.
    let path = Key::IssuerHead(IssuerPart::of(&issuer())).path();
    let head = |issuer: ObjectId| {
        Entry::Issuer(IssuerHead {
            issuer: issuer.octets(),
            unknown_: Unknown::default(),
        })
    };
    assert_eq!(at(path, head(issuer())), Ok(()));
    assert_eq!(at(path, head(object())), Err(RecordError::Place));

    let with = |week, f: &dyn Fn(&mut Certificate<'static>)| {
        let mut c = certificate();
        f(&mut c);
        at(certificate_path(week), Entry::Certificate(c))
    };
    // The whole of week 3,000, and no second beside it.
    let end = |seconds| with(3_000, &|c| c.not_after = date(seconds));
    assert_eq!(end(3_000 * WEEK), Ok(()));
    assert_eq!(end(3_001 * WEEK - 1), Ok(()));
    assert_eq!(end(3_000 * WEEK - 1), Err(RecordError::Place));
    assert_eq!(end(3_001 * WEEK), Err(RecordError::Place));
    assert_eq!(end(WEEK - 1), Err(RecordError::Place));
    assert_eq!(end(-1), Err(RecordError::Place));
    assert_eq!(end(i64::MAX), Err(RecordError::Place));
    static SERIAL: [u8; 16] = [4; 16];
    let serial = with(3_000, &|c| c.serial = Array(Seq::Slice(&SERIAL)));
    assert_eq!(serial, Err(RecordError::Place));
    let issuer = with(3_000, &|c| c.issuer[31] ^= 1);
    assert_eq!(issuer, Err(RecordError::Place));

    let from = |seconds, nanos| with(3_000, &|c| c.not_before = Date { seconds, nanos });
    assert_eq!(from(3_000 * WEEK, 0), Ok(()));
    assert_eq!(from(3_000 * WEEK, 1), Err(RecordError::Order));
    assert_eq!(from(3_000 * WEEK + 1, 0), Err(RecordError::Order));
    assert_eq!(from(-5, 0), Ok(()));
    assert_eq!(from(0, 1_000_000_000), Err(RecordError::Date));
    let nanos = with(3_000, &|c| c.not_after.nanos = 1_000_000_000);
    assert_eq!(nanos, Err(RecordError::Date));
}

#[test]
fn what_a_reader_does_not_know() {
    // A later arm is kept, and refused at every path.
    let later = Entry::Unknown_ {
        tag: 14,
        octets: Bytes::Borrowed(b"later"),
    };
    let octets = encode(&later).unwrap();
    assert_eq!(octets, b"\x00\x0e\x00\x00\x00\x05later");
    assert_eq!(decode(&octets), Ok(later));
    for (path, _) in samples() {
        assert_eq!(check(&path, &octets), Err(RecordError::Unknown));
    }
    // Arm 0 isn't one.
    assert_eq!(decode(&[0; 6]), Err(RecordError::Malformed));

    // A later field is kept, and hashed: the leaf commits to the octets.
    let path = Key::Realm.path();
    let mut octets = encode(&Entry::Realm(realm())).unwrap();
    let known = hash::record(&octets);
    let tail = b"\x00\x00\x00\x01\x00\x09\x00\x00\x00\x02hi";
    octets.truncate(octets.len() - 4);
    octets.extend(tail);
    let length = octets.len() as u32 - 6;
    octets[2..6].copy_from_slice(&length.to_be_bytes());
    let read = check(&path, &octets).unwrap();
    let Entry::Realm(realm) = &read else {
        panic!("{read:?}")
    };
    let kept: Vec<_> = realm.unknown_.iter().collect();
    assert_eq!(kept, [(9, &b"hi"[..])]);
    assert_eq!(encode(&read).unwrap(), octets);
    assert_ne!(hash::record(&octets), known);

    // A later kind and state are kept as they are. Nothing is said of the
    // fields that such a kind may have.
    let record = PrincipalRecord {
        state: PrincipalState(200),
        issuer: Some(issuer().octets()),
        genesis_key: Some(Bytes::Borrowed(b"key")),
        ..principal(person(), PrincipalKind(77))
    };
    assert_eq!(principal_at(record.clone()), Ok(()));
    // The rules for every principal still hold.
    let record = PrincipalRecord {
        principal: reserved().octets(),
        ..record
    };
    assert_eq!(principal_at(record), Err(RecordError::Reserved));
}

/// The largest record that this version writes fits, and the limit holds
/// for one that it can't read.
#[test]
fn sizes() {
    let text = "x".repeat(49_152);
    let action = "a".repeat(326);
    let actions = vec![Str::Borrowed(&action[..]); 32];
    let largest = Entry::Template(Template {
        name: Str::Borrowed(&text[..255]),
        actions: Seq::Slice(&actions),
        text: Str::Borrowed(&text),
        narrows: Some(hash_of(&[1; 32])),
        unknown_: Unknown::default(),
    });
    let octets = encode(&largest).unwrap();
    assert_eq!(octets.len(), 60_027);
    assert_eq!(at(template_path(&largest), largest), Ok(()));

    // The schema's own bound for an entry without unknown fields, over all
    // its arms, is that record's.
    let idl = read("interfaces/aspis/tree/record/v1.idl");
    let mut date = |r: &idl_rt::names::InterfaceRef<'_>| {
        (r.name == "aspis.time.date").then(|| read("interfaces/aspis/time/date/v1.idl"))
    };
    let checked = idl::check(&idl, &mut date, &Limits::default()).unwrap();
    let schema = idl::schema::Schema::new(&checked, 0);
    let mut types = Types::new(&checked.model);
    let mut entries = 0;
    for top in schema.tops() {
        if let idl::schema::Top::Type(id, _) = top
            && schema.type_name(id) == "entry"
        {
            assert_eq!(types.named(id).max, octets.len() as u64);
            entries += 1;
        }
    }
    assert!(entries > 0 && octets.len() <= RECORD_MAX);

    // 65,536 octets, and one more.
    let later = |n: usize| {
        let mut octets = vec![0x5a; n];
        octets[..2].copy_from_slice(&[0, 14]);
        octets[2..6].copy_from_slice(&(n as u32 - 6).to_be_bytes());
        octets
    };
    let most = later(RECORD_MAX);
    let read = decode(&most).unwrap();
    assert_eq!(encode(&read).unwrap(), most);
    let over = later(RECORD_MAX + 1);
    assert_eq!(decode(&over), Err(RecordError::Length));
    let over = Entry::Unknown_ {
        tag: 14,
        octets: Bytes::Borrowed(&over[6..]),
    };
    assert_eq!(encode(&over), Err(RecordError::Length));
    // A part out of its bounds.
    let long = StaticPolicy {
        name: Str::Borrowed(&text[..256]),
        ..policy()
    };
    assert_eq!(encode(&Entry::Policy(long)), Err(RecordError::Malformed));
}

/// The bounds of `aspis.tree`'s answers are this crate's (C30a): a signed
/// root's, a proof's, and one that takes a node's record with its key, its
/// proof and 19 groups.
#[test]
fn the_readers_interface_takes_them() {
    use aspis_interfaces::aspis::tree::v1::consts as tree;
    #[cfg(feature = "root")]
    assert_eq!(tree::MAX_ROOT as usize, aspis_tree::root::MAX_LEN);
    assert_eq!(tree::MAX_PROOF as usize, aspis_tree::proof::MAX_LEN);
    let with = |n: u64| {
        let groups: Vec<_> = (0..n).map(|n| group(2 + n).octets()).collect();
        let record = PrincipalRecord {
            groups: Seq::Slice(&groups),
            genesis_proof: Some(hash_of(&[9; 32])),
            ..node_record()
        };
        encode(&Entry::Principal(record)).unwrap().len()
    };
    let most = tree::MAX_PROVED as usize;
    assert!(with(19) <= most, "{}", with(19));
    assert!(with(20) > most, "{}", with(20));
}
