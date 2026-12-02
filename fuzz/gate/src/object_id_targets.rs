// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The object ID text form's target, `object-id-text` (ADR 0070, rule 2;
//! ADR 0068, rule 4; C09).
//!
//! The text form is a trust-boundary parser: call targets, error
//! references, JSON `id` strings, Cedar entity UIDs and SPIFFE IDs carry
//! it from outside. The target reads its input three ways:
//!
//! - as an ID's text, through [`ObjectId::parse_text`], and as an
//!   authority's UUID string, through [`Uuid::parse_text`], each held to
//!   `grammars/object-id.abnf` and to the first fault found apart
//!   ([`oracle::text_fault`]), with an accepted text written back the
//!   same;
//! - as binary: its first 32 octets, zero-padded, are an ID whose text
//!   must read back to it, and, when there are 64, a second ID whose
//!   order against the first the texts must keep (ADR 0001, rule 2);
//! - and every ID it reads or builds goes through the class registry and
//!   the well-known table's lookups (ADR 0070, rules 3 and 5).

use aspis_object_id::{
    Class, ObjectId, TextError, TextErrorKind, Uuid,
    class::REGISTRY,
    well_known::{self, Authority},
};

use crate::{
    oracle::{self, ID_FORM, UUID_FORM},
    seeds,
};

kinds! {
    /// The kinds `object-id-text` reaches: an ID's text that parses, each
    /// [`TextErrorKind`] of the ID parser, and the same for the UUID
    /// parser.
    pub const TEXT_KINDS = ["ok", "uuid-ok"];
    fn id_kind(k: TextErrorKind) {
        TextErrorKind::Length => "length",
        TextErrorKind::Uppercase => "uppercase",
        TextErrorKind::NotHexDigit => "not-hex-digit",
        TextErrorKind::MissingHyphen => "missing-hyphen",
    }
    fn uuid_kind(k: TextErrorKind) {
        TextErrorKind::Length => "uuid-length",
        TextErrorKind::Uppercase => "uuid-uppercase",
        TextErrorKind::NotHexDigit => "uuid-not-hex-digit",
        TextErrorKind::MissingHyphen => "uuid-missing-hyphen",
    }
}

/// The renderer the round trips hold the parser to: the crate's own
/// [`ObjectId::to_text`].
fn render(id: &ObjectId) -> Vec<u8> {
    id.to_text().to_vec()
}

/// An accepted ID's text: it is exactly what [`ObjectId::to_text`] and
/// `Display` write, and its fields read back from the octets where ADR
/// 0001 puts them.
fn accepted_id(input: &[u8], id: &ObjectId) {
    assert_eq!(&id.to_text()[..], input, "an accepted text writes back");
    assert_eq!(id.to_string().as_bytes(), input, "Display writes the text");
    assert_eq!(
        format!("{id:?}"),
        format!("ObjectId({id})"),
        "Debug wraps the text"
    );
    let o = id.octets();
    assert_eq!(&id.authority().octets()[..], &o[..16]);
    assert_eq!(
        id.sequence().to_be_bytes(),
        [o[16], o[17], o[18], o[19], o[20], o[21], o[22], o[23]]
    );
    assert_eq!(id.version(), o[24]);
    assert_eq!(id.class().0.to_be_bytes(), [o[25], o[26]]);
    assert_eq!(&id.random().octets()[..], &o[27..]);
    assert_eq!(
        ObjectId::from_parts(
            id.authority(),
            id.sequence(),
            id.version(),
            id.class(),
            id.random()
        ),
        *id,
        "the fields make the same ID"
    );
}

/// An accepted UUID string: it writes back the same, through `to_text`
/// and `Display`.
fn accepted_uuid(input: &[u8], u: &Uuid) {
    assert_eq!(&u.to_text()[..], input, "an accepted UUID writes back");
    assert_eq!(u.to_string().as_bytes(), input, "Display writes the UUID");
}

/// Runs both parsers on `input` with their checks, and returns what they
/// gave.
fn run(input: &[u8]) -> (Result<ObjectId, TextError>, Result<Uuid, TextError>) {
    let id = ObjectId::parse_text(input);
    let uuid = Uuid::parse_text(input);
    // Deterministic, and `FromStr` is the same parser.
    assert_eq!(id, ObjectId::parse_text(input));
    assert_eq!(uuid, Uuid::parse_text(input));
    if let Ok(s) = core::str::from_utf8(input) {
        assert_eq!(s.parse::<ObjectId>(), id, "FromStr reads as parse_text");
        assert_eq!(s.parse::<Uuid>(), uuid, "FromStr reads as parse_text");
    }
    // Each refusal names the first fault ("The gate for each target",
    // item 4), and its message renders.
    oracle::check_text_fault(&ID_FORM, input, id.map(|_| ()));
    oracle::check_text_fault(&UUID_FORM, input, uuid.map(|_| ()));
    match &id {
        Ok(v) => accepted_id(input, v),
        Err(e) => assert!(!e.to_string().is_empty()),
    }
    match &uuid {
        Ok(u) => accepted_uuid(input, u),
        Err(e) => assert!(!e.to_string().is_empty()),
    }
    (id, uuid)
}

/// The registry's and the table's lookups on any ID: they never panic,
/// and what they give is consistent with the ID and with each other
/// (ADR 0070, rules 3 to 6).
fn explore(id: &ObjectId) {
    // The class registry: a registered name reads back to its class, and
    // the ranges are the numbers'.
    let class = id.class();
    if let Some(name) = class.name() {
        assert_eq!(Class::from_name(name), Some(class));
    }
    assert_eq!(class.is_system(), (0x0001..=0x00ff).contains(&class.0));
    assert_eq!(class.is_platform(), (0x0100..=0x01ff).contains(&class.0));

    // The authority's shape, and the version 8 UUID made from it as from
    // a hash, which keeps every bit but the version's and the variant's.
    // Read from the octets, not from the crate's own predicates: version 8
    // is octet 6's high nibble, and RFC 9562's variant is binary 10 in
    // octet 8's top bits (RFC 9562, sections 4.1 and 4.2).
    let a = id.authority();
    let o = a.octets();
    assert_eq!(a.version(), o[6] >> 4);
    assert_eq!(a.is_rfc9562_variant(), o[8] >> 6 == 0b10);
    assert_eq!(a.is_v8(), o[6] >> 4 == 8 && o[8] >> 6 == 0b10);
    let v8 = Uuid::v8_from_hash(a.as_octets());
    assert!(v8.is_v8());
    for (i, (x, y)) in a.octets().iter().zip(v8.octets()).enumerate() {
        let kept = match i {
            6 => 0x0f,
            8 => 0x3f,
            _ => 0xff,
        };
        assert_eq!(x & kept, y & kept, "v8_from_hash changed octet {i}");
    }

    // A well-known number has exactly one row, which says what it names.
    let seq = id.sequence();
    assert_eq!(id.is_well_known(), seq < ObjectId::FIRST_MINTED);
    let Ok(n) = u16::try_from(seq) else {
        return;
    };
    let row = well_known::lookup(n);
    assert!(row.first <= n && n <= row.last, "row of {n:#06x}");
    assert_eq!(well_known::name_of(n), row.name);
    if let Some(name) = row.name {
        assert_eq!(well_known::number_of(name), Some(row.first));
    }
    assert_eq!(
        well_known::interface(n).is_some(),
        well_known::is_interface_number(n)
    );
    // The reserved and node IDs of `n` come from the table: the class is
    // the row's, never the caller's, the random field is 0 and the
    // version 1 (rules 5 and 6).
    let reserved = well_known::reserved(n);
    assert_eq!(
        reserved.is_some(),
        row.authority == Some(Authority::Reserved) && row.class.is_some()
    );
    let node = well_known::node(a, n);
    assert_eq!(
        node.is_some(),
        row.authority == Some(Authority::Node) && row.class.is_some() && a.is_v8()
    );
    for (w, authority) in [(reserved, well_known::RESERVED_AUTHORITY), (node, a)] {
        if let Some(w) = w {
            assert_eq!(w.authority(), authority);
            assert_eq!(w.sequence(), seq);
            assert_eq!(w.version(), ObjectId::VERSION_1);
            assert_eq!(Some(w.class()), row.class);
            assert_eq!(w.random(), aspis_object_id::Random::ZERO);
        }
    }
}

/// The first 32 octets of `input` from `at`, zero-padded, as an ID.
fn binary_id(input: &[u8], at: usize) -> ObjectId {
    let mut o = [0u8; ObjectId::LEN];
    let part = input.get(at..).unwrap_or_default();
    let n = part.len().min(ObjectId::LEN);
    o[..n].copy_from_slice(&part[..n]);
    ObjectId::from_octets(o)
}

/// `object-id-text`: both text parsers on any input, and the text form
/// of the input's octets.
pub fn text(input: &[u8]) {
    let (id, _) = run(input);
    // Agreement with grammars/object-id.abnf ("The gate for each
    // target", item 3), as an ID's text and as an authority's.
    oracle::check_text_agreement(&ID_FORM, input, |i| ObjectId::parse_text(i).is_ok());
    oracle::check_text_agreement(&UUID_FORM, input, |i| Uuid::parse_text(i).is_ok());
    // The input's octets as IDs: the round trip through the text (item
    // 2), and the order the text keeps.
    let a = binary_id(input, 0);
    oracle::check_id_round_trip(&a, render);
    explore(&a);
    if input.len() >= 2 * ObjectId::LEN {
        let b = binary_id(input, ObjectId::LEN);
        oracle::check_id_order(&a, &b, render);
        explore(&b);
    }
    if let Ok(id) = id {
        explore(&id);
    }
}

/// The kinds an input reaches in `object-id-text`: one from each parser.
pub fn text_kinds(input: &[u8]) -> Vec<&'static str> {
    let (id, uuid) = run(input);
    vec![
        id.map_or_else(|e| id_kind(e.kind), |_| "ok"),
        uuid.map_or_else(|e| uuid_kind(e.kind), |_| "uuid-ok"),
    ]
}

/// A version 8 authority for the seeds: the node authority of
/// `grammars/object-id.vectors`' node object.
const NODE_AUTHORITY: &str = "34f23246-5b0d-8c23-8276-172c1e4d02b9";

/// `object-id-text`'s generated seeds: every vector line of
/// `grammars/object-id.vectors`; the text of each well-known ID the table
/// gives, under the reserved authority and a node's; the Nil and Max
/// UUIDs and the UUID faults no vector reaches; texts one octet short and
/// long, and the longest input; and pairs of binary IDs, each in either
/// order, whose texts first differ in a high nibble, in a low nibble and
/// in the last octet.
pub fn text_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out = seeds::octets_of("object-id");
    let mut add = |name: String, bytes: Vec<u8>| out.push((name, bytes));

    let node: Uuid = NODE_AUTHORITY.parse().expect("a UUID string");
    for row in well_known::TABLE {
        let n = row.first;
        if let Some(id) = well_known::reserved(n) {
            add(format!("reserved-{n:04x}"), render(&id));
        }
        if let Some(id) = well_known::node(node, n) {
            add(format!("node-{n:04x}"), render(&id));
        }
    }
    for (name, id) in [
        ("rpc", well_known::rpc()),
        ("catalog", well_known::catalog()),
        ("entropy-service", well_known::entropy_service()),
        ("memory-server", well_known::memory_server()),
        ("key-service", well_known::key_service()),
    ] {
        add(name.into(), render(&id));
    }
    // A minted ID of each registered class.
    for &(class, name) in REGISTRY {
        let id = ObjectId::from_parts(
            node,
            ObjectId::FIRST_MINTED,
            ObjectId::VERSION_1,
            class,
            aspis_object_id::Random::from_octets([1, 2, 3, 4, 5]),
        );
        add(format!("class-{}", name.replace('_', "-")), render(&id));
    }

    // The UUID parser's own faults, at its length.
    let max = Uuid::MAX.to_text();
    add("uuid-nil".into(), Uuid::NIL.to_text().to_vec());
    add("uuid-max".into(), max.to_vec());
    let mut bad = max;
    bad[0] = b'g';
    add("uuid-not-hex-digit".into(), bad.to_vec());
    let mut bad = max;
    bad[8] = b'f';
    add("uuid-missing-hyphen".into(), bad.to_vec());

    // One octet short and long, and the longest input `max_len` allows:
    // an ID's text followed by the rest of the limit.
    let rpc = render(&well_known::rpc());
    add("len-71".into(), rpc[..ObjectId::TEXT_LEN - 1].to_vec());
    add("len-73".into(), [&rpc[..], b"0"].concat());
    let max_len = crate::OBJECT_ID_TEXT.max_len;
    let mut long = rpc.clone();
    long.resize(max_len, b'0');
    add("max-len".into(), long);

    // Binary pairs: 64 octets, two IDs, in either order.
    for (name, at, low) in [("high", 7, 0x10), ("low", 20, 0x01), ("last", 31, 0x01)] {
        let a = [0x5au8; ObjectId::LEN];
        let mut b = a;
        b[at] += low;
        add(format!("order-{name}-up"), [a, b].concat());
        add(format!("order-{name}-down"), [b, a].concat());
    }
    out
}
