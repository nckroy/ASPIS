// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The authorization tree's reference model (C27; ADR 0084), which
//! [`crate::tree_targets`] holds `aspis-tree` to.
//!
//! It is written from the record's text, slow and plain. It takes nothing
//! from `aspis-tree`, nor SHA3-256 from `aspis-crypto`, which the library
//! hashes with: the hash here is libcrux's. So a fault that both have is
//! two faults. `tests/tree.rs` holds the model to `golden.txt`, whose
//! results `tools/ci/check-tree-golden.py` works out on its own, and checks
//! that this file names neither crate.

/// A SHA3-256 hash.
pub type Digest = [u8; 32];
/// A path: the tree's number, then the key (rule 1).
pub type PathOctets = [u8; 33];

fn sha3_256(parts: &[&[u8]]) -> Digest {
    libcrux_sha3::sha256(&parts.concat())
}

/// H(kind ‖ parts) (rule 3).
fn h(kind: u8, parts: &[&[u8]]) -> Digest {
    sha3_256(&[b"aspis.tree/1", &[kind], &parts.concat()])
}

/// A record's hash (kind `04`).
pub fn record_hash(record: &[u8]) -> Digest {
    h(4, &[record])
}

/// The hash of a root's body, which names the root (kind `05`).
pub fn body_hash(body: &[u8]) -> Digest {
    h(5, &[body])
}

/// A signing key's ID (kind `06`).
pub fn key_id(public_key: &[u8]) -> Digest {
    h(6, &[&ALGORITHM, public_key])
}

/// derived(tree, kind, input) (rule 4).
fn derived(tree: u8, kind: u8, input: &[u8]) -> Digest {
    h(7, &[&[tree, kind], input])
}

/// A part of an entry of the audit log: 1 what, or 2 who (kind `09`).
pub fn audit_part(part: u8, salt: &[u8; 16], octets: &[u8]) -> Digest {
    h(9, &[&[part], salt, octets])
}

/// A link of the audit log, from the link before it and its parts' hashes
/// (kind `08`).
pub fn audit_link(kind: u8, number: u64, previous: &Digest, parts: [&Digest; 2]) -> Digest {
    let number = number.to_be_bytes();
    h(8, &[&[kind], &number, previous, parts[0], parts[1]])
}

/// Bit `n` of an octet string. Bit 0 is the first octet's highest.
fn bit(octets: &[u8], n: usize) -> bool {
    octets[n / 8] & (0x80 >> (n % 8)) != 0
}

/// How many leading bits two paths share.
fn common(a: &PathOctets, b: &PathOctets) -> usize {
    (0..264).find(|&n| bit(a, n) != bit(b, n)).unwrap_or(264)
}

/// A prefix as it is written: the first `bits` bits, then zeros.
fn cut(path: &PathOctets, bits: usize) -> PathOctets {
    let mut out = [0; 33];
    for n in (0..bits).filter(|&n| bit(path, n)) {
        out[n / 8] |= 0x80 >> (n % 8);
    }
    out
}

/// Whether a prefix of `bits` bits is written with a bit set after its end.
fn padded(prefix: &[u8], bits: usize) -> bool {
    (bits..264).any(|n| bit(prefix, n))
}

// ---- Trees and proofs (rules 2, 3 and 8) -------------------------------

/// What is at a place of a tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Item {
    /// A record's hash, at a path.
    Leaf(PathOctets, Digest),
    /// A revoked prefix: its length in octets, itself, and the epoch.
    Marker(u8, PathOctets, u64),
}

impl Item {
    fn place(&self) -> &PathOctets {
        match self {
            Self::Leaf(place, _) | Self::Marker(_, place, _) => place,
        }
    }
}

/// What a tree says about a path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer {
    /// A record with this hash is there.
    Present(Digest),
    /// A marker covers it: its length in octets, and its epoch.
    Revoked(u8, u64),
    /// Nothing is there.
    Absent,
}

/// A part of a tree with something in it.
enum Part {
    Item(Item),
    Branch {
        bit: usize,
        prefix: PathOctets,
        /// The halves, with their hashes: the one whose bit is 0, then the
        /// one whose bit is 1.
        halves: Box<[(Digest, Part); 2]>,
    },
}

/// A tree that doesn't change, from its items.
pub struct Tree {
    /// Its items, in path order.
    pub items: Vec<Item>,
    top: Option<(Digest, Part)>,
}

impl Tree {
    /// The tree of `items`, in any order. Nothing may lie under a marker.
    pub fn new(mut items: Vec<Item>) -> Self {
        items.sort_by_key(|i| *i.place());
        let top = (!items.is_empty()).then(|| part(&items));
        Self { items, top }
    }

    /// The tree's root.
    pub fn root(&self) -> Digest {
        self.top
            .as_ref()
            .map_or_else(|| h(3, &[]), |(hash, _)| *hash)
    }

    /// What it says about a path, from its items alone.
    pub fn answer(&self, path: &PathOctets) -> Answer {
        for item in &self.items {
            match item {
                Item::Leaf(at, record) if at == path => return Answer::Present(*record),
                Item::Marker(len, prefix, epoch)
                    if path[..usize::from(*len)] == prefix[..usize::from(*len)] =>
                {
                    return Answer::Revoked(*len, *epoch);
                }
                _ => {}
            }
        }
        Answer::Absent
    }

    /// The one proof that fits the tree and a path.
    pub fn proof(&self, path: &PathOctets) -> Vec<u8> {
        let mut steps: Vec<u8> = Vec::new();
        let mut count = 0u16;
        let mut at = self.top.as_ref().map(|(_, part)| part);
        let end = loop {
            match at {
                None => break vec![0],
                Some(Part::Item(Item::Leaf(leaf, record))) => {
                    break if leaf == path {
                        [&[1], &record[..]].concat()
                    } else {
                        [&[3], &leaf[..], record].concat()
                    };
                }
                Some(Part::Item(Item::Marker(len, prefix, epoch))) => {
                    break if common(path, prefix) >= 8 * usize::from(*len) {
                        [&[2, *len], &epoch.to_be_bytes()[..]].concat()
                    } else {
                        [&[4, *len], &prefix[..], &epoch.to_be_bytes()].concat()
                    };
                }
                Some(Part::Branch {
                    bit: b,
                    prefix,
                    halves,
                }) => {
                    let number = (*b as u16).to_be_bytes();
                    if common(path, prefix) < *b {
                        let [left, right] = &**halves;
                        break [&[5], &number[..], prefix, &left.0, &right.0].concat();
                    }
                    let side = usize::from(bit(path, *b));
                    steps.extend(number);
                    steps.extend(halves[1 - side].0);
                    count += 1;
                    at = Some(&halves[side].1);
                }
            }
        };
        [&[1], &count.to_be_bytes()[..], &steps, &end].concat()
    }
}

/// The part of a tree that holds these items, sorted, one or more (rule 3).
fn part(items: &[Item]) -> (Digest, Part) {
    if let [item] = items {
        let hash = match item {
            Item::Leaf(path, record) => h(0, &[path, record]),
            Item::Marker(len, prefix, epoch) => h(2, &[&[*len], prefix, &epoch.to_be_bytes()]),
        };
        return (hash, Part::Item(*item));
    }
    // Sorted, so the first and the last differ first.
    let (first, last) = (items[0].place(), items[items.len() - 1].place());
    let b = common(first, last);
    let split = items.partition_point(|i| !bit(i.place(), b));
    let halves = [part(&items[..split]), part(&items[split..])];
    let prefix = cut(first, b);
    let hash = h(
        1,
        &[
            &(b as u16).to_be_bytes(),
            &prefix,
            &halves[0].0,
            &halves[1].0,
        ],
    );
    let halves = Box::new(halves);
    (
        hash,
        Part::Branch {
            bit: b,
            prefix,
            halves,
        },
    )
}

/// Whether the octets have the layout of a proof up to an end `04` or `05`
/// whose prefix has a bit set after its end: the one fault of form that
/// `grammars/authorization-tree.abnf` can't write. What follows the prefix
/// isn't looked at.
pub fn proof_padded(octets: &[u8]) -> bool {
    let end = || {
        let steps = usize::from(u16::from_be_bytes([*octets.get(1)?, *octets.get(2)?]));
        let end = octets.get(3 + 34 * steps..)?;
        let (bits, at) = match *end.first()? {
            4 => (8 * usize::from(*end.get(1)?), 2),
            5 => (
                usize::from(u16::from_be_bytes([*end.get(1)?, *end.get(2)?])),
                3,
            ),
            _ => return None,
        };
        Some((bits, end.get(at..at + 33)?))
    };
    end().is_some_and(|(bits, prefix)| padded(prefix, bits))
}

// ---- Keys and what may be marked (rules 4 and 5) -----------------------

/// The reserved authority, RFC 9562's Max UUID (ADR 0070, rule 4).
const RESERVED: [u8; 16] = [0xff; 16];

fn zeros(octets: &[u8]) -> bool {
    octets.iter().all(|&o| o == 0)
}

/// What a path's key is about (rule 4's table).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Realm,
    TokenKey,
    RealmSettings,
    NodeSettings,
    Head,
    /// A grant, and its depth: 1 to 3.
    Grant(u8),
    Principal,
    Template,
    Policy,
    Schema,
    Issuer,
    Certificate,
}

/// What the path's key is about, or None in no row of the table.
pub fn kind(path: &PathOctets) -> Option<Kind> {
    let key = &path[1..];
    match path[0] {
        0 => match (key[0], key[1]) {
            (1, _) => zeros(&key[1..]).then_some(Kind::Realm),
            (2, 1..=4) => zeros(&key[2..]).then_some(Kind::TokenKey),
            (3, _) => zeros(&key[1..]).then_some(Kind::RealmSettings),
            // The node's authority, whatever it is.
            (4, _) => zeros(&key[17..]).then_some(Kind::NodeSettings),
            _ => None,
        },
        1 => {
            let (first, second, third) = (&key[25..28], &key[28..30], &key[30..32]);
            if key[24] == 0 {
                return zeros(&key[25..]).then_some(Kind::Head);
            }
            match (zeros(first), zeros(second), zeros(third)) {
                (false, true, true) => Some(Kind::Grant(1)),
                (false, false, true) => Some(Kind::Grant(2)),
                (false, false, false) => Some(Kind::Grant(3)),
                _ => None,
            }
        }
        2 => Some(Kind::Principal),
        3 => match key[0] {
            1 => Some(Kind::Template),
            2 => Some(Kind::Policy),
            3 => Some(Kind::Schema),
            _ => None,
        },
        4 if zeros(&key[12..16]) => zeros(&key[16..]).then_some(Kind::Issuer),
        4 => Some(Kind::Certificate),
        _ => None,
    }
}

/// Whether a writer may mark this prefix of `len` octets (rule 5's table).
fn may_mark(len: u8, prefix: &PathOctets) -> bool {
    let reserved = prefix[1..17] == RESERVED;
    match (prefix[0], len) {
        (1 | 2, 17) => !reserved,
        (1, 25) => !reserved,
        // A reserved object's last generation isn't marked either.
        (1, 26) => prefix[25] != 0 && !(reserved && prefix[25] == 255),
        (1, 29) => kind(prefix) == Some(Kind::Grant(1)),
        (1, 31) => kind(prefix) == Some(Kind::Grant(2)),
        (1, 33) => kind(prefix) == Some(Kind::Grant(3)),
        (4, 13) => true,
        (4, 17) => !zeros(&prefix[13..17]),
        (0 | 2 | 3 | 4, 33) => {
            let used_again = [
                Kind::Issuer,
                Kind::TokenKey,
                Kind::RealmSettings,
                Kind::NodeSettings,
            ];
            kind(prefix).is_some_and(|k| !used_again.contains(&k))
        }
        _ => false,
    }
}

// ---- Stored nodes (crates/tree/src/node.rs, its table) -----------------

/// What a stored node holds, read by offset.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stored {
    /// The node's hash (rule 3).
    pub hash: Digest,
    /// Of a marker, whether a writer may mark its prefix (rule 5).
    pub may_mark: Option<bool>,
}

/// The node stored in these octets, or None if they aren't one's.
pub fn stored(s: &[u8; 128]) -> Option<Stored> {
    let bits = usize::from(u16::from_be_bytes([s[2], s[3]]));
    let len = u32::from_be_bytes([s[4], s[5], s[6], s[7]]);
    let place: PathOctets = s[8..41].try_into().ok()?;
    if s[1] != 1 || !zeros(&s[41..48]) || place[0] > 15 {
        return None;
    }
    let (first, second) = (&s[48..80], &s[80..112]);
    match s[0] {
        1 => {
            let right = (4..=263).contains(&bits) && len == 0 && !padded(&place, bits);
            let hash = h(1, &[&s[2..4], &place, first, second]);
            right.then_some(Stored {
                hash,
                may_mark: None,
            })
        }
        2 => {
            let unused = bits == 0 && zeros(second) && zeros(&s[120..]);
            (unused && len <= 65_536).then(|| Stored {
                hash: h(0, &[&place, first]),
                may_mark: None,
            })
        }
        3 => {
            let unused = len == 0 && zeros(&s[48..112]) && zeros(&s[120..]);
            let whole = bits % 8 == 0 && (16..=264).contains(&bits);
            let right = unused && whole && !zeros(&s[112..120]) && !padded(&place, bits);
            right.then(|| {
                let octets = (bits / 8) as u8;
                Stored {
                    hash: h(2, &[&[octets], &place, &s[112..120]]),
                    may_mark: Some(may_mark(octets, &place)),
                }
            })
        }
        _ => None,
    }
}

// ---- Records (rules 9 and 10) ------------------------------------------

/// Reads fields from the front of a record that the grammar has taken, so
/// nothing can be missing.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (now, rest) = self.0.split_at(n);
        self.0 = rest;
        now
    }

    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }

    fn u16(&mut self) -> u16 {
        u16::from_be_bytes(self.take(2).try_into().unwrap())
    }

    fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.take(4).try_into().unwrap())
    }

    fn u64(&mut self) -> u64 {
        u64::from_be_bytes(self.take(8).try_into().unwrap())
    }

    /// Octets after their length: a text's or a byte string's.
    fn long(&mut self) -> &'a [u8] {
        let n = self.u32() as usize;
        self.take(n)
    }

    fn option<T>(&mut self, value: impl FnOnce(&mut Self) -> T) -> Option<T> {
        (self.u8() == 1).then(|| value(self))
    }

    /// Seconds and nanoseconds.
    fn date(&mut self) -> (i64, u32) {
        (self.u64() as i64, self.u32())
    }

    /// The tail that ends an open struct: a count, then each optional or
    /// later field that is there, as its tag and its octets.
    fn tail(&mut self) -> Vec<(u16, &'a [u8])> {
        let n = self.u32();
        (0..n).map(|_| (self.u16(), self.long())).collect()
    }

    /// A list of IDs.
    fn ids(&mut self) -> Vec<&'a [u8]> {
        let n = self.u32();
        (0..n).map(|_| self.take(32)).collect()
    }
}

/// The class `group` in an ID (ADR 0070, rule 3).
fn is_group(id: &[u8]) -> bool {
    id[25..27] == [0x00, 0x0d]
}

/// The class `node` in an ID (ADR 0070, rule 3).
fn is_node(id: &[u8]) -> bool {
    id[25..27] == [0x00, 0x01]
}

/// The object of a node itself (ADR 0070, rules 3 to 5): its number, its
/// version, its class and no random octets, under an authority that is made
/// from a key: a UUID of version 8 in RFC 9562's variant.
fn is_nodes_object(id: &[u8]) -> bool {
    let own = [0, 0, 0, 0, 0, 0, 0xf0, 0, 1, 0, 1, 0, 0, 0, 0, 0];
    id[16..] == own && id[6] >> 4 == 8 && id[8] >> 6 == 0b10
}

/// A node's or a person's friendly name (ADR 0078, rule 2): 1 to 63
/// lowercase letters, digits and hyphens, with no hyphen at an end, and not
/// in the form of a UUID.
fn is_node_name(name: &[u8]) -> bool {
    let hyphen = |at: usize| name[at] == b'-';
    let hyphens: Vec<_> = (0..name.len()).filter(|at| hyphen(*at)).collect();
    let digits = |c: &u8| matches!(c, b'0'..=b'9' | b'a'..=b'f' | b'-');
    let uuid = name.len() == 36 && hyphens == [8, 13, 18, 23] && name.iter().all(digits);
    (1..=63).contains(&name.len())
        && name
            .iter()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'z' | b'-'))
        && !hyphen(0)
        && !hyphen(name.len() - 1)
        && !uuid
}

/// The ID of the node object of a node with this genesis key: its number is
/// 0xf000, its version 1, its class `node` and its random field 0 (ADR
/// 0070, rules 5 and 6).
fn node_id(key: &[u8]) -> Vec<u8> {
    let rest = [0, 0, 0, 0, 0, 0, 0xf0, 0, 1, 0, 1, 0, 0, 0, 0, 0];
    [node_authority(key), rest].concat()
}

/// The authority of a node with this genesis key (ADR 0070, rule 8).
fn node_authority(key: &[u8]) -> [u8; 16] {
    let mut frame = Vec::new();
    for field in [&b"aspis.authority/1"[..], b"node", &ALGORITHM, key] {
        frame.extend((field.len() as u32).to_be_bytes());
        frame.extend(field);
    }
    let mut out: [u8; 16] = sha3_256(&[&frame])[..16].try_into().unwrap();
    out[6] = out[6] & 0x0f | 0x80;
    out[8] = out[8] & 0x3f | 0x80;
    out
}

/// The week a certificate expires in, if a key can hold it.
fn week(seconds: i64) -> Option<[u8; 4]> {
    let week = u32::try_from(seconds.div_euclid(604_800)).ok()?;
    (week != 0).then_some(week.to_be_bytes())
}

/// The first `n` octets after a tree's number, then zeros.
fn key_path(tree: u8, parts: &[&[u8]]) -> PathOctets {
    let mut out = [0; 33];
    out[0] = tree;
    let key = parts.concat();
    out[1..1 + key.len()].copy_from_slice(&key);
    out
}

/// The path that a record belongs at, if its octets say, given one that
/// the grammar has taken. `hint` gives what the record can't: a grant's
/// generation and levels.
pub fn own_path(record: &[u8], hint: &PathOctets) -> Option<PathOctets> {
    let mut f = Fields(record);
    let arm = f.u16();
    f.u32();
    Some(match arm {
        1 => key_path(0, &[&[1]]),
        2 => key_path(1, &[&f.take(32)[..24]]),
        3 => key_path(1, &[&f.take(32)[..24], &hint[25..]]),
        4 | 5 => key_path(2, &[f.take(32)]),
        6 => key_path(3, &[&[1], &record_hash(record)[..31]]),
        7 => key_path(3, &[&[2], &derived(3, 2, f.long())[..31]]),
        // The interface, then the major version.
        8 => key_path(3, &[&[3], &derived(3, 3, f.take(34))[..31]]),
        9 => key_path(4, &[&derived(4, 0, f.take(32))[..12]]),
        10 => {
            let issuer = derived(4, 0, f.take(32));
            let serial = f.take(16);
            f.take(3 * 32 + 12);
            key_path(4, &[&issuer[..12], &week(f.date().0)?, serial])
        }
        11 => key_path(0, &[&[2], f.take(1)]),
        12 => key_path(0, &[&[3]]),
        // The authority of the node's object.
        13 => key_path(0, &[&[4], &f.take(32)[..16]]),
        _ => return None,
    })
}

/// Every fault that rule 10 finds in a record at a path, by the names of
/// [`crate::tree_targets::RECORD_KINDS`], given a record that the grammar
/// has taken. It belongs there if there are none.
pub fn record_faults(path: &PathOctets, record: &[u8]) -> Vec<&'static str> {
    let mut faults = Vec::new();
    let mut need = |right: bool, fault| {
        if !right {
            faults.push(fault);
        }
    };
    let mut f = Fields(record);
    let arm = f.u16();
    f.u32();
    let kind = kind(path);
    let at = match arm {
        1 => kind == Some(Kind::Realm),
        2 => kind == Some(Kind::Head),
        3 => matches!(kind, Some(Kind::Grant(_))),
        4 | 5 => kind == Some(Kind::Principal),
        6 => kind == Some(Kind::Template),
        7 => kind == Some(Kind::Policy),
        8 => kind == Some(Kind::Schema),
        9 => kind == Some(Kind::Issuer),
        10 => kind == Some(Kind::Certificate),
        11 => kind == Some(Kind::TokenKey),
        12 => kind == Some(Kind::RealmSettings),
        13 => kind == Some(Kind::NodeSettings),
        _ => {
            need(false, "unknown");
            kind.is_some()
        }
    };
    // Its own path is where it belongs, but for what only the path says.
    let placed = arm > 13 || own_path(record, path) == Some(*path);
    need(at && placed, "place");
    let good = |(_, nanos): (i64, u32)| nanos < 1_000_000_000;
    match arm {
        1 => {
            f.take(32);
            need(!f.long().is_empty(), "name");
            // Seconds, then days (rule 9).
            need((120..=86_400).contains(&f.u32()), "staleness");
            need(f.u32() >= 7, "keep-log");
            let tail = f.tail();
            let key = tail.iter().find(|(tag, _)| *tag == 5);
            // The key has a length of its own.
            let right = key.is_none_or(|(_, key)| Fields(key).long().len() == 1_216);
            need(right, "emergency-key");
            let node = tail.iter().find(|(tag, _)| *tag == 6);
            let right = node.is_none_or(|(_, id)| is_node(id) && id[..16] != RESERVED);
            need(right, "founding-node");
        }
        2 => {
            f.take(64);
            need(f.u8() != 0, "generation");
            need(f.u32() <= 16_777_215, "level");
        }
        3 => {
            f.take(32);
            need(!zeros(f.take(32)), "grantee");
            f.take(64);
            need(f.u64() != 0, "epoch");
            let passes = f.u8();
            if let Some(Kind::Grant(depth)) = kind {
                need(u32::from(depth) + u32::from(passes) <= 3, "passes");
            }
            f.u16();
            let tail = f.tail();
            let expires = tail.iter().find(|(tag, _)| *tag == 8);
            need(
                expires.is_none_or(|(_, date)| good(Fields(date).date())),
                "date",
            );
        }
        4 | 5 => {
            let id = f.take(32);
            need(id[..16] != RESERVED, "reserved");
            let both = if arm == 4 { f.u16() } else { 0 };
            let (what, state) = (both >> 8, both & 0xff);
            // Person, service, node and external.
            let known = (1..=4).contains(&what);
            need(
                is_group(id) == (arm == 5) && (!known || is_node(id) == (what == 3)),
                "class",
            );
            if arm == 5 {
                need(!f.long().is_empty(), "name");
            }
            let groups = f.ids();
            need(
                groups.windows(2).all(|w| w[0] < w[1])
                    && groups.iter().all(|g| is_group(g) && *g != id),
                "groups",
            );
            let tail = if arm == 4 { f.tail() } else { Vec::new() };
            let field = |tag| tail.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v);
            if let Some(expires) = field(9) {
                // Active and suspended.
                need(state != 2 && state != 3, "expires");
                need(good(Fields(expires).date()), "date");
            }
            if known {
                need(field(5).is_some() == (what == 4), "issuer");
                let right = if what == 3 {
                    // The key has a length of its own.
                    field(6).is_some_and(|k| {
                        let key = Fields(k).long();
                        key.len() == 2350 && node_id(key) == id
                    })
                } else {
                    field(6).is_none() && field(7).is_none()
                };
                need(right, "genesis-key");
                // A person has kind 1, and a node 3.
                let right = field(8)
                    .is_none_or(|n| matches!(what, 1 | 3) && is_node_name(Fields(n).long()));
                need(right, "node-name");
                // A person's own time until the lock: a minute to an hour.
                let right =
                    field(10).is_none_or(|n| what == 1 && (60..=3_600).contains(&Fields(n).u32()));
                need(right, "lock");
            }
        }
        6 | 7 => need(!f.long().is_empty(), "name"),
        10 => {
            f.take(32 + 16 + 3 * 32);
            let (from, to) = (f.date(), f.date());
            need(good(from) && good(to), "date");
            need(from <= to, "order");
        }
        11 => {
            f.take(1);
            // The key has a length of its own.
            need(f.long().len() == 2_350, "token-key-length");
        }
        12 | 13 => {
            // Each setting's tag and bounds, in seconds, days or pieces.
            let bounds: &[(u16, u32, u32)] = if arm == 12 {
                &[
                    (1, 3_600, 2_592_000),
                    (2, 60, 3_600),
                    (3, 7, 3_650),
                    (4, 7, 3_650),
                ]
            } else {
                // A node's own object, and no other.
                need(is_nodes_object(f.take(32)), "place");
                &[(2, 1, 384), (3, 1, 384)]
            };
            let tail = f.tail();
            let right = bounds.iter().all(|&(tag, least, most)| {
                let value = tail.iter().find(|(t, _)| *t == tag);
                value.is_none_or(|(_, v)| (least..=most).contains(&Fields(v).u32()))
            });
            need(right, "settings");
        }
        _ => {}
    }
    faults
}

// ---- Signed roots (rules 11 and 12) ------------------------------------

/// `id-MLDSA65-RSA3072-PSS-SHA512`'s object identifier in DER.
pub const ALGORITHM: [u8; 10] = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x29];

/// A composite signature's length: ML-DSA-65's 3,309 octets, then
/// RSA-3072's 384.
pub const SIGNATURE_LEN: usize = 3_693;

/// The fields of a body.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Body {
    pub realm: Digest,
    pub generation: u32,
    pub key_id: Digest,
    pub epoch: u64,
    pub previous: Digest,
    pub tree: Digest,
    pub audit: Digest,
    pub date: Option<(i64, u32)>,
}

impl Body {
    /// The body's octets, 193 or 205.
    pub fn octets(&self) -> Vec<u8> {
        let mut out = [&b"ASPISTRT\x00\x01"[..], &ALGORITHM].concat();
        out.extend(self.realm);
        out.extend(self.generation.to_be_bytes());
        out.extend(self.key_id);
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.previous);
        out.extend(self.tree);
        out.extend(self.audit);
        out.push(self.date.is_some().into());
        if let Some((seconds, nanos)) = self.date {
            out.extend(seconds.to_be_bytes());
            out.extend(nanos.to_be_bytes());
        }
        out
    }

    /// The body that these octets start with, given octets that the
    /// grammar has taken as a `root-body` or a `signed-root`, and its
    /// length.
    pub fn read(octets: &[u8]) -> (Self, usize) {
        let mut f = Fields(&octets[20..]);
        let id = |f: &mut Fields<'_>| -> Digest { f.take(32).try_into().unwrap() };
        let body = Self {
            realm: id(&mut f),
            generation: f.u32(),
            key_id: id(&mut f),
            epoch: f.u64(),
            previous: id(&mut f),
            tree: id(&mut f),
            audit: id(&mut f),
            date: f.option(Fields::date),
        };
        (body, octets.len() - f.0.len())
    }
}

/// Whether these octets are a composite signature's (FIPS 204, algorithms
/// 21, 23 and 27): the ML-DSA-65 half's hint is packed as signing packs
/// it, and each of its response's numbers is in the range that verifying
/// asks for. Any 384 octets are an RSA signature's.
pub fn signature_form(octets: &[u8]) -> bool {
    if octets.len() != SIGNATURE_LEN {
        return false;
    }
    // The challenge's hash (48); the response, 5 polynomials of 256
    // numbers of 20 bits, the lowest bits first; the hint, 55 places and
    // then 6 counts.
    let (response, hint) = octets[48..3_309].split_at(5 * 640);
    let in_range = response.chunks(5).all(|c| {
        let c = c.iter().rev().fold(0u64, |n, &o| n << 8 | u64::from(o));
        // Each number is 2^19 less the response's, whose size is below
        // 2^19 - 196.
        [c & 0xf_ffff, c >> 20]
            .iter()
            .all(|n| n.abs_diff(1 << 19) < (1 << 19) - 196)
    });
    let (places, counts) = hint.split_at(55);
    let mut from = 0;
    for &to in counts {
        let to = usize::from(to);
        if to < from || to > 55 || !places[from..to].windows(2).all(|w| w[0] < w[1]) {
            return false;
        }
        from = to;
    }
    in_range && zeros(&places[from..])
}

/// How a follower takes a root, or why it doesn't (rule 12).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Order {
    First,
    Newer,
    Same,
    Realm,
    OldKey,
    Older,
    Fork,
    Forked,
}

/// The order of roots, as one node sees it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Follower {
    pub realm: Digest,
    /// The last root it took, and its hash.
    pub last: Option<(Body, Digest)>,
    pub forked: bool,
}

impl Follower {
    pub fn new(realm: Digest) -> Self {
        Self {
            realm,
            last: None,
            forked: false,
        }
    }

    /// Shows it a root whose signature is right.
    pub fn accept(&mut self, root: &Body) -> Order {
        let hash = body_hash(&root.octets());
        if root.realm != self.realm {
            return Order::Realm;
        }
        let order = match self.last {
            None => Order::First,
            Some((last, last_hash)) => {
                if root.generation < last.generation {
                    Order::OldKey
                } else if root.generation > last.generation {
                    Order::Newer
                } else if self.forked {
                    Order::Forked
                } else if hash == last_hash {
                    Order::Same
                } else if root.key_id != last.key_id
                    || root.epoch == last.epoch
                    || root.epoch.checked_sub(last.epoch) == Some(1) && root.previous != last_hash
                    || last.epoch.checked_sub(root.epoch) == Some(1) && last.previous != hash
                {
                    Order::Fork
                } else if root.epoch < last.epoch {
                    Order::Older
                } else {
                    Order::Newer
                }
            }
        };
        match order {
            Order::First | Order::Newer => {
                self.last = Some((*root, hash));
                self.forked = false;
            }
            Order::Fork => self.forked = true,
            _ => {}
        }
        order
    }
}
