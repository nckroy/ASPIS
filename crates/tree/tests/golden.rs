// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The golden vectors (ADR 0084, rule 13). `tools/ci/check-tree-golden.py`
//! recomputes the same file from the record's text, so three
//! implementations agree on it: the script, the library and the model
//! that the other tests use as their oracle.

mod common;

use std::{
    collections::BTreeMap,
    num::{NonZeroU8, NonZeroU32, NonZeroU64},
};

use abnf::{Context, Grammar, LoadOptions};
use aspis_crypto::hash::sha3_256;
use aspis_object_id::{ObjectId, Uuid};
use aspis_tree::{
    Addr, Answer, Builder, Change, Hash, Item, Key, Link, Node, Path, Prefix, Proof, RecordRef,
    Was, apply,
    hash::{self, AuditPart},
    key::{IssuerPart, Levels, ObjectKey, TokenSlot, expiry_week},
    prove, root,
};
use common::{
    array, hex,
    model::{self, Model, derived, record_hash},
    octets, read,
    store::Store,
};

fn link(text: &str) -> Link {
    Link {
        hash: Hash::from_octets(array(text)),
        at: Addr(0),
    }
}

fn leaf(path: &str, record: Hash) -> Node {
    Node::Leaf {
        path: Path::from_octets(array(path)).unwrap(),
        record: RecordRef {
            hash: record,
            len: 0,
            at: Addr(0),
        },
    }
}

/// A marker on whole octets.
fn marker(prefix: &str, epoch: &str) -> Node {
    let mut place = octets(prefix);
    let bits = 8 * place.len() as u16;
    place.resize(Path::LEN, 0);
    Node::Marker {
        prefix: Prefix::from_octets(bits, place.try_into().unwrap()).unwrap(),
        epoch: epoch.parse().unwrap(),
    }
}

/// The library's key for a `path` line.
fn key(what: &str, args: &[&str]) -> Key {
    let id = || ObjectId::from_octets(array(args[0]));
    match what {
        "realm" => Key::Realm,
        "token-key" => Key::TokenKey(TokenSlot::new(args[0].parse().unwrap()).unwrap()),
        "realm-settings" => Key::RealmSettings,
        "node-settings" => Key::NodeSettings(Uuid::from_octets(array(args[0]))),
        "head" => Key::Head(ObjectKey::of(&id())),
        "grant" => Key::Grant {
            object: ObjectKey::of(&id()),
            generation: args[1].parse::<NonZeroU8>().unwrap(),
            levels: Levels::new(
                args[2].parse().unwrap(),
                args[3].parse().unwrap(),
                args[4].parse().unwrap(),
            )
            .unwrap(),
        },
        "principal" => Key::Principal(id()),
        "template" => Key::template(&hash::record(&octets(args[0]))),
        "policy" => Key::policy(&String::from_utf8(octets(args[0])).unwrap()),
        "schema" => Key::schema(&id(), args[1].parse().unwrap()),
        "issuer" => Key::IssuerHead(IssuerPart::of(&id())),
        "certificate" => {
            let week: NonZeroU32 = expiry_week(args[1].parse().unwrap()).unwrap();
            Key::Certificate {
                issuer: IssuerPart::of(&id()),
                week,
                serial: array(args[2]),
            }
        }
        _ => panic!("no key {what}"),
    }
}

/// A tree of the file, for the model and in the library's store.
#[derive(Default)]
struct Tree {
    model: Model,
    items: BTreeMap<Prefix, Item>,
}

impl Tree {
    /// The library's tree, loaded in path order and then written one item
    /// at a time from the last to the first. Both are the same.
    fn built(&self) -> (Store, Option<Link>) {
        let mut loaded = Store::default();
        let mut builder = Builder::new();
        for item in self.items.values() {
            builder.push(&mut loaded, item).unwrap();
        }
        let top = builder.finish(&mut loaded).unwrap();
        let (mut written, mut other) = (Store::default(), None);
        for item in self.items.values().rev() {
            let was = Was::Absent;
            let (epoch, change) = match *item {
                Item::Leaf { path, record } => (1, Change::Put { path, record, was }),
                Item::Marker { prefix, epoch } => (epoch, Change::Revoke { prefix }),
            };
            other = apply(&mut written, other, epoch, &[change]).unwrap();
            written.commit();
        }
        assert_eq!(root(other), root(top));
        (loaded, top)
    }
}

/// The stored record of an `entry` line, which must also belong at the
/// path that its fields give.
#[cfg(feature = "record")]
fn entry(what: &str, args: &[&str]) -> Vec<u8> {
    use aspis_tree::record::{
        self, Date, Entry, Grant, NodeSettings, ObjectHead, PrincipalRecord, RealmRecord,
        RealmSettings, TokenKey,
    };
    use idl_rt::view::{Array, Seq};
    let id = |text: &str| array::<32>(text);
    let object = || ObjectKey::of(&ObjectId::from_octets(id(args[0])));
    let number = |i: usize| args[i].parse::<u64>().unwrap();
    let optional = |text: &str| (text != "-").then(|| octets(text));
    let setting = |i: usize| (args[i] != "-").then(|| args[i].parse::<u32>().unwrap());
    let write = |key: Key, entry: Entry<'_>| {
        let octets = record::encode(&entry).unwrap();
        assert_eq!(record::check(&key.path(), &octets), Ok(entry));
        octets
    };
    let date = |text: &str| {
        let (seconds, nanos) = text.split_once('.').unwrap();
        Date {
            seconds: seconds.parse().unwrap(),
            nanos: nanos.parse().unwrap(),
        }
    };
    let text = |text: &str| String::from_utf8(octets(text)).unwrap();
    match what {
        "head" => write(
            Key::Head(object()),
            Entry::Object(ObjectHead {
                object: id(args[0]),
                object_type: id(args[1]),
                generation: number(2) as u8,
                highest_grant: number(3) as u32,
                unknown_: Default::default(),
            }),
        ),
        "grant" => {
            let template = octets(args[2]);
            let key = Key::Grant {
                object: object(),
                generation: NonZeroU8::MIN,
                levels: Levels::new(1, 0, 0).unwrap(),
            };
            write(
                key,
                Entry::Grant(Grant {
                    object: id(args[0]),
                    grantee: id(args[1]),
                    template: Array(Seq::Slice(&template)),
                    issuer: id(args[3]),
                    epoch: number(4),
                    may_pass_on: number(5) as u8,
                    highest_child: number(6) as u16,
                    expires: (args[7] != "-").then(|| date(args[7])),
                    unknown_: Default::default(),
                }),
            )
        }
        "node" => {
            let groups: Vec<_> = args[2].split(',').filter(|&g| g != "-").map(id).collect();
            let (key, proof) = (optional(args[3]), optional(args[4]));
            write(
                Key::Principal(ObjectId::from_octets(id(args[0]))),
                Entry::Principal(PrincipalRecord {
                    principal: id(args[0]),
                    kind: record::PrincipalKind::NODE,
                    state: record::PrincipalState(number(1) as u8),
                    groups: Seq::Slice(&groups),
                    issuer: None,
                    genesis_key: key.as_deref().map(Into::into),
                    genesis_proof: proof.as_deref().map(|p| Array(Seq::Slice(p))),
                    name: None,
                    expires: None,
                    lock_s: None,
                    unknown_: Default::default(),
                }),
            )
        }
        "named" => {
            let key = optional(args[3]);
            let name = String::from_utf8(octets(args[4])).unwrap();
            write(
                Key::Principal(ObjectId::from_octets(id(args[1]))),
                Entry::Principal(PrincipalRecord {
                    principal: id(args[1]),
                    kind: record::PrincipalKind(number(0) as u8),
                    state: record::PrincipalState(number(2) as u8),
                    groups: Seq::default(),
                    issuer: None,
                    genesis_key: key.as_deref().map(Into::into),
                    genesis_proof: None,
                    name: Some(name.as_str().into()),
                    expires: None,
                    lock_s: None,
                    unknown_: Default::default(),
                }),
            )
        }
        "approved" => {
            let (key, name) = (octets(args[1]), text(args[2]));
            write(
                Key::Principal(ObjectId::from_octets(id(args[0]))),
                Entry::Principal(PrincipalRecord {
                    principal: id(args[0]),
                    kind: record::PrincipalKind::NODE,
                    state: record::PrincipalState::ADMITTED,
                    groups: Seq::default(),
                    issuer: None,
                    genesis_key: Some(key[..].into()),
                    genesis_proof: None,
                    name: Some(name.as_str().into()),
                    expires: Some(date(args[3])),
                    lock_s: None,
                    unknown_: Default::default(),
                }),
            )
        }
        "realm" => {
            let (domain, key) = (text(args[1]), optional(args[4]));
            write(
                Key::Realm,
                Entry::Realm(RealmRecord {
                    realm: id(args[0]),
                    domain: domain.as_str().into(),
                    staleness_s: number(2) as u32,
                    keep_log_days: number(3) as u32,
                    emergency_key: key.as_deref().map(Into::into),
                    founding_node: (args[5] != "-").then(|| id(args[5])),
                    unknown_: Default::default(),
                }),
            )
        }
        "token-key" => {
            let key = octets(args[1]);
            write(
                self::key("token-key", args),
                Entry::TokenKey(TokenKey {
                    slot: number(0) as u8,
                    key: key[..].into(),
                    unknown_: Default::default(),
                }),
            )
        }
        "realm-settings" => {
            let [login_s, lock_s, keep_days, keep_copies_days] = [0, 1, 2, 3].map(setting);
            write(
                Key::RealmSettings,
                Entry::RealmSettings(RealmSettings {
                    login_s,
                    lock_s,
                    keep_days,
                    keep_copies_days,
                    unknown_: Default::default(),
                }),
            )
        }
        "node-settings" => write(
            Key::NodeSettings(ObjectId::from_octets(id(args[0])).authority()),
            Entry::NodeSettings(NodeSettings {
                node: id(args[0]),
                windows: setting(1),
                shells: setting(2),
                unknown_: Default::default(),
            }),
        ),
        "locked" => {
            let name = text(args[1]);
            write(
                Key::Principal(ObjectId::from_octets(id(args[0]))),
                Entry::Principal(PrincipalRecord {
                    principal: id(args[0]),
                    kind: record::PrincipalKind::PERSON,
                    state: record::PrincipalState::ACTIVE,
                    groups: Seq::default(),
                    issuer: None,
                    genesis_key: None,
                    genesis_proof: None,
                    name: Some(name.as_str().into()),
                    expires: None,
                    lock_s: setting(2),
                    unknown_: Default::default(),
                }),
            )
        }
        _ => panic!("no record {what}"),
    }
}

/// The body of a `body` or `signed-root` line, through the library: read,
/// compared with the line's fields, and written again.
#[cfg(feature = "root")]
fn body(octets: &[u8], args: &[&str], key_id: &str) -> String {
    let body = aspis_tree::root::RootBody::decode(octets).unwrap();
    let contents = body.contents();
    let date = contents.issued.map_or("-".to_string(), |d| {
        format!("{}.{}", d.seconds(), d.nanos())
    });
    let previous = body.previous().map_or("0".repeat(64), Hash::to_string);
    let have = [
        hex(body.realm().as_octets()),
        body.generation().to_string(),
        body.key_id().to_string(),
        body.epoch().to_string(),
        previous,
        contents.tree.to_string(),
        contents.audit.to_string(),
        date,
    ];
    let want = [
        args[0], args[1], key_id, args[2], args[3], args[4], args[5], args[6],
    ];
    assert_eq!(have, want);
    hex(&body.octets())
}

/// The whole root of a `signed-root` line. The first test key made it, and
/// makes the same octets again from the same randomness.
#[cfg(feature = "root")]
fn signed_root(args: &[&str], result: &str) -> String {
    use aspis_crypto::composite::CompositeVerifyingKey;
    use aspis_tree::root::{SignedRoot, TreeKey};
    use common::roots;
    let root = SignedRoot::decode(&octets(result)).unwrap();
    let public = CompositeVerifyingKey::from_bytes(&octets(args[0])).unwrap();
    let key = TreeKey::new(args[2].parse().unwrap(), public);
    let fields = &octets(result)[..result.len() / 2 - 3_693];
    body(fields, &args[1..], &key.id().to_string());
    let realm = ObjectId::from_octets(array(args[1]));
    let verified = root.verify(&realm, &key).unwrap();
    assert_eq!(verified.body(), root.body());
    assert_eq!(*verified.hash(), hash::root_body(fields));
    let again = root.body().sign(&roots::keys()[0], &roots::RANDOMNESS);
    assert_eq!(again.as_ref(), Ok(&root));
    assert!(result.ends_with(args[8]));
    hex(&root.encode())
}

#[test]
fn every_line() {
    let text = String::from_utf8(read("crates/tree/tests/data/golden.txt")).unwrap();
    let grammar = {
        let mut resolve = |n: &str| Some(read(&format!("grammars/{n}.abnf")));
        let text = read("grammars/authorization-tree.abnf");
        Grammar::load(
            "authorization-tree",
            &text,
            &mut resolve,
            &LoadOptions::default(),
        )
        .unwrap()
    };
    let in_grammar = |rule: &str, octets: &[u8]| {
        let rule = grammar.rule(rule).unwrap();
        grammar.matches_constrained(rule, octets, &Context::default()) == Ok(true)
    };
    // The hash of an input written out here, which the grammar takes too.
    let by_hand = |input: &[u8]| {
        let input = [&b"aspis.tree/1"[..], input].concat();
        assert!(in_grammar("tree-hash-input", &input), "{input:02x?}");
        sha3_256(&input)
    };
    let mut link_before = None;
    let mut trees: BTreeMap<String, Tree> = BTreeMap::new();
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let mut bodies = Vec::new();
    let mut shown = None;
    for (n, line) in (1..).zip(text.lines()) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (inputs, result) = line.split_once(" = ").unwrap_or((line, ""));
        let words: Vec<&str> = inputs.split(' ').collect();
        *seen.entry(words[0]).or_default() += 1;
        let node = |node: Node| node.hash().unwrap().to_string();
        let got = match words[..] {
            ["record", record] => {
                let record = octets(record);
                assert_eq!(hex(&record_hash(&record)), result, "the model, line {n}");
                hash::record(&record).to_string()
            }
            ["leaf", path, record] => node(leaf(path, Hash::from_octets(array(record)))),
            ["branch", bits, prefix, left, right] => node(Node::Branch {
                prefix: Prefix::from_octets(bits.parse().unwrap(), array(prefix)).unwrap(),
                left: link(left),
                right: link(right),
            }),
            ["marker", prefix, epoch] => node(marker(prefix, epoch)),
            ["derived", tree, kind, input] => {
                let input = octets(input);
                // The library gives out a derived key only inside a key.
                let ours = match (tree, kind) {
                    ("3", "2") => {
                        let name = std::str::from_utf8(&input).unwrap();
                        Some(hex(&Key::policy(name).path().octets()[2..]))
                    }
                    ("4", "0") => {
                        let issuer = ObjectId::from_octets(input[..].try_into().unwrap());
                        Some(hex(&IssuerPart::of(&issuer).0))
                    }
                    _ => None,
                };
                assert!(ours.is_none_or(|o| result.starts_with(&o)), "line {n}");
                hex(&derived(
                    tree.parse().unwrap(),
                    kind.parse().unwrap(),
                    &input,
                ))
            }
            ["key-id", key] => hash::key_id(&array(key)).to_string(),
            ["audit-part", part, salt, content] => {
                let (salt, content) = (array(salt), octets(content));
                let part = match part {
                    "1" => AuditPart::What,
                    "2" => AuditPart::Who,
                    _ => panic!("line {n}: no part {part}"),
                };
                let input = [&b"\x09"[..], &[part as u8], &salt, &content].concat();
                let ours = hash::audit_part(part, &salt, &content).to_string();
                assert_eq!(hex(&by_hand(&input)), ours, "line {n}");
                ours
            }
            ["audit-link", kind, number, previous, what, who] => {
                let (kind, number) = (kind.parse().unwrap(), number.parse().unwrap());
                let [previous, what, who] =
                    [previous, what, who].map(|h| Hash::from_octets(array(h)));
                // The lines are a chain, but for the last, whose number is
                // the highest.
                if NonZeroU64::MIN == number {
                    assert_eq!(previous, hash::NO_LINK);
                } else {
                    assert_eq!(Some(previous), link_before, "line {n}");
                }
                let input = [
                    &b"\x08"[..],
                    &[NonZeroU8::get(kind)],
                    &NonZeroU64::get(number).to_be_bytes(),
                    previous.as_octets(),
                    what.as_octets(),
                    who.as_octets(),
                ]
                .concat();
                let ours = hash::audit_link(kind, number, &previous, &what, &who);
                assert_eq!(by_hand(&input), ours.octets(), "line {n}");
                link_before = Some(ours);
                ours.to_string()
            }
            ["path", what, ref args @ ..] => {
                let key = key(what, args);
                assert_eq!(Key::parse(&key.path()), Some(key), "line {n}");
                assert!(in_grammar("tree-key-path", key.path().as_octets()));
                hex(&key.path().octets())
            }
            ["item", tree, what, place, value] => {
                let tree = trees.entry(tree.into()).or_default();
                let (plain, node) = if what == "leaf" {
                    let record = hash::record(&octets(value));
                    (model::Item::Leaf(record.octets()), leaf(place, record))
                } else {
                    assert_eq!(what, "marker");
                    let epoch = value.parse().unwrap();
                    (model::Item::Marker(epoch), marker(place, value))
                };
                tree.model.add(&octets(place), plain);
                let item = match node {
                    Node::Leaf { path, record } => Item::Leaf { path, record },
                    Node::Marker { prefix, epoch } => Item::Marker { prefix, epoch },
                    Node::Branch { .. } => unreachable!(),
                };
                tree.items.insert(item.place(), item);
                String::new()
            }
            ["root", tree] => {
                let tree = trees.entry(tree.into()).or_default();
                assert_eq!(hex(&tree.model.root()), result, "the model, line {n}");
                root(tree.built().1).to_string()
            }
            ["proof", tree, path] => {
                assert!(in_grammar("tree-proof", &octets(result)), "line {n}");
                let (mut store, top) = trees[tree].built();
                let path = Path::from_octets(array(path)).unwrap();
                let proof = prove(&mut store, top, &path).unwrap();
                assert_eq!(Proof::decode(&proof).unwrap().encode(), proof);
                shown = Some((
                    path,
                    Proof::decode(&proof).unwrap().check(&root(top), &path),
                ));
                hex(&proof)
            }
            ["answer", tree, path] => {
                // The line before has the proof of the same path.
                let (proved, shown) = shown.take().unwrap();
                assert_eq!(proved.octets(), array(path), "line {n}");
                let shown = match shown.unwrap() {
                    Answer::Present(record) => format!("present {record}"),
                    Answer::Revoked { epoch, .. } => format!("revoked {epoch}"),
                    Answer::Absent => "absent".to_string(),
                };
                assert_eq!(shown, result, "the proof, line {n}");
                match trees[tree].model.answer(&array(path)) {
                    model::Answer::Present(record) => format!("present {}", hex(&record)),
                    model::Answer::Revoked(epoch) => format!("revoked {epoch}"),
                    model::Answer::Absent => "absent".to_string(),
                }
            }
            ["body", ref args @ ..] => {
                assert!(in_grammar("root-body", &octets(result)), "line {n}");
                bodies.push(result);
                #[cfg(feature = "root")]
                {
                    let mut others = args.to_vec();
                    let key_id = others.remove(2);
                    assert_eq!(body(&octets(result), &others, key_id), result);
                }
                assert_eq!(args.len(), 8);
                result.to_string()
            }
            ["entry", what, ref args @ ..] => {
                #[cfg(feature = "record")]
                assert_eq!(hex(&entry(what, args)), result, "line {n}");
                assert!(!what.is_empty() && !args.is_empty());
                result.to_string()
            }
            ["signed-root", ref args @ ..] => {
                assert!(in_grammar("signed-root", &octets(result)), "line {n}");
                assert_eq!(args.len(), 9);
                #[cfg(feature = "root")]
                assert_eq!(signed_root(args, result), result, "line {n}");
                result.to_string()
            }
            ["body-hash", body] => {
                assert_eq!(bodies.last(), Some(&body), "line {n}");
                hash::root_body(&octets(body)).to_string()
            }
            _ => panic!("line {n}: an unknown kind, or the wrong number of inputs"),
        };
        assert_eq!(got, result, "line {n}: {}", words[0]);
    }
    // Every kind of line that the script knows.
    let kinds = [
        "answer",
        "audit-link",
        "audit-part",
        "body",
        "body-hash",
        "branch",
        "derived",
        "entry",
        "item",
        "key-id",
        "leaf",
        "marker",
        "path",
        "proof",
        "record",
        "root",
        "signed-root",
    ];
    assert_eq!(seen.keys().copied().collect::<Vec<_>>(), kinds);
}

/// The values that ADR 0084 lists after its rules.
#[test]
fn the_records_own_values() {
    let record = String::from_utf8(read(
        "docs/decisions/0084-the-authorization-trees-format.md",
    ));
    let record = record.unwrap();
    let key: [u8; 32] = std::array::from_fn(|i| i as u8);
    let one = Path::new(1, key).unwrap();
    let mut model = Model::default();
    let mut listed = vec![hash::empty().octets(), hash::record(b"abc").octets()];
    model.add(one.as_octets(), model::Item::Leaf(record_hash(b"abc")));
    listed.push(model.root());
    let mut two = [0xaa; 33];
    two[0] = 2;
    model.add(&two, model::Item::Leaf(record_hash(b"")));
    model.add(&[1, 0x80], model::Item::Marker(7));
    listed.push(model.root());
    for value in listed {
        assert!(record.contains(&hex(&value)), "{}", hex(&value));
    }
}

/// The lines from before the settings (ADR 0112) are the file's first ones,
/// and each of them is as it was: 169 inputs with their results. So what came
/// with the settings changed no result, and a realm from before reads as ever.
#[test]
fn what_came_later_changes_no_line() {
    const LINES: usize = 169;
    const DIGEST: &str = "c85e6d0a4305005ae1b4d4cd733bbd032864c10916b72b315caf533f6fcf9dd3";
    let text = String::from_utf8(read("crates/tree/tests/data/golden.txt")).unwrap();
    let lines = text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let old: String = lines.take(LINES).flat_map(|line| [line, "\n"]).collect();
    assert_eq!(hex(&sha3_256(old.as_bytes())), DIGEST);
}
