// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The golden vectors (ADR 0084, rule 13). `tools/ci/check-tree-golden.py`
//! recomputes the same file from the record's text, so three
//! implementations agree on it: the script, the library and the model
//! that the other tests use as their oracle.

mod common;

use std::{
    collections::BTreeMap,
    num::{NonZeroU8, NonZeroU32},
};

use abnf::{Context, Grammar, LoadOptions};
use aspis_object_id::ObjectId;
use aspis_tree::{
    Addr, Answer, Builder, Change, Hash, Item, Key, Link, Node, Path, Prefix, Proof, RecordRef,
    Was, apply, hash,
    key::{IssuerPart, Levels, ObjectKey, expiry_week},
    prove, root,
};
use common::{
    hex,
    model::{self, Model, derived, record_hash},
    read,
    store::Store,
};

/// Octets as the file writes them.
fn octets(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    if let Some(text) = text.strip_prefix("text:") {
        return text.as_bytes().to_vec();
    }
    if let Some(n) = text.strip_prefix("mod251:") {
        return (0..n.parse().unwrap())
            .map(|i: u32| (i % 251) as u8)
            .collect();
    }
    assert!(text.len().is_multiple_of(2) && !text.is_empty(), "{text}");
    let octet = |i| u8::from_str_radix(&text[i..i + 2], 16).unwrap();
    (0..text.len()).step_by(2).map(octet).collect()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    octets(text).try_into().unwrap()
}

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
            ["body", ..] => {
                assert!(in_grammar("root-body", &octets(result)), "line {n}");
                bodies.push(result);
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
        "body",
        "body-hash",
        "branch",
        "derived",
        "item",
        "key-id",
        "leaf",
        "marker",
        "path",
        "proof",
        "record",
        "root",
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
