// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The authorization tree's targets (C27; ADR 0084; ADR 0068, rules 4 and
//! 5), over `aspis-tree`:
//!
//! - `tree-proof`: a proof, with the path it is for and one of seven fixed
//!   trees ([`FIXED`]), or a stored node;
//! - `tree-root`: a signed root and a key to verify it with, a root's body
//!   alone, or the order in which a follower is shown roots ([`KNOWN`]);
//! - `tree-record`: a stored record, and the path it is checked at.
//!
//! A node takes proofs and roots from whoever has them, a service reads
//! back nodes and records that a store may have damaged, and a record's
//! octets come from another node. So every input must end with an answer or
//! an error, never a panic, and the answer must be the right one:
//!
//! - each decoder takes what `grammars/authorization-tree.abnf`, or the
//!   records' generated grammar, takes. The two exceptions are a bit set
//!   after a prefix's end, and a signature's own form;
//! - what it took encodes to the same octets;
//! - whatever the octets mean is held to [`crate::tree_model`], which is
//!   written from the record alone.
//!
//! Each check takes what the library gave, so `tests/oracles.rs` can hand
//! it a wrong result and show that it fails.

use std::{convert::Infallible, num::NonZeroU32, sync::LazyLock};

use abnf::{Context, Grammar, Kind, LoadOptions};
use aspis_crypto::composite::CompositeVerifyingKey;
use aspis_object_id::ObjectId;
use aspis_tree::{
    Addr, Answer, Builder, Hash, Item, Key, Link, Node, NodeError, Nodes, Path, Prefix, Proof,
    ProofError, RECORD_MAX, ReadNodes, RecordRef,
    key::Unit,
    proof::{self, prove},
    record::{self, Entry, RecordError},
    root::{Follower, Refusal, RootBody, RootError, SignedRoot, Step, TreeKey, VerifiedRoot},
};

use crate::{
    ORACLE_LIMITS, idl_repo, oracle, repo, seeds,
    tree_model::{self as model, PathOctets},
};

type Seeds = Vec<(String, Vec<u8>)>;

const GRAMMAR: &str = "authorization-tree";

/// Whether the tree's grammar takes `input` as `rule`.
fn accepts(rule: &str, input: &[u8]) -> bool {
    oracle::grammar_accepts(GRAMMAR, rule, input)
}

/// The first `N` octets of `rest`, with zeros for those that are missing,
/// and `rest` left after them.
fn head<const N: usize>(rest: &mut &[u8]) -> [u8; N] {
    let (now, later) = rest.split_at(rest.len().min(N));
    *rest = later;
    let mut out = [0; N];
    out[..now.len()].copy_from_slice(now);
    out
}

fn unhex(text: &str) -> Vec<u8> {
    let octet = |i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex");
    (0..text.len()).step_by(2).map(octet).collect()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().expect("the length")
}

// ---- The golden values -------------------------------------------------

/// The tree's frozen inputs and results (ADR 0084, rule 13), embedded.
pub const GOLDEN: &str = include_str!("../../../crates/tree/tests/data/golden.txt");

/// The golden file's lines of one kind, each as its inputs and its result.
pub fn golden(kind: &'static str) -> impl Iterator<Item = (Vec<&'static str>, &'static str)> {
    GOLDEN.lines().filter_map(move |line| {
        let (inputs, result) = line.split_once(" = ").unwrap_or((line, ""));
        let mut words = inputs.split(' ');
        (words.next() == Some(kind)).then(|| (words.collect(), result))
    })
}

/// The `n`th input of each golden line of one kind, as octets.
pub fn golden_words(kind: &'static str, n: usize) -> impl Iterator<Item = Vec<u8>> {
    golden(kind).map(move |(words, _)| unhex(words[n]))
}

/// Octets as the golden file writes an input.
pub fn golden_octets(text: &str) -> Vec<u8> {
    if let Some(text) = text.strip_prefix("text:") {
        return text.as_bytes().to_vec();
    }
    if let Some(n) = text.strip_prefix("mod251:") {
        let n: usize = n.parse().expect("a length");
        return (0..n).map(|i| (i % 251) as u8).collect();
    }
    if text == "-" { Vec::new() } else { unhex(text) }
}

// ---- tree-proof --------------------------------------------------------

/// The longest `tree-proof` input: the mode, the tree, a path and the
/// longest proof, plus 1 KiB.
pub const PROOF_MAX: usize = 1 + 1 + Path::LEN + proof::MAX_LEN + 1024;

/// The fixed trees: the golden file's, and one with a step at every bit.
/// `tree-proof`'s octet 1 picks one.
pub const TREES: [&str; 8] = [
    "empty", "one", "cut", "three", "close", "realm", "deep", "set",
];

/// One of the trees, as the model has it and as the library built it.
pub struct Fixed {
    pub model: model::Tree,
    nodes: Vec<Node>,
    top: Option<Link>,
    root: Hash,
}

/// The nodes that the library adds, in order. It reads them back.
#[derive(Default)]
struct Store(Vec<Node>);

impl ReadNodes for Store {
    type Error = Infallible;
    fn read(&mut self, at: Addr) -> Result<Node, Infallible> {
        Ok(self.0[at.0 as usize])
    }
}

impl Nodes for Store {
    fn add(&mut self, node: &Node) -> Result<Addr, Infallible> {
        self.0.push(*node);
        Ok(Addr(self.0.len() as u64 - 1))
    }
    fn free(&mut self, _: Addr) -> Result<(), Infallible> {
        unreachable!("a tree that is built frees nothing")
    }
    fn detach(&mut self, _: Link) -> Result<(), Infallible> {
        unreachable!("nor does it detach anything")
    }
}

impl ReadNodes for &Fixed {
    type Error = Infallible;
    fn read(&mut self, at: Addr) -> Result<Node, Infallible> {
        Ok(self.nodes[at.0 as usize])
    }
}

/// A path whose number is below 16, as every fixed one's is.
fn path_of(octets: PathOctets) -> Path {
    Path::from_octets(octets).expect("a tree's number")
}

impl Fixed {
    fn new(items: Vec<model::Item>) -> Self {
        let model = model::Tree::new(items);
        let mut store = Store::default();
        let mut builder = Builder::new();
        for item in &model.items {
            let item = match *item {
                model::Item::Leaf(path, hash) => Item::Leaf {
                    path: path_of(path),
                    record: RecordRef {
                        hash: Hash::from_octets(hash),
                        len: 3,
                        at: Addr(9),
                    },
                },
                model::Item::Marker(len, prefix, epoch) => Item::Marker {
                    prefix: Prefix::from_octets(8 * u16::from(len), prefix).expect("a prefix"),
                    epoch,
                },
            };
            builder.push(&mut store, &item).expect("an item in order");
        }
        let top = builder.finish(&mut store).expect("a tree");
        Self {
            model,
            nodes: store.0,
            top,
            root: aspis_tree::root(top),
        }
    }

    /// The proof that the library writes for a path.
    pub fn prove(&self, path: &Path) -> Vec<u8> {
        prove(&mut { self }, self.top, path).expect("nothing is damaged")
    }
}

/// The trees of [`TREES`].
pub static FIXED: LazyLock<Vec<Fixed>> = LazyLock::new(|| {
    TREES
        .iter()
        .map(|&name| {
            Fixed::new(match name {
                "deep" => deep_items(),
                _ => golden_items(name),
            })
        })
        .collect()
});

/// The items that the golden file puts in the tree called `name`.
fn golden_items(name: &str) -> Vec<model::Item> {
    golden("item")
        .filter(|(words, _)| words[0] == name)
        .map(|(words, _)| {
            let place = unhex(words[2]);
            let mut octets = [0; 33];
            octets[..place.len()].copy_from_slice(&place);
            match words[1] {
                "leaf" => model::Item::Leaf(octets, model::record_hash(&golden_octets(words[3]))),
                _ => {
                    let epoch = words[3].parse().expect("an epoch");
                    model::Item::Marker(place.len() as u8, octets, epoch)
                }
            }
        })
        .collect()
}

/// The path that the longest proof is for.
const DEEP: PathOctets = [0x05; 33];

/// [`DEEP`] with one bit changed.
fn beside(path: &PathOctets, bit: usize) -> PathOctets {
    let mut out = *path;
    out[bit / 8] ^= 0x80 >> (bit % 8);
    out
}

/// The items of the tree with the longest proof: a path, and one beside it
/// at each bit from 4 to 263.
fn deep_items() -> Vec<model::Item> {
    let leaf = |path: PathOctets| model::Item::Leaf(path, model::record_hash(&path));
    let others = (4..264).map(|bit| leaf(beside(&DEEP, bit)));
    std::iter::once(leaf(DEEP)).chain(others).collect()
}

kinds! {
    /// The kinds `tree-proof` reaches: a path that isn't one; what a proof
    /// shows, or why it is refused; each kind of stored node, whether a
    /// marker is one that a writer may set, or why the octets are refused.
    pub const PROOF_KINDS = ["path-refused", "marker-set", "marker-unset"];
    fn answer_kind(a: &Answer) {
        Answer::Present(_) => "present",
        Answer::Revoked { .. } => "revoked",
        Answer::Absent => "absent",
    }
    fn proof_kind(e: ProofError) {
        ProofError::Truncated => "truncated",
        ProofError::Trailing => "trailing",
        ProofError::Format => "format",
        ProofError::Steps => "steps",
        ProofError::End => "end",
        ProofError::Bits => "bits",
        ProofError::Epoch => "epoch",
        ProofError::Path => "path",
        ProofError::Padding => "padding",
        ProofError::Place => "place",
        ProofError::Root => "root",
    }
    fn node_kind(n: &Node) {
        Node::Branch { .. } => "node-branch",
        Node::Leaf { .. } => "node-leaf",
        Node::Marker { .. } => "node-marker",
    }
    fn node_error(e: NodeError) {
        NodeError::Kind => "node-kind",
        NodeError::Version => "node-version",
        NodeError::Bits => "node-bits",
        NodeError::Path => "node-path",
        NodeError::Length => "node-length",
        NodeError::Epoch => "node-epoch",
        NodeError::Unused => "node-unused",
    }
}

/// The path and its key agree with the grammar's `tree-path` and
/// `tree-key-path` and with the model's table of keys, and both write the
/// path back.
pub fn check_path(octets: &PathOctets, path: Option<Path>, key: Option<Key>) {
    assert_eq!(path.is_some(), accepts("tree-path", octets), "a path");
    assert_eq!(
        key.is_some(),
        accepts("tree-key-path", octets),
        "a path with a key"
    );
    assert_eq!(key.is_some(), model::kind(octets).is_some(), "rule 4's key");
    if let Some(path) = path {
        assert_eq!(path.octets(), *octets, "a path writes back");
    }
    if let Some(key) = key {
        assert_eq!(key.path().octets(), *octets, "a key writes its path");
    }
}

/// A proof's decoder takes what `tree-proof` takes, but for a bit set after
/// a prefix's end, and writes back what it took. `got` is what it took,
/// written again.
pub fn check_proof_form(octets: &[u8], got: Result<Vec<u8>, ProofError>) {
    let taken = accepts("tree-proof", octets);
    let padded = model::proof_padded(octets);
    match got {
        Ok(again) => {
            assert!(taken, "a proof that the grammar refuses");
            assert!(!padded, "a proof with a bit after a prefix's end");
            assert_eq!(again, octets, "a proof writes back");
        }
        // Whatever is wrong after the prefix isn't read.
        Err(ProofError::Padding) => assert!(padded, "no bit is set after a prefix's end"),
        Err(e) => assert!(!taken, "a proof that the grammar takes: {e:?}"),
    }
}

/// A proof is accepted exactly when it is the one that fits the tree and
/// the path (rule 8), and then shows what the model says of the path.
/// `written` is the proof that the library writes for them.
pub fn check_proof(
    tree: &model::Tree,
    path: &PathOctets,
    octets: &[u8],
    got: Result<Answer, ProofError>,
    written: &[u8],
) {
    let fits = tree.proof(path);
    assert_eq!(written, fits, "the proof of a tree and a path");
    match got {
        Ok(answer) => {
            assert_eq!(octets, fits, "a second proof of one path is accepted");
            let answer = match answer {
                Answer::Present(record) => model::Answer::Present(record.octets()),
                Answer::Revoked { prefix, epoch } => {
                    let len = prefix.bits() / 8;
                    let n = usize::from(len);
                    assert_eq!(prefix.octets()[..n], path[..n], "a marker over the path");
                    model::Answer::Revoked(len as u8, epoch)
                }
                Answer::Absent => model::Answer::Absent,
            };
            assert_eq!(answer, tree.answer(path), "what the tree says");
        }
        Err(e) => {
            assert!(
                matches!(e, ProofError::Place | ProofError::Root),
                "a fault of form, after the form was read: {e:?}"
            );
            assert_ne!(octets, fits, "the right proof is refused: {e:?}");
        }
    }
}

/// What the library reads in a stored node.
#[derive(Clone, Copy, Debug)]
pub struct Read {
    /// The node, written again.
    pub again: [u8; Node::STORED_LEN],
    pub hash: Hash,
    /// Of a marker, whether a writer may set it.
    pub may_mark: Option<bool>,
}

/// A stored node is taken exactly when each field is in its bounds and
/// nothing else is set, writes back the same, and has the hash and, for a
/// marker, the unit that the model gives it.
pub fn check_node(octets: &[u8; Node::STORED_LEN], got: Option<Read>) {
    let want = model::stored(octets);
    assert_eq!(got.is_some(), want.is_some(), "a stored node's form");
    if let (Some(got), Some(want)) = (got, want) {
        assert_eq!(got.again, *octets, "a node writes back");
        assert_eq!(got.hash.octets(), want.hash, "a node's hash");
        assert_eq!(got.may_mark, want.may_mark, "what may be marked");
    }
}

/// `tree-proof`'s entry. Octet 0 picks what the rest is:
///
/// - even: octet 1 picks one of [`FIXED`]; 33 octets, a path; then a proof
///   of what that tree says about it;
/// - odd: a stored node, in 128 octets.
///
/// What is missing is 0, and what is left over after a node is ignored.
pub fn proof(data: &[u8]) {
    proof_run(data);
}

pub fn proof_kinds(data: &[u8]) -> Vec<&'static str> {
    proof_run(data)
}

fn proof_run(data: &[u8]) -> Vec<&'static str> {
    let rest = &mut &*data;
    let [mode] = head(rest);
    if mode % 2 == 1 {
        return node_run(&head(rest));
    }
    let [tree] = head(rest);
    let tree = &FIXED[usize::from(tree) % TREES.len()];
    let place: PathOctets = head(rest);
    let octets = *rest;

    let path = Path::from_octets(place);
    check_path(&place, path, path.as_ref().and_then(Key::parse));
    let read = Proof::decode(octets);
    check_proof_form(octets, read.as_ref().map(Proof::encode).map_err(|e| *e));
    let mut kinds = Vec::new();
    match (&read, path) {
        (Ok(proof), Some(path)) => {
            let got = proof.check(&tree.root, &path);
            check_proof(&tree.model, &place, octets, got, &tree.prove(&path));
            kinds.push(match got {
                Ok(answer) => answer_kind(&answer),
                Err(e) => proof_kind(e),
            });
        }
        (Err(e), _) => kinds.push(proof_kind(*e)),
        (Ok(_), None) => {}
    }
    if path.is_none() {
        kinds.push("path-refused");
    }
    kinds
}

fn node_run(octets: &[u8; Node::STORED_LEN]) -> Vec<&'static str> {
    let node = Node::decode(octets);
    let may_mark = |node: &Node| match node {
        Node::Marker { prefix, .. } => Some(Unit::parse(prefix).is_some()),
        _ => None,
    };
    check_node(
        octets,
        node.ok().map(|node| Read {
            again: node.encode().expect("a node that was read"),
            hash: node.hash().expect("a node that was read"),
            may_mark: may_mark(&node),
        }),
    );
    match node {
        Ok(node) => {
            let marker = may_mark(&node).map(|m| if m { "marker-set" } else { "marker-unset" });
            [node_kind(&node)].into_iter().chain(marker).collect()
        }
        Err(e) => vec![node_error(e)],
    }
}

/// `tree-proof`'s input for a proof.
pub fn proof_input(tree: &str, path: &PathOctets, proof: &[u8]) -> Vec<u8> {
    let tree = TREES.iter().position(|t| *t == tree).expect("a fixed tree");
    [&[0, tree as u8], &path[..], proof].concat()
}

fn fixed(tree: &str) -> &'static Fixed {
    &FIXED[TREES.iter().position(|t| *t == tree).expect("a fixed tree")]
}

/// `tree-proof`'s seeds:
///
/// - every line of the grammar's vectors for a path or a proof;
/// - every proof of the golden file, with its tree and its path, and the
///   same proof for another path and another tree;
/// - the longest proof, and one that leaves the deepest tree at each depth
///   from 0 to 259, in steps;
/// - each kind of stored node, its limits, and every refusal of one.
pub fn proof_seeds() -> Seeds {
    let mut out: Seeds = vec![("empty".into(), Vec::new())];
    let grammar = repo::GRAMMARS
        .iter()
        .find(|g| g.name == GRAMMAR)
        .expect("the tree's grammar");
    for v in seeds::vector_lines(grammar) {
        let name = seeds::name(grammar, v.line);
        let rest = match v.rule.as_str() {
            "tree-proof" => [&[0; 33], &v.octets[..]].concat(),
            "tree-path" | "tree-key-path" => v.octets,
            _ => continue,
        };
        out.push((name, [&[0, 0], &rest[..]].concat()));
    }
    for (n, (words, proof)) in golden("proof").enumerate() {
        let (tree, path) = (words[0], array(words[1]));
        let proof = unhex(proof);
        let mut push = |what: &str, tree: &str, path: &PathOctets| {
            out.push((
                format!("golden-{n}-{what}"),
                proof_input(tree, path, &proof),
            ));
        };
        push(tree, tree, &path);
        push("other-tree", "deep", &path);
        push("last-bit", tree, &beside(&path, 263));
        push("first-bit", tree, &beside(&path, 8));
    }
    let deep = &fixed("deep").model;
    out.push((
        "deep".into(),
        proof_input("deep", &DEEP, &deep.proof(&DEEP)),
    ));
    for bit in (4..263).step_by(37).chain([262, 263]) {
        let path = beside(&DEEP, bit);
        let proof = deep.proof(&path);
        out.push((format!("deep-at-{bit}"), proof_input("deep", &path, &proof)));
        // Nothing is there: it differs from every path in two bits.
        let away = beside(&path, if bit == 263 { 262 } else { 263 });
        let proof = deep.proof(&away);
        out.push((
            format!("deep-away-{bit}"),
            proof_input("deep", &away, &proof),
        ));
    }
    // One step more than a tree has.
    let mut long = deep.proof(&DEEP);
    long[1..3].copy_from_slice(&261u16.to_be_bytes());
    out.push(("deep-261".into(), proof_input("deep", &DEEP, &long)));
    out.extend(
        node_seeds()
            .into_iter()
            .map(|(name, node)| (format!("node-{name}"), [&[1], &node[..]].concat())),
    );
    out
}

/// A stored node's octets, from its table's fields.
fn node_octets(
    kind: u8,
    bits: u16,
    len: u32,
    place: &PathOctets,
    hashes: [[u8; 32]; 2],
    numbers: [u64; 2],
) -> Vec<u8> {
    [
        &[kind, 1],
        &bits.to_be_bytes()[..],
        &len.to_be_bytes(),
        place,
        &[0; 7],
        &hashes.concat(),
        &numbers[0].to_be_bytes(),
        &numbers[1].to_be_bytes(),
    ]
    .concat()
}

fn node_seeds() -> Seeds {
    const NONE: [u8; 32] = [0; 32];
    let marker = |bits: u16, place: &PathOctets, epoch| {
        node_octets(3, bits, 0, place, [NONE; 2], [epoch, 0])
    };
    let branch =
        |bits, place: &PathOctets| node_octets(1, bits, 0, place, [[1; 32], [2; 32]], [3, 4]);
    let leaf = |len, place: &PathOctets| node_octets(2, 0, len, place, [[1; 32], NONE], [3, 0]);
    let mut half = [0; 33];
    half[0] = 1;
    half[1] = 0x80;
    let mut out: Seeds = vec![
        ("branch-4".into(), branch(4, &[0; 33])),
        ("branch-9".into(), branch(9, &half)),
        ("branch-263".into(), branch(263, &beside(&[0xf; 33], 263))),
        ("branch-3".into(), branch(3, &[0; 33])),
        ("branch-264".into(), branch(264, &[0; 33])),
        ("branch-265".into(), branch(265, &[0; 33])),
        ("branch-padded".into(), branch(8, &half)),
        ("leaf".into(), leaf(3, &DEEP)),
        ("leaf-0".into(), leaf(0, &DEEP)),
        ("leaf-most".into(), leaf(RECORD_MAX as u32, &DEEP)),
        ("leaf-over".into(), leaf(RECORD_MAX as u32 + 1, &DEEP)),
        ("leaf-tree-16".into(), leaf(3, &[16; 33])),
        ("marker-epoch-0".into(), marker(16, &half, 0)),
        ("marker-bits-9".into(), marker(9, &half, 1)),
        ("marker-bits-8".into(), marker(8, &[0; 33], 1)),
        ("marker-padded".into(), marker(16, &[1; 33], 1)),
    ];
    // Each unused field, set.
    let place = [0; 33];
    for (name, mut node, places) in [
        ("branch", branch(4, &place), &[7, 41, 47][..]),
        ("leaf", leaf(3, &place), &[3, 41, 111, 127]),
        ("marker", marker(16, &place, 1), &[7, 47, 48, 111, 127]),
    ] {
        for &at in places {
            node[at] = 1;
            out.push((format!("{name}-unused-{at}"), node.clone()));
            node[at] = 0;
        }
        for kind in [0, 4] {
            node[0] = kind;
            out.push((format!("{name}-kind-{kind}"), node.clone()));
        }
        node[..2].copy_from_slice(&[1, 2]);
        out.push((format!("{name}-version"), node));
    }
    // Every length of a marker over each of the golden realm's paths.
    for (n, item) in fixed("realm").model.items.iter().enumerate() {
        let model::Item::Leaf(path, _) = item else {
            continue;
        };
        for len in 2..=33u16 {
            let prefix = Prefix::new(&path_of(*path), 8 * len).expect("a length");
            out.push((
                format!("marker-{n}-{len}"),
                marker(8 * len, &prefix.octets(), 7),
            ));
        }
    }
    // The reserved authority's, which is never marked, nor is an object of
    // it for good. The last octet of a generation's prefix is its number.
    for (tree, len, last, name) in [
        (1, 17, 0xff, ""),
        (1, 25, 0xff, ""),
        (1, 26, 0xff, ""),
        (1, 26, 0xfe, "-254"),
        (1, 29, 0xff, ""),
        (2, 17, 0xff, ""),
        (2, 33, 0xff, ""),
    ] {
        let mut prefix = [0; 33];
        prefix[..len].fill(0xff);
        prefix[len - 1] = last;
        prefix[0] = tree;
        out.push((
            format!("marker-reserved-{tree}-{len}{name}"),
            marker(8 * len as u16, &prefix, 7),
        ));
    }
    out
}

// ---- tree-root ---------------------------------------------------------

/// The longest `tree-root` input: the mode, the signer and the longest
/// signed root, plus 1 KiB.
pub const ROOT_MAX: usize = 1 + 1 + aspis_tree::root::MAX_LEN + 1024;

/// The most roots that a follower is shown.
pub const SHOWN_MAX: usize = 64;

/// The tests' two keys, one a line: the private key, then the public one.
/// They sign nothing but test data.
pub const TEST_KEYS: &str = include_str!("../../../crates/tree/tests/data/test-keys.txt");

/// The public halves of [`TEST_KEYS`], as octets.
static PUBLIC: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    TEST_KEYS
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| unhex(l.split_once(' ').expect("two keys").1))
        .collect()
});

/// The realm that roots are verified for: the golden file's, whose
/// authority is the version 8 UUID of 16 octets `01`.
pub const REALM: [u8; 32] = [
    1, 1, 1, 1, 1, 1, 0x81, 1, 0x81, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 2, 1, 2, 3,
    4, 5,
];

/// Whose signature a root is verified as: a key's generation, and its
/// place in [`TEST_KEYS`]. Octet 1 picks one. The last is a second key of
/// generation 1, which no honest realm has.
const SIGNERS: [(u32, usize); 4] = [(1, 0), (2, 1), (3, 0), (1, 1)];

static TREE_KEYS: LazyLock<Vec<TreeKey>> = LazyLock::new(|| {
    SIGNERS
        .iter()
        .map(|&(generation, key)| {
            let key = CompositeVerifyingKey::from_bytes(&PUBLIC[key]).expect("a key");
            TreeKey::new(NonZeroU32::new(generation).expect("a generation"), key)
        })
        .collect()
});

/// A root that the seeds hold, whose signature was verified.
pub struct Known {
    pub name: &'static str,
    /// Its signer, in [`TEST_KEYS`].
    pub key: usize,
    pub body: model::Body,
    /// The signed root's octets.
    pub octets: Vec<u8>,
    verified: VerifiedRoot,
}

/// The signatures of [`bodies`], one a line, after the root's name. Signing
/// takes tens of milliseconds, so they are committed. `tests/tree.rs` signs
/// them again and compares.
pub const SIGNATURES: &str = include_str!("tree_roots.txt");

/// The roots that [`SIGNATURES`] signs, each with its signer: histories
/// that rule 12 tells apart.
pub fn bodies() -> Vec<(&'static str, usize, model::Body)> {
    let hash = |body: &model::Body| model::body_hash(&body.octets());
    let ids = [0, 1].map(|k| model::key_id(&PUBLIC[k]));
    let first = model::Body {
        realm: REALM,
        generation: 1,
        key_id: ids[0],
        epoch: 1,
        previous: [0; 32],
        tree: [7; 32],
        audit: [8; 32],
        date: None,
    };
    let fork = model::Body {
        tree: [9; 32],
        ..first
    };
    let after = |body: &model::Body| model::Body {
        epoch: body.epoch + 1,
        previous: hash(body),
        ..*body
    };
    let second = model::Body {
        date: Some((1_797_811_200, 999_999_999)),
        ..after(&first)
    };
    let third = after(&second);
    let later = model::Body {
        epoch: 9,
        previous: [6; 32],
        ..first
    };
    // The next generation starts below the last one's epoch.
    let new_key = model::Body {
        generation: 2,
        key_id: ids[1],
        date: None,
        ..after(&second)
    };
    let mut realm = REALM;
    realm[31] ^= 1;
    vec![
        ("first", 0, first),
        ("first-fork", 0, fork),
        ("second", 0, second),
        // The same body with another signature.
        ("second-again", 0, second),
        ("second-fork", 0, after(&fork)),
        ("third", 0, third),
        ("later", 0, later),
        ("new-key", 1, new_key),
        ("new-key-next", 1, after(&new_key)),
        ("new-key-fork", 1, after(&later).with_key(2, ids[1], 4)),
        ("other-realm", 0, model::Body { realm, ..first }),
        // Two epochs after `first`, and after another second root.
        ("third-fork", 0, after(&after(&fork))),
        ("second-other-key", 1, after(&first).with_key(1, ids[1], 2)),
    ]
}

impl model::Body {
    fn with_key(self, generation: u32, key_id: model::Digest, epoch: u64) -> Self {
        Self {
            generation,
            key_id,
            epoch,
            ..self
        }
    }
}

/// The roots of [`bodies`], and the golden file's.
pub static KNOWN: LazyLock<Vec<Known>> = LazyLock::new(|| {
    let signature = |name: &str| {
        SIGNATURES
            .lines()
            .find_map(|l| Some(unhex(l.strip_prefix(name)?.strip_prefix(' ')?)))
            .unwrap_or_else(|| panic!("no signature of {name}"))
    };
    let mut roots: Vec<_> = bodies()
        .into_iter()
        .map(|(name, key, body)| {
            let octets = [body.octets(), signature(name)].concat();
            (name, key, body, octets)
        })
        .collect();
    for (_, root) in golden("signed-root") {
        let octets = unhex(root);
        let (body, _) = model::Body::read(&octets);
        roots.push(("golden", 0, body, octets));
    }
    roots
        .into_iter()
        .map(|(name, key, body, octets)| {
            let root = SignedRoot::decode(&octets).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let signer = SIGNERS
                .iter()
                .position(|&s| s == (body.generation, key))
                .expect("a signer");
            let verified = root
                .verify(&ObjectId::from_octets(body.realm), &TREE_KEYS[signer])
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            Known {
                name,
                key,
                body,
                octets,
                verified,
            }
        })
        .collect()
});

kinds! {
    /// The kinds `tree-root` reaches: a root that is verified, a body that
    /// is read, a follower that goes on after a restart; each refusal of a
    /// root or a body; and how a follower takes a root.
    pub const ROOT_KINDS = ["verified", "body", "resumed"];
    fn root_error(e: RootError) {
        RootError::Truncated => "truncated",
        RootError::Trailing => "trailing",
        RootError::Magic => "magic",
        RootError::Format => "format",
        RootError::Algorithm => "algorithm",
        RootError::Generation => "generation",
        RootError::Epoch => "epoch",
        RootError::Previous => "previous",
        RootError::Date => "date",
        // `Signing` is only a signer's, and nothing signs here:
        // `check_root_form` and `check_verified` refuse it.
        RootError::Signature | RootError::Signing => "signature",
        RootError::Realm => "realm",
        RootError::Key => "key",
    }
    fn step_kind(s: Step) {
        Step::First => "first",
        Step::Newer => "newer",
        Step::Same => "same",
    }
    fn refusal_kind(r: Refusal) {
        Refusal::Realm => "shown-other-realm",
        Refusal::OldKey => "shown-old-key",
        Refusal::Older => "shown-older",
        Refusal::Fork => "shown-fork",
        Refusal::Forked => "shown-after-fork",
    }
}

/// A root's body is read exactly when `root-body` takes it, writes back the
/// same, and has the model's hash. `got` is the body, written again, and
/// its hash.
pub fn check_body(octets: &[u8], got: Result<(Vec<u8>, Hash), RootError>) {
    let taken = accepts("root-body", octets);
    match got {
        Ok((again, hash)) => {
            assert!(taken, "a body that the grammar refuses");
            assert_eq!(again, octets, "a body writes back");
            assert_eq!(hash.octets(), model::body_hash(octets), "a body's hash");
        }
        Err(e) => {
            assert!(!taken, "a body that the grammar takes: {e:?}");
            assert!(
                !matches!(
                    e,
                    RootError::Signature | RootError::Realm | RootError::Key | RootError::Signing
                ),
                "no fault of a body: {e:?}"
            );
        }
    }
}

/// A signed root is read exactly when `signed-root` takes it and its
/// signature has a composite signature's form, and writes back the same.
pub fn check_root_form(octets: &[u8], got: Result<Vec<u8>, RootError>) {
    let taken = accepts("signed-root", octets);
    let formed = || {
        let (_, body) = model::Body::read(octets);
        model::signature_form(&octets[body..])
    };
    match got {
        Ok(again) => {
            assert!(taken, "a root that the grammar refuses");
            assert!(formed(), "a signature without its form");
            assert_eq!(again, octets, "a root writes back");
        }
        Err(RootError::Signature) => {
            assert!(taken && !formed(), "a signature's form is refused");
        }
        Err(e) => {
            assert!(!taken, "a root that the grammar takes: {e:?}");
            assert!(
                !matches!(e, RootError::Realm | RootError::Key | RootError::Signing),
                "no fault of form: {e:?}"
            );
        }
    }
}

/// A signed root that was read is verified for [`REALM`] and one of the
/// signers, a generation and a key's ID. The realm and the key are compared
/// first. Then it is verified exactly when it is a known root, to the
/// octet: only a signer can make another signature of the same body, with
/// either of the two algorithms, so a changed one that verifies is a
/// verifier that skips a part. `got` is the verified body's hash.
pub fn check_verified(
    octets: &[u8],
    (generation, key_id): (u32, model::Digest),
    got: Result<Hash, RootError>,
) {
    let (body, _) = model::Body::read(octets);
    if body.realm != REALM {
        assert_eq!(got, Err(RootError::Realm), "another realm's");
        return;
    }
    if (body.generation, body.key_id) != (generation, key_id) {
        assert_eq!(got, Err(RootError::Key), "another key's");
        return;
    }
    match got {
        Ok(hash) => {
            assert!(
                KNOWN.iter().any(|k| k.octets == octets),
                "a signature that nobody made"
            );
            assert_eq!(hash.octets(), model::body_hash(&body.octets()));
        }
        Err(e) => {
            assert_eq!(e, RootError::Signature, "the realm and the key are right");
            assert!(
                KNOWN.iter().all(|k| k.octets != octets),
                "a known root is refused"
            );
        }
    }
}

/// How a follower took a root is what rule 12 says, and it now has the last
/// root and the fork that the model has.
pub fn check_follower(
    want: model::Order,
    after: &model::Follower,
    got: Result<Step, Refusal>,
    follower: &Follower,
) {
    let got = match got {
        Ok(Step::First) => model::Order::First,
        Ok(Step::Newer) => model::Order::Newer,
        Ok(Step::Same) => model::Order::Same,
        Err(Refusal::Realm) => model::Order::Realm,
        Err(Refusal::OldKey) => model::Order::OldKey,
        Err(Refusal::Older) => model::Order::Older,
        Err(Refusal::Fork) => model::Order::Fork,
        Err(Refusal::Forked) => model::Order::Forked,
    };
    assert_eq!(got, want, "how a follower takes a root");
    assert_eq!(
        follower.last().map(|r| r.hash().octets()),
        after.last.map(|(_, hash)| hash),
        "the last root"
    );
    assert_eq!(follower.is_forked(), after.forked, "a fork");
}

/// `tree-root`'s entry. Octet 0 picks what the rest is, by its remainder
/// after 3:
///
/// - 0: octet 1 picks a signer, and a signed root follows;
/// - 1: a root's body;
/// - 2: roots of [`KNOWN`] that a follower is shown in turn, one an octet,
///   at most [`SHOWN_MAX`]. Its low 7 bits pick the root, and with the
///   highest the follower first restarts from what it stored.
pub fn root(data: &[u8]) {
    root_run(data);
}

pub fn root_kinds(data: &[u8]) -> Vec<&'static str> {
    root_run(data)
}

fn root_run(data: &[u8]) -> Vec<&'static str> {
    let rest = &mut &*data;
    let [mode] = head(rest);
    match mode % 3 {
        0 => {
            let [signer] = head(rest);
            signed_run(usize::from(signer) % SIGNERS.len(), rest)
        }
        1 => {
            let got = RootBody::decode(rest);
            check_body(rest, got.map(|b| (b.octets(), b.hash())));
            vec![got.map_or_else(root_error, |_| "body")]
        }
        _ => shown_run(&rest[..rest.len().min(SHOWN_MAX)]),
    }
}

fn signed_run(signer: usize, octets: &[u8]) -> Vec<&'static str> {
    let read = SignedRoot::decode(octets);
    check_root_form(
        octets,
        read.as_ref().map(SignedRoot::encode).map_err(|e| *e),
    );
    let read = match read {
        Ok(read) => read,
        Err(e) => return vec![root_error(e)],
    };
    let key = &TREE_KEYS[signer];
    let got = read.verify(&ObjectId::from_octets(REALM), key);
    let signer = (key.generation().get(), key.id().octets());
    check_verified(octets, signer, got.map(|v| *v.hash()));
    vec![got.map_or_else(root_error, |_| "verified")]
}

fn shown_run(shown: &[u8]) -> Vec<&'static str> {
    let mut follower = Follower::new(ObjectId::from_octets(REALM));
    let mut model = model::Follower::new(REALM);
    let mut kinds = Vec::new();
    for &octet in shown {
        if let (Some(last), true) = (follower.last(), octet & 0x80 != 0) {
            follower = Follower::resume(*last, follower.is_forked());
            kinds.push("resumed");
        }
        let root = &KNOWN[usize::from(octet & 0x7f) % KNOWN.len()];
        let got = follower.accept(&root.verified);
        let want = model.accept(&root.body);
        check_follower(want, &model, got, &follower);
        kinds.push(got.map_or_else(refusal_kind, step_kind));
    }
    kinds
}

/// `tree-root`'s seeds:
///
/// - every line of the grammar's vectors for a body or a signed root;
/// - each known root with each signer, and its body alone;
/// - a known root changed: in each part of its body, in each part of its
///   signature, and in the two ways a signature's form is refused; with
///   another root's signature; and one octet short and long;
/// - a follower's histories, with and without a restart.
pub fn root_seeds() -> Seeds {
    let mut out: Seeds = vec![("empty".into(), Vec::new())];
    let grammar = repo::GRAMMARS
        .iter()
        .find(|g| g.name == GRAMMAR)
        .expect("the tree's grammar");
    for v in seeds::vector_lines(grammar) {
        let mode: &[u8] = match v.rule.as_str() {
            "signed-root" => &[0, 0],
            "root-body" => &[1],
            _ => continue,
        };
        out.push((seeds::name(grammar, v.line), [mode, &v.octets].concat()));
    }
    let signed = |signer: u8, root: &[u8]| [&[0, signer], root].concat();
    for root in KNOWN.iter() {
        let name = root.name;
        for signer in 0..SIGNERS.len() as u8 {
            out.push((
                format!("signed-{name}-{signer}"),
                signed(signer, &root.octets),
            ));
        }
        let body = root.body.octets();
        out.push((format!("body-{name}"), [&[1], &body[..]].concat()));
        // Cut inside the body.
        let short = &root.octets[..body.len() - 1];
        out.push((format!("signed-{name}-cut"), signed(0, short)));
    }
    let first = &KNOWN[0].octets;
    let body = KNOWN[0].body.octets().len();
    let z = body + 48;
    let hint = z + 3_200;
    let rsa = hint + 61;
    for (name, at) in [
        ("magic", 0),
        ("format", 9),
        ("algorithm", 19),
        ("realm", 51),
        ("generation", 55),
        ("key-id", 87),
        ("epoch", 95),
        ("previous", 127),
        ("tree", 159),
        ("audit", 191),
        ("date", 192),
        ("challenge", body),
        ("response", z),
        ("rsa", rsa),
        ("last", first.len() - 1),
    ] {
        let mut changed = first.clone();
        changed[at] ^= 2;
        out.push((format!("changed-{name}"), signed(0, &changed)));
    }
    // Numbers of the response at the edges of their range, and past them.
    for (name, number) in [
        ("low", 197u32),
        ("under", 196),
        ("high", 0xf_ff3b),
        ("over", 0xf_ff3c),
    ] {
        let mut changed = first.clone();
        let old = u32::from(changed[z + 2]) >> 4 << 20;
        changed[z..z + 3].copy_from_slice(&(old | number).to_le_bytes()[..3]);
        out.push((format!("response-{name}"), signed(0, &changed)));
    }
    // A hint's counts out of range and out of order, and a place after the
    // last count.
    for (name, at, octet) in [
        ("count", rsa - 1, 56),
        ("order", rsa - 6, 55),
        ("places", hint + 54, 1),
    ] {
        let mut changed = first.clone();
        changed[at] = octet;
        out.push((format!("hint-{name}"), signed(0, &changed)));
    }
    let other = [&first[..body], &KNOWN[1].octets[body..]].concat();
    out.push(("others-signature".into(), signed(0, &other)));
    out.push(("signed-short".into(), signed(0, &first[..first.len() - 1])));
    out.push((
        "signed-long".into(),
        signed(0, &[&first[..], &[0]].concat()),
    ));

    let at = |name: &str| KNOWN.iter().position(|k| k.name == name).expect("a root") as u8;
    for (name, shown) in [
        (
            "history",
            &[
                "first",
                "second",
                "third",
                "new-key",
                "new-key-next",
                "golden",
            ][..],
        ),
        ("same", &["second", "second-again", "second", "third"]),
        ("gap", &["first", "later", "third", "new-key", "later"]),
        (
            "fork-of-one",
            &["first", "first-fork", "second", "first", "new-key", "third"],
        ),
        (
            "fork-of-next",
            &["first", "second-fork", "third", "golden", "new-key"],
        ),
        // The last root's predecessor comes late, and isn't what it names.
        (
            "fork-from-behind",
            &["first", "third-fork", "first", "second", "third", "new-key"],
        ),
        (
            "late",
            &["first", "third", "second", "first", "third-fork", "second"],
        ),
        (
            "other-key",
            &["first", "second-other-key", "second", "new-key", "third"],
        ),
        ("other-key-late", &["third", "second-other-key", "third"]),
        (
            "fork-of-new",
            &["new-key", "new-key-fork", "new-key-next", "golden"],
        ),
        ("realm", &["other-realm", "first", "other-realm", "second"]),
    ] {
        for (how, restart) in [("", 0), ("-resumed", 0x80)] {
            let mut input = vec![2];
            input.extend(shown.iter().map(|root| at(root) | restart));
            out.push((format!("shown-{name}{how}"), input));
        }
    }
    // As many as are read, and more.
    let all = (0..=SHOWN_MAX as u8).map(|n| n.wrapping_mul(7) & 0x7f);
    out.push(("shown-most".into(), [2].into_iter().chain(all).collect()));
    out
}

// ---- tree-record -------------------------------------------------------

/// The longest `tree-record` input: the mode, a path, and the longest input
/// that the grammar judges, 1 KiB over a record's limit.
pub const RECORD_INPUT_MAX: usize = 1 + Path::LEN + crate::AGREEMENT_MAX;

/// The records' interface, `aspis.tree.record/1`, as the gate embeds it.
fn interface() -> &'static idl_repo::RepoInterface {
    idl_repo::INTERFACES
        .iter()
        .find(|i| i.name == "aspis.tree.record")
        .expect("the records' interface")
}

/// Its generated wire grammar, with the agreement oracles' limits: a record
/// is longer than any message, which [`idl_repo::LOADED`]'s limits are for.
pub static RECORD_GRAMMAR: LazyLock<Grammar> = LazyLock::new(|| {
    let w = &interface().wire[0];
    let opts = LoadOptions {
        limits: ORACLE_LIMITS,
        kind: Kind::Strict,
    };
    Grammar::load(w.abnf_path, w.abnf, &mut repo::resolve, &opts)
        .unwrap_or_else(|e| panic!("{}: {e}", w.abnf_path))
});

/// Whether the generated grammar takes `octets` as an entry that a reader
/// takes: `t-entry`, which knows of later fields and arms.
fn record_accepts(octets: &[u8]) -> bool {
    let g = &*RECORD_GRAMMAR;
    let rule = g.rule("t-entry").expect("the entry's rule");
    g.matches_constrained(rule, octets, &Context::default())
        .unwrap_or_else(|e| {
            panic!(
                "t-entry: the reference matcher ran out of a budget ({e:?}) on {} octets",
                octets.len()
            )
        })
}

kinds! {
    /// The kinds `tree-record` reaches: each kind of record that belongs at
    /// its path, one with a field that this version doesn't know, a kind of
    /// record that it doesn't know, and each refusal.
    pub const RECORD_KINDS = ["later-field"];
    fn entry_kind(e: &Entry<'_>) {
        Entry::Realm(_) => "realm",
        Entry::Object(_) => "object",
        Entry::Grant(_) => "grant",
        Entry::Principal(_) => "principal",
        Entry::Group(_) => "group",
        Entry::Template(_) => "template",
        Entry::Policy(_) => "policy",
        Entry::Schema(_) => "schema",
        Entry::Issuer(_) => "issuer-head",
        Entry::Certificate(_) => "certificate",
        Entry::TokenKey(_) => "token-key",
        Entry::RealmSettings(_) => "realm-settings",
        Entry::NodeSettings(_) => "node-settings",
        Entry::Unknown_ { .. } => "later-arm",
    }
    /// A refusal's name. [`model::record_faults`] gives the same names.
    pub fn record_error(e: RecordError) {
        RecordError::Length => "length",
        RecordError::Malformed => "malformed",
        RecordError::Unknown => "unknown",
        RecordError::Place => "place",
        RecordError::Date => "date",
        RecordError::Order => "order",
        RecordError::Name => "name",
        RecordError::Staleness => "staleness",
        RecordError::KeepLog => "keep-log",
        RecordError::EmergencyKey => "emergency-key",
        RecordError::FoundingNode => "founding-node",
        RecordError::Generation => "generation",
        RecordError::Level => "level",
        RecordError::Epoch => "epoch",
        RecordError::Grantee => "grantee",
        RecordError::Passes => "passes",
        RecordError::Reserved => "reserved",
        RecordError::Class => "class",
        RecordError::Groups => "groups",
        RecordError::Issuer => "issuer",
        RecordError::GenesisKey => "genesis-key",
        RecordError::NodeName => "node-name",
        RecordError::Expires => "expires",
        RecordError::TokenKey => "token-key-length",
        RecordError::Settings => "settings",
        RecordError::Lock => "lock",
    }
}

/// Whether a record has a field that this version doesn't know.
fn has_later_field(e: &Entry<'_>) -> bool {
    !match e {
        Entry::Realm(r) => r.unknown_.is_empty(),
        Entry::Object(r) => r.unknown_.is_empty(),
        Entry::Grant(r) => r.unknown_.is_empty(),
        Entry::Principal(r) => r.unknown_.is_empty(),
        Entry::Group(r) => r.unknown_.is_empty(),
        Entry::Template(r) => r.unknown_.is_empty(),
        Entry::Policy(r) => r.unknown_.is_empty(),
        Entry::Schema(r) => r.unknown_.is_empty(),
        Entry::Issuer(r) => r.unknown_.is_empty(),
        Entry::Certificate(r) => r.unknown_.is_empty(),
        Entry::TokenKey(r) => r.unknown_.is_empty(),
        Entry::RealmSettings(r) => r.unknown_.is_empty(),
        Entry::NodeSettings(r) => r.unknown_.is_empty(),
        Entry::Unknown_ { .. } => true,
    }
}

/// A record is read exactly when it isn't too long and `t-entry` takes it,
/// and writes back the same, with what this version doesn't know. `got` is
/// the record, written again.
pub fn check_record_form(octets: &[u8], got: Result<Vec<u8>, RecordError>) {
    if octets.len() > RECORD_MAX {
        assert_eq!(got, Err(RecordError::Length), "a record over the limit");
        return;
    }
    match got {
        Ok(again) => {
            assert!(record_accepts(octets), "a record that the grammar refuses");
            assert!(again == octets, "a record writes back");
        }
        Err(e) => {
            assert_eq!(e, RecordError::Malformed, "a fault that isn't of form");
            assert!(!record_accepts(octets), "a record that the grammar takes");
        }
    }
}

/// A record that was read belongs at a path exactly when rule 10 finds no
/// fault in it, and a refusal names one of its faults.
pub fn check_record(path: &PathOctets, octets: &[u8], got: Result<(), RecordError>) {
    let faults = model::record_faults(path, octets);
    match got {
        Ok(()) => assert!(faults.is_empty(), "a record with faults: {faults:?}"),
        Err(e) => assert!(
            faults.contains(&record_error(e)),
            "{e:?} isn't one of its faults: {faults:?}"
        ),
    }
}

/// `tree-record`'s entry: the mode, a path in 33 octets, and a record. An
/// even mode checks the record at that path, with the tree's number taken
/// below 16. An odd one checks it at its own path, so that a changed record
/// still gets past its place. There the path given only says what the
/// record doesn't: a grant's generation and levels.
pub fn record(data: &[u8]) {
    record_run(data);
}

pub fn record_kinds(data: &[u8]) -> Vec<&'static str> {
    record_run(data)
}

fn record_run(data: &[u8]) -> Vec<&'static str> {
    let rest = &mut &*data;
    let [mode] = head(rest);
    let mut place: PathOctets = head(rest);
    place[0] %= 16;
    let octets = *rest;

    let read = record::decode(octets);
    let again = |e: &Entry<'_>| record::encode(e).expect("a record that was read");
    check_record_form(octets, read.as_ref().map(again).map_err(|e| *e));
    if read.is_ok() && mode % 2 == 1 {
        place = model::own_path(octets, &place).unwrap_or(place);
    }
    let path = path_of(place);
    let got = record::check(&path, octets);
    assert_eq!(got, record::check(&path, octets), "a check says one thing");
    let entry = match &read {
        Ok(entry) => entry,
        Err(e) => {
            assert_eq!(got.as_ref().err(), Some(e), "what can't be read");
            return vec![record_error(*e)];
        }
    };
    check_record(&place, octets, got.as_ref().map(|_| ()).map_err(|e| *e));
    let mut kinds = Vec::new();
    if has_later_field(entry) {
        kinds.push("later-field");
    }
    match got {
        Ok(checked) => {
            assert_eq!(checked, *entry, "a check gives the record it read");
            kinds.push(entry_kind(entry));
        }
        Err(e) => {
            if matches!(entry, Entry::Unknown_ { .. }) {
                kinds.push(entry_kind(entry));
            }
            kinds.push(record_error(e));
        }
    }
    kinds
}

/// `tree-record`'s input for a record at its own path. `hint` is a grant's
/// generation and levels.
fn own(hint: [u8; 8], record: &[u8]) -> Vec<u8> {
    [&[1], &[0; 25][..], &hint, record].concat()
}

/// A grant's first generation and its first grant.
const FIRST_GRANT: [u8; 8] = [1, 0, 0, 1, 0, 0, 0, 0];

/// The fields that end a record: each optional or later one that is there,
/// as its tag and its value.
type Tail<'a> = &'a [(u16, &'a [u8])];

/// One entry: the arm, the length, the fields, and then its tail.
fn entry(arm: u16, fields: &[&[u8]], tail: Tail<'_>) -> Vec<u8> {
    let mut body = fields.concat();
    body.extend((tail.len() as u32).to_be_bytes());
    for (tag, value) in tail {
        body.extend(tag.to_be_bytes());
        body.extend(long(value));
    }
    [&arm.to_be_bytes()[..], &long(&body)].concat()
}

/// Octets after their length.
fn long(octets: &[u8]) -> Vec<u8> {
    [&(octets.len() as u32).to_be_bytes()[..], octets].concat()
}

/// A list of IDs.
fn list(ids: &[[u8; 32]]) -> Vec<u8> {
    [&(ids.len() as u32).to_be_bytes()[..], &ids.concat()].concat()
}

fn date(seconds: i64, nanos: u32) -> Vec<u8> {
    [&seconds.to_be_bytes()[..], &nanos.to_be_bytes()].concat()
}

/// An object ID of the version 8 authority made of 16 octets `authority`.
fn id(authority: u8, sequence: u64, class: u16) -> [u8; 32] {
    let mut out = REALM;
    out[..16].fill(authority);
    out[6] = authority & 0x0f | 0x80;
    out[8] = authority & 0x3f | 0x80;
    out[16..24].copy_from_slice(&sequence.to_be_bytes());
    out[25..27].copy_from_slice(&class.to_be_bytes());
    out
}

const GROUP: u16 = 0x000d;
const PRINCIPAL: u16 = 0x0003;
const GENERAL: u16 = 0x0005;
const WEEK: i64 = 604_800;

/// A realm's record: its name, its staleness bound in seconds, and how many
/// days it keeps its log.
fn realm(name: &[u8], staleness: u32, days: u32, tail: Tail<'_>) -> Vec<u8> {
    let settings = [staleness.to_be_bytes(), days.to_be_bytes()].concat();
    entry(1, &[&REALM, &long(name), &settings], tail)
}

/// A certificate's record.
fn certificate(from: Vec<u8>, to: Vec<u8>) -> Vec<u8> {
    let hashes = [[5; 32], [6; 32]].concat();
    entry(
        10,
        &[
            &id(1, 0x1_0030, GENERAL),
            &[3; 16],
            &id(1, 0x1_0010, PRINCIPAL),
            &hashes,
            &from,
            &to,
            &[1],
        ],
        &[],
    )
}

/// A principal's record, active. Its issuer has tag 5, its genesis key 6,
/// and the hash of the key's proof 7.
fn principal(id: [u8; 32], kind: u8, groups: &[[u8; 32]], tail: Tail<'_>) -> Vec<u8> {
    entry(4, &[&id, &[kind, 2], &list(groups)], tail)
}

/// Records with a name each, for their own paths: one or more of each kind,
/// and each refusal but for a wrong place's.
fn records() -> Vec<(String, [u8; 8], Vec<u8>)> {
    let object = id(1, 0x1_0001, GENERAL);
    let person = id(1, 0x1_0010, PRINCIPAL);
    let group = |n: u64| id(1, 0x1_0020 + n, GROUP);
    let mut reserved = person;
    reserved[..16].fill(0xff);
    let mut out: Vec<(String, [u8; 8], Vec<u8>)> = Vec::new();
    let mut push = |name: &str, record| out.push((name.into(), FIRST_GRANT, record));

    let org = b"example.org";
    push("realm", realm(org, 600, 365, &[]));
    push("realm-no-name", realm(b"", 600, 365, &[]));
    let later: Tail<'_> = &[(7, b""), (9, b"later")];
    push("realm-later-fields", realm(org, 600, 365, later));
    // The realm's emergency key has tag 5, and one length.
    for len in [0u32, 1_215, 1_216, 1_217] {
        let key = [&len.to_be_bytes()[..], &vec![0x65; len as usize]].concat();
        push(
            &format!("realm-emergency-key-{len}"),
            realm(org, 600, 365, &[(5, &key)]),
        );
    }
    // The founding node has tag 6.
    for (what, of) in [
        ("", id(1, 0xf000, 1)),
        ("-person", person),
        ("-reserved", {
            let mut of = id(1, 0xf000, 1);
            of[..16].fill(0xff);
            of
        }),
    ] {
        push(
            &format!("realm-founding-node{what}"),
            realm(org, 600, 365, &[(6, &of)]),
        );
    }
    // Each end of the settings' ranges, and just past it.
    for staleness in [0, 119, 120, 86_400, 86_401, u32::MAX] {
        push(
            &format!("realm-staleness-{staleness}"),
            realm(org, staleness, 7, &[]),
        );
    }
    for days in [0, 6, 7, u32::MAX] {
        push(
            &format!("realm-keep-log-{days}"),
            realm(org, 600, days, &[]),
        );
    }
    let kind = id(9, 0x10, 5);
    let object_head = |generation: u8, level: u32| {
        entry(
            2,
            &[&object, &kind, &[generation], &level.to_be_bytes()],
            &[],
        )
    };
    push("object", object_head(1, 4));
    push("object-most", object_head(255, 0xff_ffff));
    push("object-generation-0", object_head(0, 4));
    push("object-level", object_head(1, 0x100_0000));

    push("principal", principal(person, 1, &[], &[]));
    let issued: Tail<'_> = &[(5, &object)];
    push("external", principal(person, 4, &[], issued));
    push("person-issuer", principal(person, 1, &[], issued));
    push("external-no-issuer", principal(person, 4, &[], &[]));
    push("reserved", principal(reserved, 1, &[], &[]));
    push("principal-class", principal(group(1), 1, &[], &[]));
    // ADR 0070, rule 8's key, and the ID that it derives.
    let genesis = [7; 2_350];
    let authority = aspis_object_id::authority::node(&genesis).octets();
    let mut node = id(1, 0xf000, 1);
    node[..16].copy_from_slice(&authority);
    let (key, short) = (long(&genesis), long(&genesis[1..]));
    let key: (u16, &[u8]) = (6, &key);
    let proof: (u16, &[u8]) = (7, &[4; 32]);
    push("node", principal(node, 3, &[], &[key, proof]));
    push("node-no-proof", principal(node, 3, &[], &[key]));
    push("node-no-key", principal(node, 3, &[], &[proof]));
    push("node-other", principal(person, 3, &[], &[key]));
    push("node-short", principal(node, 3, &[], &[(6, &short)]));
    // A node's ID, which only a node has, and which its key gives whole.
    push("node-as-person", principal(node, 1, &[], &[]));
    push("node-as-service", principal(node, 2, &[], &[]));
    push("node-as-external", principal(node, 4, &[], issued));
    push("node-as-later-kind", principal(node, 77, &[], &[]));
    for (name, at) in [("authority", 0), ("number", 23), ("random", 31)] {
        let mut other = node;
        other[at] ^= 1;
        push(
            &format!("node-other-{name}"),
            principal(other, 3, &[], &[key]),
        );
    }
    push("person-key", principal(person, 1, &[], &[key]));
    push("person-proof", principal(person, 1, &[], &[proof]));
    // A friendly name has tag 8. Only a node and a person have one, in one
    // form.
    for (what, name) in [
        ("", &b"printer-2"[..]),
        ("-empty", b""),
        ("-capital", b"Printer"),
        ("-hyphen", b"printer-"),
        ("-uuid", b"878fbe57-ed34-8ffd-bad7-b61fbb89c97e"),
    ] {
        let name = long(name);
        let tail: Tail<'_> = &[key, (8, &name)];
        push(&format!("node-name{what}"), principal(node, 3, &[], tail));
        push(
            &format!("person-name{what}"),
            principal(person, 1, &[], &[(8, &name)]),
        );
    }
    let name = long(b"printer-2");
    push("service-name", principal(person, 2, &[], &[(8, &name)]));
    push(
        "external-name",
        principal(person, 4, &[], &[(5, &object), (8, &name)]),
    );
    push("later-kind-name", principal(person, 77, &[], &[(8, &name)]));
    // An approval's end has tag 9, and nothing that is used has one.
    let (end, bad) = (date(9 * WEEK, 1), date(9 * WEEK, 1_000_000_000));
    for (what, state, end) in [
        ("admitted", 1, &end),
        ("admitted-bad", 1, &bad),
        ("active", 2, &end),
        ("suspended", 3, &end),
        ("later", 77, &end),
    ] {
        let tail: Tail<'_> = &[key, (9, end)];
        let fields: [&[u8]; 3] = [&node, &[3, state], &list(&[])];
        push(&format!("node-end-{what}"), entry(4, &fields, tail));
    }
    // A kind that this version doesn't know may have any of them.
    push(
        "later-kind",
        principal(person, 77, &[], &[(5, &object), key]),
    );

    let named = |id: [u8; 32], name: &[u8], groups: &[[u8; 32]]| {
        entry(5, &[&id, &long(name), &list(groups)], &[])
    };
    push("group", named(group(1), b"staff", &[]));
    push("group-no-name", named(group(1), b"", &[]));
    push("group-class", named(person, b"staff", &[]));
    let many: Vec<_> = (0..256).map(group).collect();
    push("group-most", named(group(999), &[b'a'; 255], &many));
    push("principal-most-groups", principal(person, 1, &many, &[]));
    for (name, groups) in [
        ("one", vec![group(2)]),
        ("ascending", vec![group(2), group(3)]),
        ("descending", vec![group(3), group(2)]),
        ("twice", vec![group(2), group(2)]),
        ("person", vec![person]),
        ("itself", vec![group(1)]),
    ] {
        push(
            &format!("group-in-{name}"),
            named(group(1), b"staff", &groups),
        );
        push(
            &format!("principal-in-{name}"),
            principal(person, 1, &groups, &[]),
        );
    }

    let template = |name: &[u8], actions: &[Vec<u8>], text: &[u8], tail: Tail<'_>| {
        let count = (actions.len() as u32).to_be_bytes();
        let fields = [&long(name)[..], &count, &actions.concat(), &long(text)];
        entry(6, &fields, tail)
    };
    let view = [long(b"org.example.photos/1.view")];
    let permit = b"permit(principal == ?principal, action, resource == ?resource);";
    push("template", template(b"reader", &view, permit, &[]));
    push("template-no-name", template(b"", &view, permit, &[]));
    // The longest that this version writes: 60,027 octets.
    let most = vec![long(&[b'a'; 326]); 32];
    let narrows: Tail<'_> = &[(4, &[1; 32])];
    push(
        "template-most",
        template(&[b'x'; 255], &most, &[b'x'; 49_152], narrows),
    );
    push(
        "template-over",
        template(&[b'x'; 255], &most, &[b'x'; 49_153], narrows),
    );
    // Text of three octets a character, which costs the grammar most.
    let wide = "\u{20ac}".repeat(49_152 / 3);
    push(
        "template-wide",
        template(b"wide", &most, wide.as_bytes(), narrows),
    );

    let policy = |name: &[u8]| entry(7, &[&long(name), &long(b"")], &[]);
    push("policy", policy(b"no-guests"));
    push("policy-no-name", policy(b""));
    let interface = aspis_object_id::well_known::rpc().octets();
    push(
        "schema",
        entry(8, &[&interface, &[0, 1, 0, 2], &long(b"")], &[]),
    );
    push("issuer", entry(9, &[&id(1, 0x1_0030, GENERAL)], &[]));

    push(
        "certificate",
        certificate(date(0, 0), date(3_000 * WEEK, 0)),
    );
    push(
        "certificate-last",
        certificate(date(-5, 0), date(WEEK * 0x1_0000_0000 - 1, 999_999_999)),
    );
    for (name, seconds) in [
        ("negative", -1),
        ("week-0", WEEK - 1),
        ("too-late", WEEK * 0x1_0000_0000),
        ("latest", i64::MAX),
    ] {
        push(
            &format!("certificate-{name}"),
            certificate(date(i64::MIN, 0), date(seconds, 0)),
        );
    }
    let end = 3_000 * WEEK;
    push("certificate-order", certificate(date(end, 1), date(end, 0)));
    push(
        "certificate-date",
        certificate(date(0, 1_000_000_000), date(end, 0)),
    );
    push(
        "certificate-end-date",
        certificate(date(0, 0), date(end, u32::MAX)),
    );

    // A key for tokens: in each slot and in none, and of other lengths.
    let token_key = |slot: u8, key: &[u8]| entry(11, &[&[slot], &long(key)], &[]);
    for slot in [0, 1, 4, 5, 255] {
        push(&format!("token-key-{slot}"), token_key(slot, &genesis));
    }
    push("token-key-short", token_key(1, &genesis[1..]));
    push("token-key-empty", token_key(1, b""));

    // Settings: none, all at their start values, and each at its bounds and
    // one step past them. A person's own time until the lock has tag 10.
    let number = |n: u32| n.to_be_bytes();
    let (day, quarter, month) = (number(86_400), number(900), number(30));
    let start: Tail<'_> = &[(1, &day), (2, &quarter), (3, &month), (4, &month)];
    push("realm-settings", entry(12, &[], &[]));
    push("realm-settings-start", entry(12, &[], start));
    for (name, tag, least, most) in [
        ("login", 1, 3_600, 2_592_000),
        ("lock", 2, 60, 3_600),
        ("keep", 3, 7, 3_650),
        ("copies", 4, 7, 3_650),
    ] {
        for value in [least - 1, least, most, most + 1] {
            let value_ = number(value);
            let name = format!("realm-settings-{name}-{value}");
            push(&name, entry(12, &[], &[(tag, &value_)]));
        }
    }
    push("node-settings", entry(13, &[&node], &[]));
    for (name, tag) in [("windows", 2), ("shells", 3)] {
        for value in [0, 1, 384, 385] {
            let value_ = number(value);
            let name = format!("node-settings-{name}-{value}");
            push(&name, entry(13, &[&node], &[(tag, &value_)]));
        }
    }
    push("node-settings-person", entry(13, &[&person], &[]));
    push("node-settings-reserved", entry(13, &[&[0xff; 32]], &[]));
    for (what, kind) in [("person", 1), ("service", 2), ("later-kind", 77)] {
        for value in [59, 60, 3_600, 3_601] {
            let value_ = number(value);
            let name = format!("{what}-lock-{value}");
            push(&name, principal(person, kind, &[], &[(10, &value_)]));
        }
    }

    // A later arm at the limit, and one octet over it. Then as many later
    // fields as fit, each without a value, whose tags ascend.
    push("later-arm", [&[0, 14][..], &long(b"later")].concat());
    let filler = vec![0x5a; RECORD_MAX - 6];
    push("later-arm-most", [&[0, 14][..], &long(&filler)].concat());
    push(
        "later-arm-over",
        [&[0, 14][..], &long(&filler), &[0x5a]].concat(),
    );
    let fields: Vec<(u16, &[u8])> = (0..most_fields(RECORD_MAX) as u16)
        .map(|n| (7 + n, &b""[..]))
        .collect();
    push("most-fields", realm(b"a", 600, 365, &fields));

    // A grant at each depth, with the passes that are left, and one more.
    let levels = [
        FIRST_GRANT,
        [1, 0, 0, 1, 0, 1, 0, 0],
        [255, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    ];
    let grant = |to: &[u8; 32], epoch: u64, passes: u8, tail: Tail<'_>| {
        let after = [&epoch.to_be_bytes()[..], &[passes, 0, 0]].concat();
        let fields = [&object[..], to, &[5; 32], &person, &after];
        entry(3, &fields, tail)
    };
    for (depth, levels) in (1u8..).zip(levels) {
        for passes in [3 - depth, 4 - depth] {
            let name = format!("grant-{depth}-passes-{passes}");
            out.push((name, levels, grant(&person, 1, passes, &[])));
        }
    }
    // Its expiry date has tag 8.
    let (last, over) = (date(-1, 999_999_999), date(-1, 1_000_000_000));
    for (name, record) in [
        ("group", grant(&group(1), 1, 0, &[(8, &last)])),
        ("date", grant(&person, 1, 0, &[(8, &over)])),
        ("epoch-0", grant(&person, 0, 0, &[])),
        ("nobody", grant(&[0; 32], 1, 0, &[])),
    ] {
        out.push((format!("grant-{name}"), FIRST_GRANT, record));
    }
    out
}

/// How many empty later fields fit a realm's record of `octets`.
fn most_fields(octets: usize) -> usize {
    // The arm and its length, the ID, a name of one octet, the two
    // settings, and the count.
    (octets - 6 - 32 - 5 - 8 - 4) / 6
}

/// `tree-record`'s input for a realm's record with later fields, of about
/// `octets` octets (`tests/linear.rs`).
pub fn later_fields(octets: usize) -> Vec<u8> {
    let fields: Vec<(u16, &[u8])> = (0..most_fields(octets) as u16)
        .map(|n| (7 + n, &b""[..]))
        .collect();
    own(FIRST_GRANT, &realm(b"a", 600, 365, &fields))
}

/// `tree-record`'s seeds:
///
/// - every line of the generated vectors for an entry, and the golden
///   file's records;
/// - [`records`], each at its own path;
/// - each of them that belongs somewhere, at the next one's path, at an
///   object's head and in the catalog's tree, and cut short.
pub fn record_seeds() -> Seeds {
    let mut out: Seeds = vec![("empty".into(), Vec::new())];
    for v in seeds::wire_vectors(&interface().wire[0]) {
        if v.rule == "t-entry" {
            out.push((format!("vectors-{}", v.line), own(FIRST_GRANT, &v.octets)));
        }
    }
    for (n, (words, octets)) in golden("entry").enumerate() {
        out.push((
            format!("golden-{}-{n}", words[0]),
            own(FIRST_GRANT, &unhex(octets)),
        ));
    }
    let records = records();
    for (name, hint, record) in &records {
        out.push((name.clone(), own(*hint, record)));
    }
    let short: Vec<_> = records.iter().filter(|(_, _, r)| r.len() < 4_096).collect();
    for (n, (name, hint, record)) in short.iter().enumerate() {
        let (_, _, next) = short[(n + 1) % short.len()];
        let mut place = [0; 33];
        place[25..].copy_from_slice(hint);
        let next = model::own_path(next, &place).unwrap_or(place);
        out.push((
            format!("{name}-elsewhere"),
            [&[0], &next[..], record].concat(),
        ));
        out.push((
            format!("{name}-catalog"),
            [&[0], &[5; 33][..], record].concat(),
        ));
        out.push((
            format!("{name}-cut"),
            own(*hint, &record[..record.len() - 1]),
        ));
    }
    out
}
