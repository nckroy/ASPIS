// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The stored form of a node: it round-trips, and every other octet
//! string is refused.

mod common;

use aspis_tree::{Addr, Hash, Link, Node, NodeError, Path, Prefix, RECORD_MAX, RecordRef};
use common::Rng;

fn link(rng: &mut Rng) -> Link {
    Link {
        hash: Hash::from_octets(rng.octets()),
        at: Addr(rng.next()),
    }
}

fn node(rng: &mut Rng, kind: u64) -> Node {
    let path = rng.path();
    match kind {
        0 => Node::Branch {
            prefix: Prefix::new(&path, 4 + rng.below(260) as u16).unwrap(),
            left: link(rng),
            right: link(rng),
        },
        1 => Node::Leaf {
            path,
            record: RecordRef {
                hash: Hash::from_octets(rng.octets()),
                len: rng.below(RECORD_MAX as u64 + 1) as u32,
                at: Addr(rng.next()),
            },
        },
        _ => Node::Marker {
            prefix: Prefix::new(&path, 8 * (2 + rng.below(32) as u16)).unwrap(),
            epoch: rng.next() | 1,
        },
    }
}

#[test]
fn nodes_round_trip() {
    let mut rng = Rng(0x6e6f_6465);
    for i in 0..9_000 {
        let n = node(&mut rng, i % 3);
        let stored = n.encode().unwrap();
        assert_eq!(Node::decode(&stored), Ok(n));
    }
}

/// Every change of one octet is refused, or is another node with exactly
/// that stored form.
#[test]
fn one_stored_form_each() {
    let mut rng = Rng(0x7374_6f72);
    let (mut taken, mut refused) = (0, 0);
    for i in 0..300 {
        let n = node(&mut rng, i % 3);
        let stored = n.encode().unwrap();
        for at in 0..Node::STORED_LEN {
            for octet in [0, 1, 2, 3, 4, 0x0f, 0x10, 0x80, 0xff] {
                let mut other = stored;
                other[at] = octet;
                match Node::decode(&other) {
                    Ok(o) => {
                        assert_eq!(o.encode(), Ok(other));
                        assert_eq!(o == n, other == stored);
                        assert!(o.hash().is_ok());
                        taken += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
        }
    }
    assert!(taken > 50_000 && refused > 50_000, "{taken}, {refused}");
}

/// The offsets that the module's table gives.
#[test]
fn the_layout() {
    let path = Path::new(1, [0xa5; 32]).unwrap();
    let l = |n: u8| Link {
        hash: Hash::from_octets([n; 32]),
        at: Addr(u64::from(n)),
    };
    let prefix = Prefix::new(&path, 16).unwrap();
    let branch = Node::Branch {
        prefix,
        left: l(7),
        right: l(9),
    };
    let s = branch.encode().unwrap();
    assert_eq!(s[..8], [1, 1, 0, 16, 0, 0, 0, 0]);
    assert_eq!(s[8..41], prefix.octets());
    assert_eq!(s[41..48], [0; 7]);
    assert_eq!((&s[48..80], &s[80..112]), (&[7; 32][..], &[9; 32][..]));
    assert_eq!(s[112..], [0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 9]);
    let leaf = Node::Leaf {
        path,
        record: RecordRef {
            hash: Hash::from_octets([7; 32]),
            len: 65_536,
            at: Addr(9),
        },
    };
    let s = leaf.encode().unwrap();
    assert_eq!(s[..8], [2, 1, 0, 0, 0, 1, 0, 0]);
    assert_eq!(s[8..41], path.octets());
    assert_eq!((&s[48..80], &s[80..112]), (&[7; 32][..], &[0; 32][..]));
    assert_eq!(s[112..], [0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0]);
    let s = Node::Marker { prefix, epoch: 9 }.encode().unwrap();
    assert_eq!(s[..8], [3, 1, 0, 16, 0, 0, 0, 0]);
    assert_eq!(s[8..41], prefix.octets());
    assert_eq!(s[41..112], [0; 71]);
    assert_eq!(s[112..], [0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0]);
}

/// Each refusal, by the reason a reader gets.
#[test]
fn refusals() {
    let mut rng = Rng(0x7265_6675);
    let stored = |n: Node| n.encode().unwrap();
    let path = Path::new(1, [0xff; 32]).unwrap();
    let branch = stored(Node::Branch {
        prefix: Prefix::new(&path, 16).unwrap(),
        left: link(&mut rng),
        right: link(&mut rng),
    });
    let leaf = stored(node(&mut rng, 1));
    let marker = stored(Node::Marker {
        prefix: Prefix::new(&path, 24).unwrap(),
        epoch: 1,
    });
    let check = |from: &[u8; 128], at: usize, octets: &[u8], why: NodeError| {
        let mut s = *from;
        s[at..at + octets.len()].copy_from_slice(octets);
        assert_eq!(Node::decode(&s), Err(why), "octets {octets:?} at {at}");
    };
    for s in [&branch, &leaf, &marker] {
        for kind in [0, 4, 0xff] {
            check(s, 0, &[kind], NodeError::Kind);
        }
        for version in [0, 2, 0xff] {
            check(s, 1, &[version], NodeError::Version);
        }
        check(s, 8, &[16], NodeError::Path);
        for at in 41..48 {
            check(s, at, &[1], NodeError::Unused);
        }
    }
    assert_eq!(Node::decode(&[0; 128]), Err(NodeError::Kind));
    // A branch's bit number, and the bits after its prefix.
    check(&branch, 2, &[1, 8], NodeError::Bits);
    check(&branch, 2, &[1, 9], NodeError::Bits);
    check(&branch, 2, &[0xff, 0xff], NodeError::Bits);
    check(&branch, 2, &[0, 15], NodeError::Path);
    check(&branch, 10, &[0x80], NodeError::Path);
    check(&branch, 40, &[1], NodeError::Path);
    let mut top = branch;
    top[8..41].fill(0);
    check(&top, 2, &[0, 3], NodeError::Bits);
    check(&top, 2, &[0, 0], NodeError::Bits);
    top[2..4].copy_from_slice(&[0, 4]);
    assert!(Node::decode(&top).is_ok());
    check(&branch, 7, &[1], NodeError::Unused);
    // A leaf's record length, and what it doesn't use.
    check(&leaf, 4, &[0, 1, 0, 1], NodeError::Length);
    check(&leaf, 4, &[0xff; 4], NodeError::Length);
    for at in [2, 3, 80, 111, 120, 127] {
        check(&leaf, at, &[1], NodeError::Unused);
    }
    // A marker's length, epoch, and what it doesn't use.
    check(&marker, 2, &[0, 25], NodeError::Bits);
    check(&marker, 2, &[0, 23], NodeError::Path);
    check(&marker, 2, &[1, 9], NodeError::Bits);
    check(&marker, 11, &[1], NodeError::Path);
    check(&marker, 112, &[0; 8], NodeError::Epoch);
    for at in [4, 7, 48, 79, 80, 111, 120, 127] {
        check(&marker, at, &[1], NodeError::Unused);
    }
    let mut short = marker;
    short[8..41].fill(0);
    check(&short, 2, &[0, 8], NodeError::Bits);
    check(&short, 2, &[0, 0], NodeError::Bits);
}

/// A node that can't be in a tree has no hash and no stored form.
#[test]
fn impossible_nodes() {
    let mut rng = Rng(0x696d_706f);
    let path = rng.path();
    let (left, right) = (link(&mut rng), link(&mut rng));
    let prefix = |bits| Prefix::new(&path, bits).unwrap();
    let refused = |n: Node, why: NodeError| {
        assert_eq!(n.check(), Err(why));
        assert_eq!(n.hash(), Err(why));
        assert_eq!(n.encode(), Err(why));
    };
    for bits in [0, 1, 2, 3, 264] {
        let n = Node::Branch {
            prefix: prefix(bits),
            left,
            right,
        };
        refused(n, NodeError::Bits);
    }
    for bits in 0..=264 {
        let n = Node::Marker {
            prefix: prefix(bits),
            epoch: 1,
        };
        if bits % 8 == 0 && bits >= 16 {
            assert!(n.hash().is_ok(), "{bits} bits");
        } else {
            refused(n, NodeError::Bits);
        }
    }
    let n = Node::Marker {
        prefix: prefix(16),
        epoch: 0,
    };
    refused(n, NodeError::Epoch);
    let record = RecordRef {
        hash: left.hash,
        len: RECORD_MAX as u32 + 1,
        at: Addr(0),
    };
    refused(Node::Leaf { path, record }, NodeError::Length);
}

/// A hash covers a node's place and what it links to, and nothing that
/// only the store knows.
#[test]
fn what_a_hash_covers() {
    let mut rng = Rng(0x636f_7665);
    let (a, b) = (link(&mut rng), link(&mut rng));
    let path = Path::new(1, [0x5a; 32]).unwrap();
    let branch = |bits, left, right| {
        let prefix = Prefix::new(&path, bits).unwrap();
        Node::Branch {
            prefix,
            left,
            right,
        }
    };
    let hash = |n: Node| n.hash().unwrap();
    let base = hash(branch(12, a, b));
    assert_ne!(base, hash(branch(12, b, a)));
    assert_ne!(base, hash(branch(13, a, b)));
    // 0x5a's bits 2 and 0 of the octet: the same 33 octets, but another
    // bit number.
    let (p, q) = (branch(9, a, b), branch(8, a, b));
    let octets = |n: &Node| match n {
        Node::Branch { prefix, .. } => prefix.octets(),
        _ => panic!(),
    };
    assert_eq!(octets(&p), octets(&q));
    assert_ne!(hash(p), hash(q));
    let moved = Link { at: Addr(1), ..a };
    assert_eq!(base, hash(branch(12, moved, b)));
    let leaf = |len, at| Node::Leaf {
        path,
        record: RecordRef {
            hash: a.hash,
            len,
            at: Addr(at),
        },
    };
    assert_eq!(hash(leaf(1, 1)), hash(leaf(2, 2)));
    let marker = |bits, epoch| Node::Marker {
        prefix: Prefix::new(&path, bits).unwrap(),
        epoch,
    };
    assert_ne!(hash(marker(16, 1)), hash(marker(16, 2)));
    let zero = Path::new(1, [0; 32]).unwrap();
    let zeros = |bits| Node::Marker {
        prefix: Prefix::new(&zero, bits).unwrap(),
        epoch: 1,
    };
    assert_ne!(hash(zeros(16)), hash(zeros(24)));
}
