// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `After`, a tree with a set of changes over it, against what the tree's own
//! `apply` makes of the two.

mod common;

use std::ops::ControlFlow;

use aspis_policy::{
    After, Change, Records,
    records::{Each, Nothing, Place},
};
use aspis_tree::{
    self as tree, Addr, Cursor, Error, Found, Item, Link, Node, Nodes, Path, Prefix, ReadNodes,
    RecordRef, Was, get, hash,
};
use aspis_tree_replica::{Damaged, tree::Held};
use common::Rng;

/// Nodes that are never given back, so that the tree before a change stays.
#[derive(Default)]
struct Store {
    nodes: Vec<Node>,
    records: Vec<Vec<u8>>,
}

struct View<'a>(&'a Store);

impl ReadNodes for View<'_> {
    type Error = ();

    fn read(&mut self, at: Addr) -> Result<Node, ()> {
        self.0.nodes.get(at.0 as usize).copied().ok_or(())
    }
}

impl ReadNodes for Store {
    type Error = ();

    fn read(&mut self, at: Addr) -> Result<Node, ()> {
        View(self).read(at)
    }
}

impl Nodes for Store {
    fn add(&mut self, node: &Node) -> Result<Addr, ()> {
        self.nodes.push(*node);
        Ok(Addr(self.nodes.len() as u64 - 1))
    }

    fn free(&mut self, _: Addr) -> Result<(), ()> {
        Ok(())
    }

    fn detach(&mut self, _: Link) -> Result<(), ()> {
        Ok(())
    }
}

/// A tree of nodes, at one of its epochs.
struct Real<'s> {
    store: &'s Store,
    top: Option<Link>,
}

impl Records for Real<'_> {
    fn get(&self, path: &Path) -> Result<Held<'_>, Damaged> {
        Ok(match get(&mut View(self.store), self.top, path).unwrap() {
            Found::Present(r) => Held::Record(&self.store.records[r.at.0 as usize]),
            Found::Revoked { prefix, epoch } => Held::Revoked { prefix, epoch },
            Found::Absent => Held::Absent,
        })
    }

    fn walk<'a>(
        &'a self,
        under: Prefix,
        after: Option<Path>,
        each: Each<'_, 'a>,
    ) -> Result<(), Damaged> {
        let mut cursor = Cursor::new(self.top, under, after);
        while let Some(item) = cursor.next(&mut View(self.store)).unwrap() {
            let place = match item {
                Item::Leaf { path, record } => Place::Record {
                    path,
                    octets: &self.store.records[record.at.0 as usize],
                },
                Item::Marker { prefix, epoch } => Place::Marker { prefix, epoch },
            };
            if each(place).is_break() {
                break;
            }
        }
        Ok(())
    }
}

fn everything() -> Prefix {
    Prefix::from_octets(0, [0; 33]).unwrap()
}

/// At most `most` things of a walk.
fn walked(
    records: &dyn Records,
    under: Prefix,
    after: Option<Path>,
    most: usize,
) -> Vec<Place<'_>> {
    let mut out = Vec::new();
    if most > 0 {
        let each: Each<'_, '_> = &mut |place| {
            out.push(place);
            if out.len() == most {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        };
        records.walk(under, after, each).unwrap();
    }
    out
}

/// A path of few, so that changes meet: they differ in some octets near the
/// start and in the last.
fn path(rng: &mut Rng) -> Path {
    let mut octets = [0; 33];
    octets[0] = 1 + rng.below(3) as u8;
    for at in [1, 2, 16, 32] {
        octets[at] = rng.below(3) as u8 * 0x41;
    }
    Path::from_octets(octets).unwrap()
}

fn prefix(rng: &mut Rng) -> Prefix {
    // Mostly deep ones. A few are of a length that no marker has.
    let octets = [2, 3, 3, 17, 17, 33, 33, 33, 1][rng.below(9)];
    Prefix::new(&path(rng), 8 * octets).unwrap()
}

enum Ask {
    Put(Path, Vec<u8>),
    Delete(Path),
    Revoke(Prefix),
}

/// A set of up to 12 changes. Most are in order and possible.
fn asks(rng: &mut Rng, now: &Real<'_>) -> Vec<Ask> {
    let mut asks: Vec<Ask> = (0..1 + rng.below(12))
        .map(|_| match rng.below(8) {
            0..5 => {
                let mut record = vec![0; rng.below(20)];
                record.fill_with(|| rng.next() as u8);
                Ask::Put(path(rng), record)
            }
            5 | 6 => Ask::Delete(path(rng)),
            _ => Ask::Revoke(prefix(rng)),
        })
        .collect();
    let place = |ask: &Ask| match ask {
        Ask::Put(path, _) | Ask::Delete(path) => Prefix::whole(path),
        Ask::Revoke(prefix) => *prefix,
    };
    // One set in 16 is left as it came, and one in 16 may ask for what isn't
    // possible.
    if rng.below(16) > 0 {
        asks.sort_by_key(place);
        asks.dedup_by(|later, first| place(first).overlaps(&place(later)));
    }
    if rng.below(16) > 0 {
        asks.retain(|ask| match ask {
            Ask::Put(path, _) => !matches!(now.get(path), Ok(Held::Revoked { .. })),
            Ask::Delete(path) => matches!(now.get(path), Ok(Held::Record(_))),
            Ask::Revoke(prefix) => prefix.bits() > 8,
        });
    }
    asks
}

/// 200 histories of sets, each asked of the tree before it and compared with
/// the tree after it.
#[test]
fn after_is_what_apply_makes() {
    let (mut taken, mut refused, mut idle) = (0, 0, 0);
    for seed in 0..200 {
        let rng = &mut Rng(seed);
        let mut store = Store::default();
        let mut top = None;
        for epoch in 1..=6 {
            let asks = asks(rng, &Real { store: &store, top });
            let changes: Vec<Change<'_>> = asks
                .iter()
                .map(|ask| match ask {
                    Ask::Put(path, record) => Change::Put {
                        path: *path,
                        record,
                    },
                    Ask::Delete(path) => Change::Delete { path: *path },
                    Ask::Revoke(prefix) => Change::Revoke { prefix: *prefix },
                })
                .collect();
            let same: Vec<tree::Change> = asks
                .iter()
                .map(|ask| match ask {
                    Ask::Put(path, record) => {
                        store.records.push(record.clone());
                        tree::Change::Put {
                            path: *path,
                            record: RecordRef {
                                hash: hash::record(record),
                                len: record.len() as u32,
                                at: Addr(store.records.len() as u64 - 1),
                            },
                            was: Was::Any,
                        }
                    }
                    Ask::Delete(path) => tree::Change::Delete {
                        path: *path,
                        was: Was::Any,
                    },
                    Ask::Revoke(prefix) => tree::Change::Revoke { prefix: *prefix },
                })
                .collect();
            let made = tree::apply(&mut store, top, epoch, &same);

            let before = Real { store: &store, top };
            let after = match (After::new(&before, epoch, &changes), made) {
                (Ok(after), Ok(made)) => {
                    let real = Real {
                        store: &store,
                        top: made,
                    };
                    let whole = walked(&real, everything(), None, usize::MAX);
                    assert_eq!(
                        walked(&after, everything(), None, usize::MAX),
                        whole,
                        "seed {seed}, epoch {epoch}"
                    );
                    for _ in 0..40 {
                        let at = path(rng);
                        assert_eq!(after.get(&at), real.get(&at), "seed {seed}: {at:?}");
                        let under = prefix(rng);
                        let from = (rng.below(2) == 0).then(|| path(rng));
                        let most = rng.below(6);
                        assert_eq!(
                            walked(&after, under, from, most),
                            walked(&real, under, from, most),
                            "seed {seed}: under {under:?} from {from:?}"
                        );
                    }
                    if whole == walked(&before, everything(), None, usize::MAX) {
                        idle += 1;
                    }
                    taken += 1;
                    made
                }
                (Err(ours), Err(theirs)) => {
                    // The store of the test can't fail.
                    assert_eq!(
                        format!("{ours:?}"),
                        format!("{theirs:?}"),
                        "seed {seed}, epoch {epoch}"
                    );
                    refused += 1;
                    top
                }
                (ours, theirs) => panic!(
                    "seed {seed}, epoch {epoch}: {:?}, and apply says {theirs:?}",
                    ours.map(|_| ())
                ),
            };
            top = after;
        }
    }
    // The sets were of every kind.
    assert!(
        taken > 900 && refused > 50 && idle > 5,
        "{taken} {refused} {idle}"
    );
}

/// The refusals that the seeded sets reach seldom or never.
#[test]
fn a_set_that_the_tree_refuses_is_refused() {
    let at = path(&mut Rng(1));
    let put = Change::Put {
        path: at,
        record: &[1],
    };
    let long = vec![0; tree::RECORD_MAX + 1];
    let cases: [(u64, Vec<Change<'_>>, Error<Damaged>); 5] = [
        (0, vec![put], Error::Epoch),
        (
            1,
            vec![Change::Put {
                path: at,
                record: &long,
            }],
            Error::Length(0),
        ),
        (1, vec![put, put], Error::Overlap(1)),
        (1, vec![Change::Delete { path: at }], Error::Absent(0)),
        (
            1,
            vec![Change::Revoke {
                prefix: everything(),
            }],
            Error::Prefix(0),
        ),
    ];
    for (epoch, changes, want) in cases {
        assert_eq!(
            After::new(&Nothing, epoch, &changes).map(|_| ()).err(),
            Some(want)
        );
    }
    let longest = Change::Put {
        path: at,
        record: &long[1..],
    };
    let changes = [longest];
    let after = After::new(&Nothing, 1, &changes).unwrap();
    assert_eq!(after.get(&at), Ok(Held::Record(&long[1..])));
    assert_eq!(walked(&after, everything(), None, 9).len(), 1);
    assert_eq!(Nothing.get(&at), Ok(Held::Absent));
}
