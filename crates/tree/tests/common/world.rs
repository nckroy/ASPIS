// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A tree in a store beside the model of it, changed together.

use aspis_tree::{
    Addr, Builder, Change, Cursor, Error, Found, Hash, Item, Link, Path, Prefix, RecordRef, Was,
    apply, get, hash, root,
};

use super::{
    Rng,
    model::{self, Answer, Model, Op, Refused},
    store::{Fail, Store},
};

/// The record with this hash, with a length and an address that follow from
/// it, so that a test sees whether a reader gets them back.
pub fn record_ref(hash: Hash) -> RecordRef {
    let o = hash.octets();
    RecordRef {
        hash,
        len: u32::from(o[0]),
        at: Addr(u64::from_be_bytes(o[..8].try_into().unwrap())),
    }
}

/// A record of its own.
pub fn record(rng: &mut Rng) -> RecordRef {
    record_ref(hash::record(&rng.octets::<8>()))
}

/// A path that shares many bits with others, or few.
pub fn some_path(rng: &mut Rng, dense: bool) -> Path {
    if !dense {
        return rng.path();
    }
    let key = std::array::from_fn(|i| {
        if i < 3 || rng.below(10) == 0 {
            *rng.pick(&[0, 0, 0, 1, 128])
        } else {
            0
        }
    });
    Path::new(rng.below(2) as u8, key).unwrap()
}

/// `path` with bit `n` changed.
pub fn flip(path: &Path, n: u16) -> Path {
    let mut octets = path.octets();
    octets[usize::from(n / 8)] ^= 0x80 >> (n % 8);
    Path::from_octets(octets).unwrap()
}

/// The octets of a place, of which the model takes whole ones.
pub fn place(prefix: &Prefix) -> Vec<u8> {
    prefix.octets()[..usize::from(prefix.bits() / 8)].to_vec()
}

/// An item as the model has it.
pub fn plain(item: &Item) -> (String, model::Item) {
    let at = model::bits(&place(&item.place()));
    match item {
        Item::Leaf { record, .. } => {
            assert_eq!(*record, record_ref(record.hash));
            (at, model::Item::Leaf(record.hash.octets()))
        }
        Item::Marker { epoch, .. } => (at, model::Item::Marker(*epoch)),
    }
}

/// The model's items, as the library has them.
pub fn items(model: &Model) -> Vec<Item> {
    let item = |(at, item): (&String, &model::Item)| {
        let path = Path::from_octets(model::octets(at)).unwrap();
        match item {
            model::Item::Leaf(record) => Item::Leaf {
                path,
                record: record_ref(Hash::from_octets(*record)),
            },
            model::Item::Marker(epoch) => Item::Marker {
                prefix: Prefix::new(&path, at.len() as u16).unwrap(),
                epoch: *epoch,
            },
        }
    };
    model.0.iter().map(item).collect()
}

/// The model after a batch, with what its revocations took away, or the
/// first change that is refused.
#[allow(clippy::type_complexity)]
pub fn batch(
    model: &Model,
    epoch: u64,
    changes: &[Change],
) -> Result<(Model, Vec<(String, model::Item)>), Error<Fail>> {
    let mut model = model.clone();
    let mut gone = Vec::new();
    for (i, change) in changes.iter().enumerate() {
        let expected = |was: &Was| match was {
            Was::Any => None,
            Was::Absent => Some(None),
            Was::Record(hash) => Some(Some(hash.octets())),
        };
        let (op, was) = match change {
            Change::Put { record, was, .. } => (Op::Put(record.hash.octets()), expected(was)),
            Change::Delete { was, .. } => (Op::Delete, expected(was)),
            Change::Revoke { .. } => (Op::Revoke(epoch), None),
        };
        match model.change(&place(&change.place()), op, was) {
            Ok(items) => gone.extend(items),
            Err(Refused::Revoked) => return Err(Error::Revoked(i)),
            Err(Refused::Absent) => return Err(Error::Absent(i)),
            Err(Refused::Conflict) => return Err(Error::Conflict(i)),
        }
    }
    Ok((model, gone))
}

#[derive(Clone, Default, Debug)]
pub struct World {
    pub store: Store,
    pub top: Option<Link>,
    pub model: Model,
}

impl World {
    /// Applies a batch to both. They agree on whether it is refused and
    /// why, on the root, on what a revocation dropped, and on the number of
    /// nodes that are left: one for each item, and one fewer branches.
    pub fn apply(&mut self, epoch: u64, changes: &[Change]) -> Result<(), Error<Fail>> {
        let want = batch(&self.model, epoch, changes);
        let got = apply(&mut self.store, self.top, epoch, changes);
        let (model, mut gone) = match (want, got) {
            (Ok(want), Ok(top)) => {
                self.top = top;
                want
            }
            (Err(want), Err(got)) => {
                assert_eq!(got, want, "{changes:?}");
                self.store.abandon();
                self.sound();
                return Err(got);
            }
            (want, got) => panic!("the model says {want:?}, the library {got:?}"),
        };
        self.model = model;
        let mut swept: Vec<_> = self.store.commit().iter().map(plain).collect();
        swept.sort_by(|a, b| a.0.cmp(&b.0));
        gone.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(swept, gone);
        self.sound();
        Ok(())
    }

    /// Loads sorted items.
    pub fn load(items: &[Item]) -> Self {
        let mut world = Self::default();
        let mut builder = Builder::new();
        for item in items {
            builder.push(&mut world.store, item).unwrap();
            let at = place(&item.place());
            world.model.add(&at, plain(item).1);
        }
        world.top = builder.finish(&mut world.store).unwrap();
        assert!(world.store.commit().is_empty());
        world.sound();
        world
    }

    /// The root is the model's, and the store holds the tree's nodes alone.
    pub fn sound(&self) {
        assert_eq!(root(self.top).octets(), self.model.root());
        let items = self.model.0.len();
        assert_eq!(self.store.nodes.len(), (2 * items).saturating_sub(1));
    }

    pub fn answer(&self, path: &Path) -> Answer {
        self.model.answer(path.as_octets())
    }

    pub fn get(&mut self, path: &Path) -> Answer {
        match get(&mut self.store, self.top, path).unwrap() {
            Found::Present(record) => {
                assert_eq!(record, record_ref(record.hash));
                Answer::Present(record.hash.octets())
            }
            Found::Revoked { prefix, epoch } => {
                assert!(prefix.covers(path));
                Answer::Revoked(epoch)
            }
            Found::Absent => Answer::Absent,
        }
    }

    /// All that a cursor gives, in its order.
    pub fn list(&mut self, under: Prefix, after: Option<Path>) -> Vec<Item> {
        let mut cursor = Cursor::new(self.top, under, after);
        let mut items = Vec::new();
        while let Some(item) = cursor.next(&mut self.store).unwrap() {
            items.push(item);
            assert!(items.len() <= self.model.0.len(), "a cursor without end");
        }
        items
    }

    /// Paths worth asking about: every item's, one near it, and others.
    pub fn paths(&self, rng: &mut Rng, dense: bool) -> Vec<Path> {
        let mut paths = Vec::new();
        for item in items(&self.model) {
            let place = item.place();
            paths.extend([*place.first(), place.last()]);
            paths.push(flip(place.first(), 4 + rng.below(260) as u16));
        }
        paths.extend((0..6).map(|_| some_path(rng, dense)));
        paths
    }
}

/// The prefix of no bits, under which everything lies.
pub fn everything() -> Prefix {
    Prefix::new(&Path::new(0, [0; 32]).unwrap(), 0).unwrap()
}

/// A random tree of up to about 20 items, in its store.
pub fn some_world(rng: &mut Rng) -> World {
    let mut world = World::default();
    let dense = rng.below(3) > 0;
    for epoch in 1..=3 {
        let changes = good_changes(rng, &world, dense, 9);
        world.apply(epoch, &changes).unwrap();
    }
    world
}

/// A sorted batch of up to `most` changes. Some of them may be refused.
pub fn changes(rng: &mut Rng, world: &World, dense: bool, most: u64) -> Vec<Change> {
    let items = items(&world.model);
    let mut changes = Vec::new();
    for _ in 0..=rng.below(most) {
        // Half of the paths are an item's, or share most bits with one.
        let mut path = some_path(rng, dense);
        if !items.is_empty() && rng.below(2) == 0 {
            path = *rng.pick(&items).place().first();
            if rng.below(3) == 0 {
                path = flip(&path, 4 + rng.below(260) as u16);
            }
        }
        let was = match (rng.below(12), world.answer(&path)) {
            (0, _) => Was::Record(record(rng).hash),
            (1, _) => Was::Absent,
            (2..6, _) => Was::Any,
            (_, Answer::Present(hash)) => Was::Record(Hash::from_octets(hash)),
            _ => Was::Absent,
        };
        let there = matches!(world.answer(&path), Answer::Present(_));
        changes.push(match rng.below(20) {
            0..4 => Change::Revoke {
                prefix: Prefix::new(&path, 8 * (2 + rng.below(32) as u16)).unwrap(),
            },
            4 => Change::Delete { path, was },
            5..11 if there => Change::Delete { path, was },
            _ => Change::Put {
                path,
                record: record(rng),
                was,
            },
        });
    }
    changes.sort_by_key(Change::place);
    changes.dedup_by(|b, a| a.place().overlaps(&b.place()));
    changes
}

/// A batch without the changes that the model refuses.
pub fn good_changes(rng: &mut Rng, world: &World, dense: bool, most: u64) -> Vec<Change> {
    let mut changes = changes(rng, world, dense, most);
    // Each turn takes one out.
    while let Err(e) = batch(&world.model, 1, &changes) {
        let (Error::Revoked(i) | Error::Absent(i) | Error::Conflict(i)) = e else {
            panic!("{e:?}");
        };
        changes.remove(i);
    }
    changes
}
