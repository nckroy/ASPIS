// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A model of the source: `aspis.tree` over plain maps, written without the
//! service. It can refuse a call, lie in it, fork, be late with a signature
//! and move on in the middle of a read.

use std::{cell::RefCell, num::NonZeroU32, rc::Rc};

use aspis_crypto::composite::RANDOMNESS_LEN;
use aspis_interfaces::aspis::{
    audit::v1::{
        MINOR as AUDIT,
        types::{ChangeSet, NewCrl, NewKey, What, u1 as logged},
    },
    tree::v1::{
        MINOR,
        types::{FileKind, Item as Listed, Leaf, Marker},
    },
};
use aspis_tree::{
    Addr, Builder, Hash, Item, Link, Node, Nodes, Path, Prefix, ReadNodes, RecordRef, hash, prove,
    root,
    root::{Contents, RootBody, SignedRoot, TreeKey},
};
use aspis_tree_replica::source::*;
use idl_rt::{
    view::{Array, Bytes, Seq, Unknown},
    wire::{EncodeCx, EncodeError, Writer},
};

use super::{
    authz::{
        check::Plain,
        model::KEYS,
        papers::MADE,
        records::{Ask, Asks, genesis, realm},
    },
    papers::Papers,
};

/// A call, for the tests that pick one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Call {
    Newest,
    Trust,
    File(FileKind),
    Changes(u64),
    List,
    Record,
    Prove,
}

/// What becomes of a call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fate {
    Well,
    Refused(Refused),
    /// The answer has something else in it than what was signed.
    Wrong,
}

/// Decides each call's fate, by its number since the hook was set. It may
/// change the source before the call is answered.
type Hook = Box<dyn FnMut(&mut Inner, usize, Call) -> Fate>;

/// One epoch.
pub struct Epoch {
    pub plain: Plain,
    what: Vec<u8>,
    pub body: RootBody,
    pub root: Vec<u8>,
}

pub struct Inner {
    pub papers: Papers,
    /// Every epoch, from 1.
    pub epochs: Vec<Epoch>,
    /// How many of the newest have no signature yet.
    pub waiting: usize,
    /// Epochs up to this one were erased from the log.
    pub erased: u64,
    /// Whether there is a root that may be served.
    pub serves: bool,
    /// The most octets of an answer's part, and of a page.
    pub part: usize,
    pub date: Option<i64>,
    pub calls: Vec<Call>,
    hook: Option<Hook>,
}

/// The source, which the test and the replica share.
#[derive(Clone)]
pub struct Model(Rc<RefCell<Inner>>);

fn encode(f: impl Fn(&mut Writer<'_>) -> Result<(), EncodeError>) -> Vec<u8> {
    let mut measured = Writer::measure();
    f(&mut measured).unwrap();
    let mut out = vec![0; measured.len()];
    f(&mut Writer::new(&mut out)).unwrap();
    out
}

fn array<const N: u32>(octets: &[u8]) -> Array<'_, u8, N> {
    Array(Seq::from(octets))
}

fn change(ask: &Ask) -> logged::Change<'_> {
    match ask {
        Ask::Put { path, record, was } => logged::Change::Put(logged::Put {
            path: array(path),
            length: record.len() as u32,
            was: was.as_ref().map(|was| array(was)),
        }),
        Ask::Delete { path, was } => logged::Change::Delete(logged::Delete {
            path: array(path),
            was: array(was),
        }),
        Ask::Revoke(prefix) => logged::Change::Revoke(logged::Revoke {
            prefix: Bytes::from(&prefix[..]),
        }),
    }
}

/// What a set, a new key or a new CRL is in the log.
fn what_of(epoch: u64, set: &Asks, papers: &Papers, kind: u8) -> Vec<u8> {
    let changes: Vec<_> = set.changes.iter().map(change).collect();
    let records = set.records();
    let what = match kind {
        1 => What::ChangeSet(ChangeSet {
            epoch,
            changes: Seq::from(&changes[..]),
            records: Bytes::from(&records[..]),
            unknown_: Unknown::default(),
        }),
        3 => What::NewKey(NewKey {
            epoch,
            generation: papers.generation,
            key: array(&[0; 32]),
            crl_number: papers.crl_number,
            changes: Seq::from(&changes[..]),
            records: Bytes::from(&records[..]),
            unknown_: Unknown::default(),
        }),
        _ => What::NewCrl(NewCrl {
            epoch,
            crl_number: papers.crl_number,
            crl: array(&[0; 32]),
            unknown_: Unknown::default(),
        }),
    };
    encode(|w| {
        what.encode(
            w,
            &EncodeCx {
                minor: AUDIT,
                ..EncodeCx::ANY
            },
        )
    })
}

/// A tree of nodes, made anew from a plain map.
#[derive(Default)]
struct Store(Vec<Node>);

impl ReadNodes for Store {
    type Error = ();

    fn read(&mut self, at: Addr) -> Result<Node, ()> {
        self.0.get(at.0 as usize).copied().ok_or(())
    }
}

impl Nodes for Store {
    fn add(&mut self, node: &Node) -> Result<Addr, ()> {
        self.0.push(*node);
        Ok(Addr(self.0.len() as u64 - 1))
    }

    fn free(&mut self, _: Addr) -> Result<(), ()> {
        Err(())
    }

    fn detach(&mut self, _: Link) -> Result<(), ()> {
        Err(())
    }
}

/// The items of a plain map in order, with their records.
fn items(plain: &Plain) -> Vec<(Prefix, Item, Option<&Vec<u8>>)> {
    let mut all = Vec::new();
    for (path, octets) in &plain.records {
        let record = RecordRef {
            hash: hash::record(octets),
            len: octets.len() as u32,
            at: Addr(0),
        };
        let path = *path;
        all.push((
            Prefix::whole(&path),
            Item::Leaf { path, record },
            Some(octets),
        ));
    }
    for (prefix, epoch) in &plain.markers {
        let (prefix, epoch) = (*prefix, *epoch);
        all.push((prefix, Item::Marker { prefix, epoch }, None));
    }
    all.sort_by_key(|(place, ..)| *place);
    all
}

/// An item as a page has it. A longer record has to be asked for.
fn listed(item: &Item, record: Option<&Vec<u8>>) -> Vec<u8> {
    let cx = EncodeCx {
        minor: MINOR,
        ..EncodeCx::ANY
    };
    match item {
        Item::Leaf { path, record: at } => {
            let record = record.filter(|record| record.len() <= 2_048);
            let leaf = Listed::Leaf(Leaf {
                path: array(path.as_octets()),
                hash: array(at.hash.as_octets()),
                length: at.len,
                record: record.map(|record| Bytes::from(&record[..])),
            });
            encode(|w| leaf.encode(w, &cx))
        }
        Item::Marker { prefix, epoch } => {
            let octets = &prefix.as_octets()[..usize::from(prefix.bits() / 8)];
            let marker = Listed::Marker(Marker {
                prefix: Bytes::from(octets),
                epoch: *epoch,
            });
            encode(|w| marker.encode(w, &cx))
        }
    }
}

/// Every page of a tree, each of at most `most` octets, with the records that
/// aren't in it.
pub fn pages(plain: &Plain, most: usize, mut each: impl FnMut(&[u8], &[(Path, &[u8])])) {
    let (mut page, mut longer) = (Vec::new(), Vec::new());
    for (_, item, record) in items(plain) {
        let octets = listed(&item, record);
        if !page.is_empty() && page.len() + octets.len() > most {
            each(&page, &longer);
            page.clear();
            longer.clear();
        }
        page.extend(octets);
        if let (Item::Leaf { path, .. }, Some(record)) = (item, record)
            && record.len() > 2_048
        {
            longer.push((path, &record[..]));
        }
    }
    each(&page, &longer);
}

fn build(plain: &Plain) -> (Store, Option<Link>) {
    let mut store = Store::default();
    let mut builder = Builder::new();
    for (_, item, _) in items(plain) {
        builder.push(&mut store, &item).unwrap();
    }
    let top = builder.finish(&mut store).unwrap();
    (store, top)
}

pub fn root_of(plain: &Plain) -> Hash {
    root(build(plain).1)
}

/// A tree that differs in one record, whose length stays.
fn altered(plain: &Plain) -> Plain {
    let mut plain = plain.clone();
    let last = plain.records.values_mut().next_back().unwrap();
    *last.last_mut().unwrap() ^= 1;
    plain
}

fn part(octets: &[u8], from: u32, most: usize) -> Part {
    let rest = octets.get(from as usize..).unwrap_or_default();
    Part {
        octets: rest[..rest.len().min(most)].to_vec(),
        length: octets.len() as u32,
    }
}

impl Inner {
    fn key(&self) -> TreeKey {
        let key = KEYS[self.papers.key].verifying_key().clone();
        TreeKey::new(NonZeroU32::new(self.papers.generation).unwrap(), key)
    }

    pub fn epoch(&self) -> u64 {
        self.epochs.len() as u64
    }

    /// The tree of the newest epoch.
    pub fn plain(&self) -> &Plain {
        &self.epochs.last().unwrap().plain
    }

    fn sign(&self, body: RootBody) -> Vec<u8> {
        let random = [9; RANDOMNESS_LEN];
        body.sign(&KEYS[self.papers.key], &random).unwrap().encode()
    }

    fn add(&mut self, plain: Plain, what: Vec<u8>) {
        let contents = Contents {
            tree: root_of(&plain),
            audit: hash::record(&what),
            issued: None,
        };
        let key = self.key();
        let body = match self.epochs.last() {
            None => RootBody::first(realm(), &key, contents),
            Some(last) if last.body.generation() < key.generation() => {
                RootBody::next_generation(&last.body, &key, contents).unwrap()
            }
            Some(last) => {
                let root = SignedRoot::decode(&last.root).unwrap();
                let root = root.verify(&realm(), &key).unwrap();
                RootBody::next(&root, &key, contents).unwrap()
            }
        };
        let root = self.sign(body);
        self.epochs.push(Epoch {
            plain,
            what,
            body,
            root,
        });
    }

    /// Makes the next epoch by this set.
    pub fn make(&mut self, set: &Asks) {
        self.next(set, 1);
    }

    fn next(&mut self, set: &Asks, kind: u8) {
        let epoch = self.epoch() + 1;
        let mut plain = self
            .epochs
            .last()
            .map_or_else(Plain::default, |e| e.plain.clone());
        plain.apply(set, epoch);
        let what = what_of(epoch, set, &self.papers, kind);
        self.add(plain, what);
    }

    /// Makes an epoch with this tree, whatever was there before. The log is
    /// erased up to it, so nobody can follow.
    pub fn jump(&mut self, plain: Plain) {
        self.add(plain, Vec::new());
        self.erased = self.epoch();
    }

    /// A new key, or a new CRL if the generation stays.
    pub fn replace(&mut self, papers: Papers, set: &Asks) {
        let kind = if papers.generation > self.papers.generation {
            3
        } else {
            4
        };
        self.papers = papers;
        self.next(set, kind);
    }

    /// **The key's thief signs another history:** the newest epoch once more,
    /// with another tree.
    pub fn fork(&mut self) {
        let last = self.epochs.last().unwrap();
        let plain = altered(&last.plain);
        let mut octets = last.body.octets();
        // The tree's root is the last but one of the hashes before the date.
        let at = octets.len() - 1 - 64;
        octets[at..at + 32].copy_from_slice(root_of(&plain).as_octets());
        let body = RootBody::decode(&octets).unwrap();
        let root = self.sign(body);
        let last = self.epochs.last_mut().unwrap();
        (last.plain, last.body, last.root) = (plain, body, root);
    }

    fn signed(&self) -> Option<&Epoch> {
        let at = self.epochs.len().checked_sub(1 + self.waiting)?;
        self.epochs.get(at)
    }

    fn enter(&mut self, call: Call) -> Result<bool, Refused> {
        assert!(self.calls.len() < 200_000, "it never stops asking");
        let number = self.calls.len();
        self.calls.push(call);
        let fate = match self.hook.take() {
            None => Fate::Well,
            Some(mut hook) => {
                let fate = hook(self, number, call);
                self.hook.get_or_insert(hook);
                fate
            }
        };
        match fate {
            Fate::Well => Ok(false),
            Fate::Wrong => Ok(true),
            Fate::Refused(e) => Err(e),
        }
    }

    /// The tree that `list` and `record` read.
    fn read(&self, epoch: u64, wrong: bool) -> Result<Plain, Refused> {
        if epoch != self.epoch() {
            return Err(Refused::Moved(self.epoch()));
        }
        Ok(if wrong {
            altered(self.plain())
        } else {
            self.plain().clone()
        })
    }
}

impl Model {
    /// A realm with these papers at epoch 1, with aspis-authz's genesis.
    pub fn new(papers: Papers) -> Self {
        let mut inner = Inner {
            papers,
            epochs: Vec::new(),
            waiting: 0,
            erased: 0,
            serves: true,
            part: 8_192,
            date: Some(MADE),
            calls: Vec::new(),
            hook: None,
        };
        inner.make(&genesis());
        Self(Rc::new(RefCell::new(inner)))
    }

    /// The source, to look at it or to change it.
    pub fn at(&self) -> std::cell::RefMut<'_, Inner> {
        self.0.borrow_mut()
    }

    /// Counts the calls anew, and lets this decide what becomes of them.
    pub fn hook(&self, hook: impl FnMut(&mut Inner, usize, Call) -> Fate + 'static) {
        let mut inner = self.at();
        inner.calls.clear();
        inner.hook = Some(Box::new(hook));
    }

    /// The calls since they were last counted.
    pub fn calls(&self) -> Vec<Call> {
        self.at().calls.clone()
    }

    /// All goes well again, and the calls are counted anew.
    pub fn all_well(&self) {
        let mut inner = self.at();
        inner.calls.clear();
        inner.hook = None;
    }
}

impl Source for Model {
    fn newest(&mut self) -> Result<Newest, Refused> {
        let mut s = self.at();
        let wrong = s.enter(Call::Newest)?;
        let mut root = s.signed().filter(|_| s.serves).map(|e| e.root.clone());
        if wrong && let Some(root) = &mut root {
            // The first octet of the tree's root, which is signed.
            root[128] ^= 1;
        }
        Ok(Newest {
            current: root.is_some() && s.waiting == 0,
            root,
            crl_number: s.papers.crl_number,
        })
    }

    fn trust(&mut self) -> Result<Trust, Refused> {
        let mut s = self.at();
        let wrong = s.enter(Call::Trust)?;
        let mut certificate = s.papers.tree.clone();
        if wrong {
            *certificate.last_mut().unwrap() ^= 1;
        }
        Ok(Trust {
            certificate,
            crl_number: s.papers.crl_number,
            crl_length: s.papers.crl.len() as u32,
        })
    }

    fn file(&mut self, which: FileKind, from: u32) -> Result<Part, Refused> {
        let mut s = self.at();
        let wrong = s.enter(Call::File(which))?;
        let mut octets = match which {
            FileKind::ROOT_CERTIFICATE => s.papers.root.clone(),
            FileKind::CRL => s.papers.crl.clone(),
            _ => return Err(Refused::Absent),
        };
        if wrong {
            *octets.last_mut().unwrap() ^= 1;
        }
        Ok(part(&octets, from, s.part))
    }

    fn changes(&mut self, epoch: u64, from: u32) -> Result<Part, Refused> {
        let mut s = self.at();
        let wrong = s.enter(Call::Changes(epoch))?;
        if epoch > s.epoch() {
            return Err(Refused::Moved(s.epoch()));
        }
        if epoch <= s.erased {
            return Err(Refused::Gone);
        }
        let mut what = s.epochs[epoch as usize - 1].what.clone();
        if wrong {
            // The last octet of the last record, or of the last prefix.
            *what.last_mut().unwrap() ^= 1;
        }
        Ok(part(&what, from, s.part))
    }

    fn list(&mut self, epoch: u64, after: Option<[u8; Path::LEN]>) -> Result<Page, Refused> {
        let mut s = self.at();
        let wrong = s.enter(Call::List)?;
        let plain = s.read(epoch, wrong)?;
        let mut page = Page {
            items: Vec::new(),
            more: false,
        };
        for (place, item, record) in items(&plain) {
            if after.is_some_and(|after| place.first().octets() <= after) {
                continue;
            }
            let octets = listed(&item, record);
            if !page.items.is_empty() && page.items.len() + octets.len() > s.part {
                page.more = true;
                break;
            }
            page.items.extend(octets);
        }
        Ok(page)
    }

    fn record(&mut self, epoch: u64, path: &Path, from: u32) -> Result<Part, Refused> {
        let mut s = self.at();
        let wrong = s.enter(Call::Record)?;
        let plain = s.read(epoch, false)?;
        let mut record = plain.records.get(path).ok_or(Refused::Absent)?.clone();
        if wrong {
            *record.last_mut().unwrap() ^= 1;
        }
        Ok(part(&record, from, s.part))
    }

    fn prove(&mut self, path: &Path) -> Result<Proved, Refused> {
        let mut s = self.at();
        let wrong = s.enter(Call::Prove)?;
        let signed = s.signed().filter(|_| s.serves).ok_or(Refused::NotNow)?;
        let plain = if wrong {
            altered(&signed.plain)
        } else {
            signed.plain.clone()
        };
        let (mut store, top) = build(&plain);
        let record = plain.records.get(path);
        Ok(Proved {
            epoch: signed.body.epoch().get(),
            record: record.filter(|record| record.len() <= 3_072).cloned(),
            proof: prove(&mut store, top, path).unwrap(),
        })
    }
}

impl Clock for Model {
    fn date(&mut self) -> Option<i64> {
        self.at().date
    }
}
