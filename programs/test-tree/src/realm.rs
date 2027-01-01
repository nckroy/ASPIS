// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm, made by a rule: its records, the tree of each epoch with its
//! signed root, and what the log says that the epoch changed. [`who`](crate::who)
//! says what is in it.
//!
//! **Every run makes the same one, octet for octet,** so a reader follows from
//! one run to the next as it does with the real service, which has its tree on
//! a disk.

use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use core::num::{NonZeroU8, NonZeroU32};

use aspis_crypto::composite::RANDOMNESS_LEN;
use aspis_interfaces::aspis::audit::v1::{
    MINOR as AUDIT,
    types::{ChangeSet, What, u1 as logged},
};
use aspis_object_id::{ObjectId, well_known};
use aspis_policy::shipped::{EXTERNAL_PRINCIPALS, Names, TOKEN_CEILING};
use aspis_tree::{
    Addr, Builder, Hash, Item, Key, Link, Node, Nodes, Path, Prefix, ReadNodes, RecordRef, hash,
    key::{Levels, ObjectKey},
    record::{
        Entry, Grant, GroupRecord, ObjectHead, PrincipalKind, PrincipalRecord, PrincipalState,
        RealmRecord, SchemaFragment, StaticPolicy, Template, encode,
    },
    root,
    root::{Contents, RootBody, SignedRoot, TreeKey, VerifiedRoot},
};
use idl_rt::{
    view::{Array, Bytes, Seq, Unknown},
    wire::{EncodeCx, Writer},
};

use crate::{
    papers::{DOMAIN, Failed, Keys, need},
    who::{
        ANN, BOB, BOOK, BOX, CROWD, ENDED, GIVEN, ITEM_TYPE, MANY, READ, READERS, REALM, SHELF,
        STAFF, TAKEN, WHOLE, one_of_many,
    },
};

/// How long a tree may be old: longer than any boot test takes.
const STALENESS_S: u32 = 600;

/// The schema's fragments: those that the policies that ship are about, the
/// one of the clients' things, and those of the types that the first one
/// names, without which the schema doesn't join.
pub const FRAGMENTS: [&str; 9] = [
    include_str!("../../../interfaces/aspis/pdp/v1.cedarschema"),
    include_str!("../../../interfaces/aspis/directory/v1.cedarschema"),
    include_str!("../../../interfaces/aspis/policy/v1.cedarschema"),
    include_str!("../../../crates/idl/tests/data/interfaces/org/example/shelf/v1.cedarschema"),
    include_str!("../../../interfaces/aspis/ca/v1.cedarschema"),
    include_str!("../../../interfaces/aspis/registry/v1.cedarschema"),
    include_str!("../../../interfaces/aspis/people/v1.cedarschema"),
    include_str!("../../../interfaces/aspis/node/v1.cedarschema"),
    include_str!("../../../interfaces/aspis/settings/v1.cedarschema"),
];

/// A tree's records. It has no revoked branch.
pub type Records = BTreeMap<Path, Vec<u8>>;

/// What an epoch does to a record: another one, or none.
pub(crate) type Change = (Path, Option<Vec<u8>>);

/// One epoch.
#[derive(Clone, Debug)]
pub struct Epoch {
    pub records: Records,
    /// The octets of its signed root.
    pub root: Vec<u8>,
    /// The *what* of its entry in the log.
    pub what: Vec<u8>,
}

// ---- Records --------------------------------------------------------------

pub(crate) fn record(at: Path, entry: &Entry<'_>) -> Result<Change, Failed> {
    Ok((at, Some(need("a record", encode(entry))?)))
}

pub(crate) fn principal(id: ObjectId, groups: &[ObjectId]) -> Result<Change, Failed> {
    let groups: Vec<_> = groups.iter().map(ObjectId::octets).collect();
    let entry = Entry::Principal(PrincipalRecord {
        principal: id.octets(),
        kind: PrincipalKind::PERSON,
        state: PrincipalState::ACTIVE,
        groups: Seq::Slice(&groups),
        issuer: None,
        genesis_key: None,
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: None,
        unknown_: Unknown::default(),
    });
    record(Key::Principal(id).path(), &entry)
}

pub(crate) fn group(id: ObjectId, name: &str, groups: &[ObjectId]) -> Result<Change, Failed> {
    let groups: Vec<_> = groups.iter().map(ObjectId::octets).collect();
    let entry = Entry::Group(GroupRecord {
        group: id.octets(),
        name: name.into(),
        groups: Seq::Slice(&groups),
        unknown_: Unknown::default(),
    });
    record(Key::Principal(id).path(), &entry)
}

/// What the shipped policies name: these administrators, and the root
/// directory of the node that made their group.
pub(crate) fn names(administrators: ObjectId) -> Result<Names, Failed> {
    let directory = well_known::root_directory(administrators.authority());
    Ok(Names {
        administrators,
        root_directory: directory.ok_or(Failed("a root directory"))?,
    })
}

pub(crate) fn policy(name: &str, text: &str) -> Result<Change, Failed> {
    let entry = Entry::Policy(StaticPolicy {
        name: name.into(),
        text: text.into(),
        unknown_: Unknown::default(),
    });
    record(Key::policy(name).path(), &entry)
}

pub(crate) fn head(object: ObjectId, object_type: ObjectId) -> Result<Change, Failed> {
    let entry = Entry::Object(ObjectHead {
        object: object.octets(),
        object_type: object_type.octets(),
        generation: 1,
        highest_grant: 8,
        unknown_: Unknown::default(),
    });
    record(Key::Head(ObjectKey::of(&object)).path(), &entry)
}

/// The template of every grant: who has it may read the object.
fn reader() -> Result<Made, Failed> {
    let text = format!(
        "permit (principal in ?principal, action in [aspis::Action::\"{READ}\"], \
         resource == ?resource);"
    );
    template(&[READ], &text)
}

/// A template's record, with its place and its hash.
pub(crate) type Made = (Path, Vec<u8>, Hash);

pub(crate) fn template(actions: &[&str], text: &str) -> Result<Made, Failed> {
    let actions: Vec<_> = actions.iter().map(|action| (*action).into()).collect();
    let entry = Entry::Template(Template {
        name: "reader".into(),
        actions: Seq::Slice(&actions),
        text: text.into(),
        narrows: None,
        unknown_: Unknown::default(),
    });
    let record = need("a template", encode(&entry))?;
    let hash = hash::record(&record);
    Ok((Key::template(&hash).path(), record, hash))
}

/// The place of the object's grant with this number.
pub(crate) fn grant_path(object: ObjectId, number: u32) -> Result<Path, Failed> {
    let key = Key::Grant {
        object: ObjectKey::of(&object),
        generation: NonZeroU8::MIN,
        levels: Levels::new(number, 0, 0).ok_or(Failed("a grant's place"))?,
    };
    Ok(key.path())
}

pub(crate) fn grant(
    object: ObjectId,
    number: u32,
    to: ObjectId,
    template: &Hash,
) -> Result<Change, Failed> {
    let template = template.octets();
    let entry = Entry::Grant(Grant {
        object: object.octets(),
        grantee: to.octets(),
        template: Array(Seq::Slice(&template)),
        issuer: BOB.octets(),
        epoch: 1,
        may_pass_on: 0,
        highest_child: 0,
        expires: None,
        unknown_: Unknown::default(),
    });
    record(grant_path(object, number)?, &entry)
}

/// The realm's own record, which says how old a tree may be.
pub(crate) fn realm() -> Result<Change, Failed> {
    let entry = Entry::Realm(RealmRecord {
        realm: REALM.octets(),
        domain: DOMAIN.into(),
        staleness_s: STALENESS_S,
        keep_log_days: 365,
        emergency_key: None,
        founding_node: None,
        unknown_: Unknown::default(),
    });
    record(Key::Realm.path(), &entry)
}

pub(crate) fn fragment(n: usize, text: &str) -> Result<Change, Failed> {
    // Nothing looks for these by the interfaces' own IDs.
    let interface = crate::who::interface(n as u64);
    let entry = Entry::Schema(SchemaFragment {
        interface: interface.octets(),
        major: 1,
        minor: 0,
        text: text.into(),
        unknown_: Unknown::default(),
    });
    record(Key::schema(&interface, 1).path(), &entry)
}

fn crowd_reads_the_shelf() -> String {
    format!(
        "permit (principal in aspis::group::\"{CROWD}\", \
         action in [aspis::Action::\"{READ}\"], \
         resource == org::example::box::item::\"{SHELF}\");"
    )
}

/// What this epoch changes.
fn changes(epoch: u64) -> Result<Vec<Change>, Failed> {
    Ok(match epoch {
        1 => {
            let (at, template, hash) = reader()?;
            let mut all = vec![
                realm()?,
                principal(ANN, &[READERS])?,
                principal(BOB, &[])?,
                group(READERS, "readers", &[STAFF])?,
                group(STAFF, "staff", &[])?,
                group(CROWD, "crowd", &[])?,
                policy(TOKEN_CEILING.name, TOKEN_CEILING.written())?,
                policy(EXTERNAL_PRINCIPALS.name, EXTERNAL_PRINCIPALS.written())?,
                policy("crowd-reads-the-shelf", &crowd_reads_the_shelf())?,
                (at, Some(template)),
                head(BOOK, ITEM_TYPE)?,
                grant(BOOK, 1, STAFF, &hash)?,
                head(BOX, ITEM_TYPE)?,
                grant(BOX, 1, BOB, &hash)?,
            ];
            for (n, text) in FRAGMENTS.into_iter().enumerate() {
                all.push(fragment(n, text)?);
            }
            all
        }
        2..=WHOLE => {
            let first = (epoch - 2) * (MANY / 2);
            let half = first..first + MANY / 2;
            let one = |n| principal(one_of_many(n), &[CROWD]);
            half.map(one).collect::<Result<_, _>>()?
        }
        TAKEN => vec![(grant_path(BOOK, 1)?, None)],
        GIVEN => vec![grant(BOOK, 2, BOB, &reader()?.2)?],
        ENDED => vec![(grant_path(BOOK, 2)?, None)],
        _ => return Err(Failed("an epoch")),
    })
}

// ---- The log --------------------------------------------------------------

/// The epoch's *what*: its changes in the order of their paths, and the new
/// records one after another.
fn what(epoch: u64, before: &Records, changes: &[Change]) -> Result<Vec<u8>, Failed> {
    let was: Vec<_> = (changes.iter())
        .map(|(at, _)| before.get(at).map(|record| hash::record(record).octets()))
        .collect();
    let mut all = Vec::new();
    let mut records = Vec::new();
    for ((at, record), was) in changes.iter().zip(&was) {
        let path = Array(Seq::Slice(&at.as_octets()[..]));
        let was = was.as_ref().map(|was| Array(Seq::Slice(&was[..])));
        all.push(match (record, was) {
            (Some(record), was) => {
                records.extend_from_slice(record);
                let length = need("a length", record.len().try_into())?;
                logged::Change::Put(logged::Put { path, length, was })
            }
            (None, Some(was)) => logged::Change::Delete(logged::Delete { path, was }),
            (None, None) => return Err(Failed("a record to delete")),
        });
    }
    let what = What::ChangeSet(ChangeSet {
        epoch,
        changes: Seq::Slice(&all),
        records: Bytes::from(&records[..]),
        unknown_: Unknown::default(),
    });
    let cx = EncodeCx {
        minor: AUDIT,
        ..EncodeCx::ANY
    };
    let mut measured = Writer::measure();
    need("the log's length", what.encode(&mut measured, &cx))?;
    let mut octets = vec![0; measured.len()];
    need("the log", what.encode(&mut Writer::new(&mut octets), &cx))?;
    Ok(octets)
}

// ---- The tree -------------------------------------------------------------

/// A tree's nodes, for as long as it takes to work out its root or a proof.
#[derive(Default)]
pub(crate) struct Store(Vec<Node>);

impl ReadNodes for Store {
    type Error = ();

    fn read(&mut self, at: Addr) -> Result<Node, ()> {
        let at = usize::try_from(at.0).map_err(drop)?;
        self.0.get(at).copied().ok_or(())
    }
}

impl Nodes for Store {
    fn add(&mut self, node: &Node) -> Result<Addr, ()> {
        let at = Addr(self.0.len() as u64);
        self.0.push(*node);
        Ok(at)
    }

    fn free(&mut self, _: Addr) -> Result<(), ()> {
        Err(())
    }

    fn detach(&mut self, _: Link) -> Result<(), ()> {
        Err(())
    }
}

/// A record as an item of the tree.
pub(crate) fn item(path: &Path, record: &[u8]) -> Item {
    let record = RecordRef {
        hash: hash::record(record),
        len: record.len() as u32,
        at: Addr(0),
    };
    Item::Leaf {
        path: *path,
        record,
    }
}

pub(crate) fn build(records: &Records) -> Result<(Store, Option<Link>), Failed> {
    let mut store = Store::default();
    let mut builder = Builder::new();
    for (path, record) in records {
        need("the tree", builder.push(&mut store, &item(path, record)))?;
    }
    let top = need("the tree", builder.finish(&mut store))?;
    Ok((store, top))
}

/// Every epoch, from 1 on.
pub fn epochs(keys: &Keys) -> Result<Vec<Epoch>, Failed> {
    follow(keys, ENDED, changes)
}

/// The epochs up to this one of a realm whose changes these are.
pub(crate) fn follow(
    keys: &Keys,
    end: u64,
    changes: fn(u64) -> Result<Vec<Change>, Failed>,
) -> Result<Vec<Epoch>, Failed> {
    let key = TreeKey::new(NonZeroU32::MIN, keys.tree.verifying_key().clone());
    let mut all: Vec<Epoch> = Vec::new();
    let mut last = None;
    for epoch in 1..=end {
        let mut records = all.last().map_or_else(Records::new, |e| e.records.clone());
        let mut changes = changes(epoch)?;
        changes.sort_by_key(|(at, _)| Prefix::whole(at));
        let what = what(epoch, &records, &changes)?;
        for (at, record) in changes {
            match record {
                Some(record) => records.insert(at, record),
                None => records.remove(&at),
            };
        }
        let tree = root(build(&records)?.1);
        let (root, body) = signed(keys, &key, last.as_ref(), tree, hash::record(&what))?;
        last = Some(body);
        all.push(Epoch {
            records,
            root,
            what,
        });
    }
    Ok(all)
}

/// The signed root behind `last`, and what the next one needs of it.
fn signed(
    keys: &Keys,
    key: &TreeKey,
    last: Option<&VerifiedRoot>,
    tree: Hash,
    audit: Hash,
) -> Result<(Vec<u8>, VerifiedRoot), Failed> {
    let contents = Contents {
        tree,
        audit,
        issued: None,
    };
    let body = match last {
        None => RootBody::first(REALM, key, contents),
        Some(last) => need("the next root", RootBody::next(last, key, contents))?,
    };
    let signed = need("a signed root", body.sign(&keys.tree, &[9; RANDOMNESS_LEN]))?;
    let octets = SignedRoot::encode(&signed);
    let verified = need("a signed root", signed.verify(&REALM, key))?;
    Ok((octets, verified))
}

/// `N` epochs one after another that have the same records. No log says what
/// they changed.
pub(crate) fn same<const N: usize>(keys: &Keys, records: &Records) -> Result<[Vec<u8>; N], Failed> {
    let key = TreeKey::new(NonZeroU32::MIN, keys.tree.verifying_key().clone());
    let tree = root(build(records)?.1);
    let mut last = None;
    let mut all = [const { Vec::new() }; N];
    for to in &mut all {
        let (root, body) = signed(keys, &key, last.as_ref(), tree, hash::record(&[]))?;
        (*to, last) = (root, Some(body));
    }
    Ok(all)
}
