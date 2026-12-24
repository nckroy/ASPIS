// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Step 10: the signed root is compared with the tree that the run works out
//! itself, and the results are written.

use alloc::vec::Vec;
use core::{fmt, num::NonZeroU32};

use aspis_object_id::ObjectId;
use aspis_tree::{
    Addr, Builder, Hash, Item, Link, Node, Nodes, ReadNodes, RecordRef, hash,
    root::{SignedRoot, TreeKey, VerifiedRoot},
};
use aspis_x509::{
    Certificate, Crl, EnterpriseNumber, RealmDomain, TrustAnchor, UnixTime,
    fingerprint::Fingerprint, path::validate_tree_signer,
};

use idl_rt::view::{Array, Bytes, Seq, Str};

use super::{
    cx::Cx,
    end::{Service, Stop},
};
use crate::{
    disk::{Area, Body},
    genesis::{File, Genesis},
    types,
    world::World,
};

/// The top of the genesis's tree, worked out from its records. None if they
/// don't fit together, which `genesis::build` rules out.
pub(super) fn top(genesis: &Genesis) -> Option<Hash> {
    let mut builder = Builder::new();
    let mut rest = &genesis.records[..];
    for put in &genesis.changes {
        let (record, later) = rest.split_at_checked(usize::try_from(put.length).ok()?)?;
        rest = later;
        let record = RecordRef {
            hash: hash::record(record),
            len: put.length,
            at: Addr(0),
        };
        let item = Item::Leaf {
            path: put.path,
            record,
        };
        builder.push(&mut Nowhere, &item).ok()?;
    }
    let top: Option<Link> = builder.finish(&mut Nowhere).ok()?;
    top.map(|top| top.hash)
}

/// Keeps no node, since only the top's hash is wanted. The builder reads
/// none back.
struct Nowhere;

impl ReadNodes for Nowhere {
    type Error = NotKept;

    fn read(&mut self, _: Addr) -> Result<Node, NotKept> {
        Err(NotKept)
    }
}

/// Nothing was kept.
struct NotKept;

impl Nodes for Nowhere {
    fn add(&mut self, _: &Node) -> Result<Addr, NotKept> {
        Ok(Addr(0))
    }

    fn free(&mut self, _: Addr) -> Result<(), NotKept> {
        Ok(())
    }

    fn detach(&mut self, _: Link) -> Result<(), NotKept> {
        Ok(())
    }
}

/// The public files that a signed root is verified with.
#[derive(Clone, Copy)]
pub(super) struct Papers<'a> {
    pub anchor: &'a TrustAnchor,
    pub tree: &'a Certificate,
    pub crl: &'a Crl,
}

impl Papers<'_> {
    /// Verifies a signed root under the key that the realm's root certified,
    /// if the CRL doesn't revoke that. `now` is None if nobody has vouched
    /// for the clock: then the certificate's own first day stands for it.
    pub fn verify(
        &self,
        root: &[u8],
        realm: &ObjectId,
        number: EnterpriseNumber,
        now: Option<UnixTime>,
    ) -> Result<VerifiedRoot, Stop> {
        let bad = Stop::OtherRoot;
        let from = self.tree.validity().not_before();
        let signer = validate_tree_signer(self.tree, self.anchor, number, now.unwrap_or(from));
        let crl = self.crl.clone().verify(self.anchor);
        let (Ok(signer), Ok(crl)) = (signer, crl) else {
            return Err(bad);
        };
        let signer = signer.resolve(&crl).map_err(|_| bad.clone())?;
        let generation = NonZeroU32::new(signer.generation()).ok_or(bad.clone())?;
        let key = TreeKey::new(generation, signer.key().clone());
        let root = SignedRoot::decode(root).map_err(|_| bad.clone())?;
        root.verify(realm, &key).map_err(|_| bad)
    }
}

/// The realm's first objects, which the results name. One whose record is
/// gone is None.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Objects {
    pub realm: ObjectId,
    pub node: ObjectId,
    pub administrator: Option<ObjectId>,
    pub administrators: Option<ObjectId>,
    pub service: Option<ObjectId>,
}

/// The three that may be gone, for a line of the log. It says nothing of one
/// that is.
impl fmt::Display for Objects {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (what, id) in [
            ("its first administrator", &self.administrator),
            ("the administrators' group", &self.administrators),
            ("its authorization service", &self.service),
        ] {
            if let Some(id) = id {
                write!(f, ", {what} {id}")?;
            }
        }
        Ok(())
    }
}

/// What the results say, of either kind of session.
pub(super) struct Results<'a> {
    pub kind: types::SessionKind,
    pub objects: Objects,
    pub domain: &'a RealmDomain,
    pub fingerprint: Fingerprint,
    pub epoch: u64,
    pub crl_number: u64,
    /// The signed root.
    pub root: &'a [u8],
    pub files: &'a [File],
    /// The files' octets.
    pub octets: &'a [u8],
}

/// Writes the results, all of which are public, and the lines for a person.
pub(super) fn write<W: World>(cx: &mut Cx<'_, W>, results: &Results<'_>) -> Result<(), Stop> {
    let ids = &results.objects;
    let files: Vec<_> = results
        .files
        .iter()
        .map(|file| types::File {
            kind: file.kind,
            length: file.length,
        })
        .collect();
    let body = Body::of_results(&types::Results {
        kind: results.kind,
        realm: ids.realm.octets(),
        domain: Str::Borrowed(results.domain.as_str()),
        node: ids.node.octets(),
        administrator: ids.administrator.as_ref().map(ObjectId::octets),
        administrators: ids.administrators.as_ref().map(ObjectId::octets),
        service: ids.service.as_ref().map(ObjectId::octets),
        fingerprint: Array(Seq::Slice(results.fingerprint.as_octets())),
        epoch: results.epoch,
        crl_number: results.crl_number,
        root: Bytes::Borrowed(results.root),
        files: Seq::Slice(&files),
        octets: Bytes::Borrowed(results.octets),
    });
    let disk = Stop::Silent(Service::Disk);
    let body = body.ok_or(disk.clone())?;
    cx.write(Area::Results, &body)?.map_err(|_| disk.clone())?;
    cx.flush()?.map_err(|_| disk)?;
    cx.log(format_args!(
        "the results are written: the realm {}, called {}{}",
        ids.realm, results.domain, results.objects
    ));
    Ok(())
}
