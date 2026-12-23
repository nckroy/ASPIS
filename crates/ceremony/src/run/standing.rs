// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A realm that is there already: what a run reads of it, and its results,
//! which are written again if they are missing or old.
//!
//! The run reads a small part of the tree, and no more than it needs. In a
//! realm that has grown, the first administrator may be one of many, or an
//! administrator no more. Then it says so, and writes nothing.

use alloc::vec::Vec;

use aspis_interfaces::aspis::{
    authz::v1::types as authz,
    tree::v1::{MINOR, types as tree},
};
use aspis_object_id::{ObjectId, well_known};
use aspis_tree::{
    Key, Path, RECORD_MAX, hash,
    record::{self, Entry, PrincipalKind},
};
use aspis_x509::{Certificate, Crl, RealmDomain, TrustAnchor, fingerprint::Fingerprint};
use idl_rt::wire::{DecodeCx, Mode, Reader};

use super::{
    commit,
    cx::Cx,
    end::{Awaited, Service, Stop},
    limits::TRIES,
    look::Looked,
    tell::{self, Objects, Papers, Results},
};
use crate::{
    disk::{Area, Body, DiskError},
    genesis::{ADMINISTRATORS, File, FileKind, MAX_CERTIFICATE, MAX_CRL},
    ids::Ids,
    types::SessionKind,
    world::{AuthzStatus, Newest, Point, ReadError, World},
};

/// The most principals and groups that are read.
const MAX_ITEMS: usize = 64;
/// The tree of principals and groups.
const PRINCIPALS: u8 = 2;

/// The realm as its files and its own record give it.
pub(super) struct Standing {
    pub realm: ObjectId,
    pub domain: RealmDomain,
    pub root: Certificate,
    pub anchor: TrustAnchor,
    pub tree: Certificate,
    pub crl: Crl,
}

/// Why something of the realm isn't there.
enum Unread {
    /// Something was stored meanwhile.
    Moved,
    /// The run stops.
    Stop(Stop),
}

impl From<Stop> for Unread {
    fn from(stop: Stop) -> Self {
        Self::Stop(stop)
    }
}

/// What a wrong certificate, record or part of one comes to. The service
/// checked all of them, so it is damaged.
const fn wrong() -> Unread {
    Unread::Stop(Stop::Damaged)
}

/// What the service says of the realm, once it can. **While it starts, its
/// numbers are zeros,** so nothing that a run signs may come from them.
pub(super) fn status<W: World>(cx: &mut Cx<'_, W>, realm: &ObjectId) -> Result<AuthzStatus, Stop> {
    let until = cx.until(cx.limits.call)?;
    let status = cx.wait(Point::Authz, until, |cx| {
        let status = cx.authz_status()?;
        match (status.phase, status.realm) {
            (authz::Phase::STARTING, _) => Ok(None),
            (authz::Phase::SERVING | authz::Phase::UNSIGNED, Some(there)) if there == *realm => {
                Ok(Some(status))
            }
            (authz::Phase::RESTORED, there) => Err(Stop::Restored(there)),
            (authz::Phase::DAMAGED, _) => Err(Stop::Damaged),
            (_, there) => Err(Stop::OtherRealm(there)),
        }
    })?;
    status.ok_or(Stop::Late(Awaited::Authz))
}

/// Reads the realm.
pub(super) fn read<W: World>(cx: &mut Cx<'_, W>, realm: &ObjectId) -> Result<Standing, Stop> {
    again(cx, realm, |cx, epoch| standing(cx, realm, epoch))
}

/// Reads something at the realm's newest epoch. If something was stored
/// meanwhile, it begins again at the epoch of then, 3 times in all.
fn again<W: World, T>(
    cx: &mut Cx<'_, W>,
    realm: &ObjectId,
    mut read: impl FnMut(&mut Cx<'_, W>, u64) -> Result<T, Unread>,
) -> Result<T, Stop> {
    for _ in 0..TRIES {
        let epoch = status(cx, realm)?.epoch;
        match read(cx, epoch) {
            Ok(done) => return Ok(done),
            Err(Unread::Moved) => {}
            Err(Unread::Stop(stop)) => return Err(stop),
        }
    }
    Err(Stop::Read(ReadError::NotNow))
}

/// A call that reads, made again while the service can't say.
fn ask<W: World, T>(
    cx: &mut Cx<'_, W>,
    mut call: impl FnMut(&mut W, crate::world::Time) -> Result<T, ReadError>,
) -> Result<T, Unread> {
    let until = cx.until(cx.limits.call)?;
    let mut last = ReadError::NotNow;
    let done = cx.wait(Point::Authz, until, |cx| {
        match cx.call_before(Service::Authz, until, &mut call)? {
            Err(ReadError::NotNow) => Ok(None),
            Err(error) => {
                last = error;
                Err(Stop::Read(error))
            }
            Ok(done) => Ok(Some(done)),
        }
    });
    match (done, last) {
        (Err(Stop::Read(_)), ReadError::Moved(_)) => Err(Unread::Moved),
        (Err(stop), _) => Err(stop.into()),
        (Ok(done), _) => done.ok_or(Unread::Stop(Stop::Read(last))),
    }
}

/// Something that comes in parts, of `most` octets at most.
fn parts<W: World>(
    cx: &mut Cx<'_, W>,
    most: usize,
    mut call: impl FnMut(&mut W, u32, crate::world::Time) -> Result<crate::world::Part, ReadError>,
) -> Result<Vec<u8>, Unread> {
    let mut out: Vec<u8> = Vec::new();
    loop {
        let from = u32::try_from(out.len()).map_err(|_| wrong())?;
        let part = ask(cx, |w, until| call(w, from, until))?;
        let length = usize::try_from(part.length).map_err(|_| wrong())?;
        if length > most || part.part.is_empty() || out.len() + part.part.len() > length {
            return Err(wrong());
        }
        // Each part has an octet at least, so this ends.
        out.extend_from_slice(&part.part);
        if out.len() == length {
            return Ok(out);
        }
    }
}

fn file<W: World>(cx: &mut Cx<'_, W>, kind: FileKind) -> Result<Vec<u8>, Unread> {
    let most = if kind == FileKind::CRL {
        MAX_CRL
    } else {
        MAX_CERTIFICATE
    };
    parts(cx, most, |w, from, until| w.file(kind, from, until))
}

fn standing<W: World>(
    cx: &mut Cx<'_, W>,
    realm: &ObjectId,
    epoch: u64,
) -> Result<Standing, Unread> {
    let path = Key::Realm.path();
    let octets = parts(cx, RECORD_MAX, |w, from, until| {
        w.record(epoch, &path, from, until)
    })?;
    let Ok(Entry::Realm(record)) = record::check(&path, &octets) else {
        return Err(wrong());
    };
    if record.realm != realm.octets() {
        return Err(wrong());
    }
    let domain = RealmDomain::parse(&record.domain).map_err(|_| wrong())?;
    let certificate = |octets: Vec<u8>| Certificate::decode(&octets).map_err(|_| wrong());
    let root = certificate(file(cx, FileKind::ROOT_CERTIFICATE)?)?;
    let tree = certificate(file(cx, FileKind::TREE_CERTIFICATE)?)?;
    let crl = Crl::decode(&file(cx, FileKind::CRL)?).map_err(|_| Unread::Moved)?;
    Ok(Standing {
        realm: *realm,
        anchor: TrustAnchor::from_root(&root, &domain).map_err(|_| wrong())?,
        domain,
        root,
        tree,
        crl,
    })
}

/// Writes the results again, if they are missing, damaged, another realm's,
/// or older than the realm's newest CRL, as after a crash in the session that
/// made it.
pub(super) fn results<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
    realm: &ObjectId,
    newest: Newest,
) -> Result<(), Stop> {
    let is_good = match cx.read(Area::Results)? {
        Ok(body) => body
            .as_ref()
            .and_then(Body::as_results)
            .is_some_and(|results| {
                results.realm == realm.octets() && results.crl_number >= newest.crl_number
            }),
        Err(DiskError::Disk(_)) => return Err(Stop::Silent(Service::Disk)),
        Err(_) => false,
    };
    if is_good {
        return Ok(());
    }
    cx.log(format_args!(
        "the results are missing or old, and are written again"
    ));
    write(cx, looked, realm, newest)
}

/// Writes the results of a realm that is there, all of them as the service
/// has them. If something is stored meanwhile, even by the service itself, it
/// begins again.
pub(super) fn write<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
    realm: &ObjectId,
    mut newest: Newest,
) -> Result<(), Stop> {
    let mut is_first = true;
    again(cx, realm, |cx, epoch| {
        if !core::mem::take(&mut is_first) {
            // Without a newer root the last one is still good.
            newest = commit::signed(cx)?.unwrap_or_else(|| newest.clone());
        }
        write_at(cx, looked, realm, epoch, &newest)
    })
}

fn write_at<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
    realm: &ObjectId,
    epoch: u64,
    newest: &Newest,
) -> Result<(), Unread> {
    let Some(root) = &newest.root else {
        return Err(Stop::Read(ReadError::NotNow).into());
    };
    let standing = &standing(cx, realm, epoch)?;
    let papers = Papers {
        anchor: &standing.anchor,
        tree: &standing.tree,
        crl: &standing.crl,
    };
    let verified = papers.verify(root, realm, cx.number, None)?;
    // The results name the list by its number, so it must be that one.
    let crl = standing.crl.clone().verify(&standing.anchor);
    if crl.map_err(|_| wrong())?.number() != newest.crl_number {
        return Err(Unread::Moved);
    }
    let Some(objects) = objects(cx, looked, realm, epoch)? else {
        cx.log(format_args!(
            "the realm {realm} has grown, so its records don't say who its first administrator \
             was. The results aren't written"
        ));
        return Ok(());
    };
    let (files, octets) = files(cx, standing)?;
    let fingerprint = Fingerprint::of(&standing.anchor);
    let kind = if newest.crl_number > 1 {
        SessionKind::Crl
    } else {
        SessionKind::Found
    };
    tell::write(
        cx,
        &Results {
            kind,
            objects,
            domain: &standing.domain,
            fingerprint,
            epoch: verified.body().epoch().get(),
            crl_number: newest.crl_number,
            root,
            files: &files,
            octets: &octets,
        },
    )?;
    Ok(())
}

/// All of the realm's public files, in order. The three that are here
/// already aren't read again.
fn files<W: World>(
    cx: &mut Cx<'_, W>,
    standing: &Standing,
) -> Result<(Vec<File>, Vec<u8>), Unread> {
    let (mut files, mut all) = (Vec::new(), Vec::new());
    for kind in FileKind::ROOT_CERTIFICATE.0..=FileKind::HTTPS_CA_REQUEST.0 {
        let kind = FileKind(kind);
        let octets = match kind {
            FileKind::ROOT_CERTIFICATE => standing.root.as_der().to_vec(),
            FileKind::TREE_CERTIFICATE => standing.tree.as_der().to_vec(),
            FileKind::CRL => standing.crl.as_der().to_vec(),
            _ => file(cx, kind)?,
        };
        files.push(File {
            kind,
            length: u32::try_from(octets.len()).map_err(|_| wrong())?,
        });
        all.extend_from_slice(&octets);
    }
    Ok((files, all))
}

/// The realm's first objects, from the records of its principals and groups:
/// the administrators' group by its name, the one person in it, and the one
/// service. None if they aren't clear, or if that person came later.
fn objects<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
    realm: &ObjectId,
    epoch: u64,
) -> Result<Option<Objects>, Unread> {
    let (mut people, mut groups, mut services) = (Vec::new(), Vec::new(), Vec::new());
    let mut nodes = Vec::new();
    let mut after: Option<Path> = None;
    let mut count = 0;
    loop {
        let (items, more) = ask(cx, |w, until| {
            w.items(epoch, &[PRINCIPALS], after.as_ref(), until)
        })?;
        let mut rest = Reader::new(&items);
        let before = after;
        while !rest.is_empty() {
            count += 1;
            if count > MAX_ITEMS {
                return Ok(None);
            }
            let mut decoding = DecodeCx::new(MINOR, Mode::Strict, 0);
            let item = tree::Item::decode(&mut rest, &mut decoding).map_err(|_| wrong())?;
            // Somebody was revoked.
            let tree::Item::Leaf(leaf) = item else {
                return Ok(None);
            };
            let mut path = [0; Path::LEN];
            for (to, octet) in path.iter_mut().zip(leaf.path.iter()) {
                *to = octet;
            }
            let path = Path::from_octets(path).ok_or_else(wrong)?;
            // A long record isn't in the list, and a node's is long, since it
            // has the node's genesis key.
            let read;
            let octets = match &leaf.record {
                Some(octets) => &**octets,
                None => {
                    read = parts(cx, RECORD_MAX, |w, from, until| {
                        w.record(epoch, &path, from, until)
                    })?;
                    &read
                }
            };
            if !leaf.hash.iter().eq(hash::record(octets).octets()) {
                return Err(wrong());
            }
            after = Some(path);
            match record::check(&path, octets).map_err(|_| wrong())? {
                Entry::Principal(principal) => {
                    let id = ObjectId::from_octets(principal.principal);
                    match principal.kind {
                        PrincipalKind::PERSON => {
                            people.push((id, principal.groups.iter().collect::<Vec<_>>()));
                        }
                        PrincipalKind::SERVICE => services.push(id),
                        PrincipalKind::NODE => nodes.push(id),
                        _ => {}
                    }
                }
                Entry::Group(group) if *group.name == *ADMINISTRATORS => {
                    groups.push(group.group);
                }
                _ => {}
            }
        }
        if !more {
            break;
        }
        if after == before {
            return Err(wrong());
        }
    }
    let ([administrators], [service]) = (&groups[..], &services[..]) else {
        return Ok(None);
    };
    let mut members = people
        .iter()
        .filter(|(_, groups)| groups.contains(administrators));
    let (Some((administrator, _)), None) = (members.next(), members.next()) else {
        return Ok(None);
    };
    let administrators = &ObjectId::from_octets(*administrators);
    if !Ids::are_of_one_founding(realm, administrator, administrators, service) {
        return Ok(None);
    }
    let node = well_known::node_object(looked.node).filter(|node| nodes.contains(node));
    Ok(node.map(|node| Objects {
        realm: *realm,
        node,
        administrator: *administrator,
        administrators: *administrators,
        service: *service,
    }))
}

/// Waits for the realm's newest epoch to be signed.
pub(super) fn newest<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
) -> Result<Option<Newest>, Stop> {
    if looked.authz.phase == authz::Phase::UNSIGNED {
        cx.log(format_args!(
            "the realm's newest epoch isn't signed yet, which this run waits for"
        ));
    }
    commit::signed(cx)
}
