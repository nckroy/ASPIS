// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The check of what a CA answers (`answer` of `aspis.ca/1`), and of the
//! certificates that its node shows before the first call.
//!
//! It goes from the realm's fingerprint down, and each step rests on the one
//! before: the root's certificate, the list of revoked certificates (CRL),
//! the certificate of the key that signs the tree and its number, the signed
//! root, and then the proofs. From the CRL on they are the checks that every
//! replica makes ([`Roots`] and [`Certificates`]), with the answer in the
//! place of the service that a replica reads from.

use alloc::vec::Vec;

use aspis_crypto::hash::sha3_256;
use aspis_interfaces::aspis::{
    ca::v1::{MINOR, types},
    tree::v1::types::FileKind,
};
use aspis_object_id::ObjectId;
use aspis_tree::{
    Hash, Path,
    key::Key,
    record::{self, Entry},
    root::SignedRoot,
};
use aspis_tree_replica::{
    Certificates, Pins, Problem, Roots, Seen, Time,
    source::{Clock, Newest, Page, Part, Proved, Refused, Source, Trust},
};
use aspis_x509::{
    Certificate, EnterpriseNumber, PathError, RealmDomain, TrustAnchor, UnixTime,
    fingerprint::Fingerprint,
    path::{Listings, NeedsTree, Purpose, validate, validate_undated},
};
use idl_rt::wire::{DecodeCx, Mode, decode_all};

use crate::{
    octets::from_array,
    outside::Chain,
    stored::{Realm, Stored},
};

/// The longest answer, in octets.
pub const MAX_ANSWER: usize = 192 << 10;

/// Why an answer, or a server, isn't believed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bad {
    /// It is of another realm than the one with this fingerprint and domain.
    OtherRealm,
    /// The key that signs the tree has a lower number than one that a person
    /// gave, or that was seen.
    OldKeyNumber,
    /// The certificate for the node's key has ended, the realm's CA did sign
    /// it, and nothing that was looked at before it was wrong. A CA that is
    /// asked again about the same key gives the same one again. **It proves
    /// little:** without a server to ask about, the tree wasn't read yet.
    /// Whoever answers could make the node give the key up by a word, too.
    Ended,
    /// A certificate isn't in force at this node's date, by what it says
    /// itself, and in an answer the one for the node's key. **It is a hint for a person,** and nothing depends on it.
    Dates,
    /// Something else is wrong.
    Wrong,
}

/// The node that a chain of certificates names. **Whether its certificate is
/// still in force isn't known** before the tree says so.
#[derive(Clone, Debug)]
pub struct Server {
    /// Its node object.
    pub node: ObjectId,
    /// What to look for in the tree.
    listings: Listings,
}

/// The root of the realm that a person named.
fn anchor(root: &[u8], domain: &RealmDomain, fingerprint: &[u8; 32]) -> Result<TrustAnchor, Bad> {
    let other = Bad::OtherRealm;
    let root = Certificate::decode(root).map_err(|_| other)?;
    let anchor = TrustAnchor::from_root(&root, domain).map_err(|_| other)?;
    if Fingerprint::of(&anchor).as_octets() != fingerprint {
        return Err(other);
    }
    Ok(anchor)
}

/// Whether this is the root's certificate of the realm that a person named.
/// It needs no date, so somebody who mistyped hears of it at once.
pub fn is_root(root: &[u8], domain: &RealmDomain, fingerprint: &[u8; 32]) -> bool {
    anchor(root, domain, fingerprint).is_ok()
}

/// Checks the certificates that a server showed: that they lead to the realm's
/// root, that they are a node's, and their dates.
pub fn check_server(
    chain: &Chain,
    domain: &RealmDomain,
    fingerprint: &[u8; 32],
    now: UnixTime,
) -> Result<Server, Bad> {
    let anchor = anchor(&chain.root, domain, fingerprint)?;
    let leaf = Certificate::decode(&chain.leaf).map_err(|_| Bad::Wrong)?;
    let found = path(&leaf, &chain.ca, &anchor, now).map_err(|e| match e {
        PathError::Dates | PathError::CaDates | PathError::RootDates => Bad::Dates,
        _ => Bad::Wrong,
    })?;
    let listings = found.listings();
    let node = *listings.lookup().principal.ok_or(Bad::Wrong)?;
    Ok(Server { node, listings })
}

fn path(
    leaf: &Certificate,
    ca: &[u8],
    anchor: &TrustAnchor,
    now: UnixTime,
) -> Result<NeedsTree, PathError> {
    let realm = anchor.name().realm();
    validate(leaf, &[ca], anchor, realm, Purpose::RpcNode, now)
}

/// Whether a node's certificate leads to the root, whatever the dates.
fn is_signed(leaf: &Certificate, ca: &[u8], anchor: &TrustAnchor) -> bool {
    let realm = anchor.name().realm();
    validate_undated(leaf, &[ca], anchor, realm, Purpose::RpcNode).is_ok()
}

/// What the node asked for.
#[derive(Clone, Copy, Debug)]
pub struct Asked<'a> {
    /// The node object.
    pub node: &'a ObjectId,
    /// The SHA3-256 of the key that is to be certified.
    pub key_hash: &'a [u8; 32],
    /// The server that showed its certificates, if one did.
    pub server: Option<&'a Server>,
}

/// An answer that holds.
#[derive(Clone, PartialEq, Eq, Debug)]
#[must_use = "nothing of it is stored yet"]
pub struct Checked {
    /// What the node knows of its realm now. The number of the tree's key is
    /// at least the one that was asked for.
    pub realm: Realm,
    /// The node's new certificate.
    pub certificate: Vec<u8>,
    /// The CA's.
    pub ca_certificate: Vec<u8>,
}

/// Checks an answer against what is stored. Without an enterprise `number` no
/// certificate of a tree's key can be checked, so no answer is good (ADR
/// 0083, rule 9).
pub fn check(
    octets: &[u8],
    stored: &Stored,
    asked: &Asked<'_>,
    number: Option<EnterpriseNumber>,
    now: UnixTime,
) -> Result<Checked, Bad> {
    if octets.len() > MAX_ANSWER {
        return Err(Bad::Wrong);
    }
    let mut cx = DecodeCx::new(MINOR, Mode::Tolerant, 0);
    let answer = decode_all(octets, &mut cx, types::Answer::decode).map_err(|_| Bad::Wrong)?;
    let leaf = Certificate::decode(&answer.certificate).map_err(|_| Bad::Wrong);
    check_parts(&answer, &leaf, stored, asked, number, now).map_err(|bad| match (bad, &leaf) {
        // With a wrong date anything may be the first thing that doesn't hold.
        (Bad::Wrong, Ok(leaf)) if is_for(leaf, asked) && !leaf.validity().contains(now) => {
            Bad::Dates
        }
        (bad, _) => bad,
    })
}

fn check_parts(
    answer: &types::Answer<'_>,
    leaf: &Result<Certificate, Bad>,
    stored: &Stored,
    asked: &Asked<'_>,
    number: Option<EnterpriseNumber>,
    now: UnixTime,
) -> Result<Checked, Bad> {
    let anchor = anchor(
        &answer.root_certificate,
        &stored.domain,
        &stored.fingerprint,
    )?;

    // The realm's ID is what the signed root says. The proof of the realm's
    // own record is under that root, and has the domain's name.
    let root = SignedRoot::decode(&answer.root).map_err(|_| Bad::Wrong)?;
    let id = *root.body().realm();
    let known = stored.realm.as_ref();
    if known.is_some_and(|realm| realm.id != id) {
        return Err(Bad::Wrong);
    }
    let pins = Pins {
        realm: id,
        domain: stored.domain.as_str(),
        root_certificate: &answer.root_certificate,
        seen: seen(stored),
    };
    let source = Answer {
        answer,
        epoch: root.body().epoch().get(),
        crl_number: pins.seen.crl_number,
        now,
    };
    let problem = |problem: Option<Problem>| match problem {
        Some(Problem::OldKey) => Bad::OldKeyNumber,
        _ => Bad::Wrong,
    };
    let roots = Roots::new(source, number, &pins, 0).map_err(|e| problem(Some(e)))?;
    let mut tree = Certificates::new(roots, 0);
    let mut ask = |listings: &Listings| match tree.ask(&listings.lookup(), Time(1)) {
        Ok(status) => status.statuses.check().map_err(|_| Bad::Wrong),
        Err(_) => Err(problem(tree.problem())),
    };
    // The server's first: a node that was removed may still pose as the CA's.
    if let Some(server) = asked.server {
        ask(&server.listings)?;
    }

    let leaf = leaf.as_ref().map_err(|bad| *bad)?;
    let own = path(leaf, &answer.ca_certificate, &anchor, now);
    let own = match own {
        Ok(own) => own,
        // It is for this node's key, and has ended. Dates are compared before
        // signatures, so whether the realm gave it is still to be seen.
        Err(PathError::Dates)
            if is_for(leaf, asked)
                && leaf.validity().not_after() < now
                && is_signed(leaf, &answer.ca_certificate, &anchor) =>
        {
            return Err(Bad::Ended);
        }
        Err(_) => return Err(Bad::Wrong),
    };
    ask(&own.listings())?;
    let named = matches!(
        own.lookup().principal, Some(principal) if principal == asked.node
    );
    if !named || !is_for(leaf, asked) {
        return Err(Bad::Wrong);
    }

    let staleness_s = tree.staleness_s().ok_or(Bad::Wrong)?;
    // Its proof was checked just now, for the wait.
    let (emergency, founding) = of_the_realm(answer)?;
    // Every node of a realm may answer, but the registry is on the founding
    // node, which the realm's record names. One that names none is an older
    // realm's, and then the node that answered counts, as it is the only one
    // that could.
    let answered = asked.server.map(|server| server.node);
    let registry = match (founding, answered) {
        (Some(founding), Some(answered)) if founding != answered => return Err(Bad::Wrong),
        // A founding node asks itself.
        _ if stored.founding => None,
        (Some(founding), _) => Some(founding),
        (None, Some(answered)) => Some(answered),
        (None, None) => known.and_then(|realm| realm.registry),
    };
    let seen = tree.roots().seen();
    Ok(Checked {
        realm: Realm {
            id,
            root_certificate: answer.root_certificate.to_vec(),
            key_number: seen.generation,
            crl_number: seen.crl_number,
            tree_certificate: seen.accepted,
            root: seen.root.map(|(epoch, hash)| (epoch.get(), hash.octets())),
            forked: seen.forked,
            staleness_s,
            emergency,
            registry,
        },
        certificate: answer.certificate.to_vec(),
        ca_certificate: answer.ca_certificate.to_vec(),
    })
}

/// The realm's emergency key and its founding node, by its own record in an
/// answer whose proofs were checked.
fn of_the_realm(answer: &types::Answer<'_>) -> Result<(Option<Vec<u8>>, Option<ObjectId>), Bad> {
    let path = Key::Realm.path();
    let mut proofs = answer.proofs.iter();
    let found = proofs.find(|proof| from_array::<33, 33>(&proof.path) == path.octets());
    let octets = found.and_then(|proof| proof.record).ok_or(Bad::Wrong)?;
    match record::check(&path, &octets) {
        Ok(Entry::Realm(realm)) => Ok((
            realm.emergency_key.map(|key| key.to_vec()),
            realm.founding_node.map(ObjectId::from_octets),
        )),
        _ => Err(Bad::Wrong),
    }
}

fn is_for(leaf: &Certificate, asked: &Asked<'_>) -> bool {
    sha3_256(leaf.public_key_octets()) == *asked.key_hash
}

/// What was seen of the realm before.
fn seen(stored: &Stored) -> Seen {
    let nothing = Seen {
        generation: stored.key_number,
        ..Seen::default()
    };
    let Some(realm) = &stored.realm else {
        return nothing;
    };
    // The root's own list goes on, whichever key signs the tree.
    if !stored.knows_the_tree() {
        return Seen {
            crl_number: realm.crl_number,
            ..nothing
        };
    }
    Seen {
        crl_number: realm.crl_number,
        accepted: realm.tree_certificate,
        root: realm.root.and_then(|(epoch, hash)| {
            let epoch = core::num::NonZeroU64::new(epoch)?;
            Some((epoch, Hash::from_octets(hash)))
        }),
        forked: realm.forked,
        ..nothing
    }
}

/// An answer in the place of the service that a replica reads from. Each part
/// is there once, and whole.
struct Answer<'a> {
    answer: &'a types::Answer<'a>,
    epoch: u64,
    /// The lowest number of a CRL that is taken. The real one is in the CRL.
    crl_number: u64,
    now: UnixTime,
}

fn whole(octets: &[u8], from: u32) -> Result<Part, Refused> {
    let rest = octets.get(from as usize..).ok_or(Refused::Absent)?;
    Ok(Part {
        octets: rest.to_vec(),
        length: octets.len() as u32,
    })
}

impl Source for Answer<'_> {
    fn newest(&mut self) -> Result<Newest, Refused> {
        Ok(Newest {
            root: Some(self.answer.root.to_vec()),
            current: true,
            crl_number: self.crl_number,
        })
    }

    fn trust(&mut self) -> Result<Trust, Refused> {
        Ok(Trust {
            certificate: self.answer.tree_certificate.to_vec(),
            crl_number: self.crl_number,
            crl_length: self.answer.crl.len() as u32,
        })
    }

    fn file(&mut self, which: FileKind, from: u32) -> Result<Part, Refused> {
        match which {
            FileKind::CRL => whole(&self.answer.crl, from),
            _ => Err(Refused::Absent),
        }
    }

    fn changes(&mut self, _: u64, _: u32) -> Result<Part, Refused> {
        Err(Refused::Absent)
    }

    fn list(&mut self, _: u64, _: Option<[u8; Path::LEN]>) -> Result<Page, Refused> {
        Err(Refused::Absent)
    }

    fn record(&mut self, _: u64, path: &Path, from: u32) -> Result<Part, Refused> {
        let proof = self.find(path)?;
        whole(proof.record.as_deref().ok_or(Refused::Absent)?, from)
    }

    fn prove(&mut self, path: &Path) -> Result<Proved, Refused> {
        let proof = self.find(path)?;
        Ok(Proved {
            epoch: self.epoch,
            record: proof.record.as_ref().map(|record| record.to_vec()),
            proof: proof.proof.to_vec(),
        })
    }
}

impl<'a> Answer<'a> {
    fn find(&self, path: &Path) -> Result<types::Proof<'a>, Refused> {
        let mut proofs = self.answer.proofs.iter();
        let found = proofs.find(|proof| from_array::<33, 33>(&proof.path) == path.octets());
        found.ok_or(Refused::Absent)
    }
}

impl Clock for Answer<'_> {
    fn date(&mut self) -> Option<i64> {
        Some(self.now.seconds())
    }
}
