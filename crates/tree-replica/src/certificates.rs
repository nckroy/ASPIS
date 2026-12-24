// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tree says of a peer's certificate, for a program that keeps no
//! tree: C29's network server.
//!
//! `aspis-x509` finds a path valid and asks one more question, a [`Lookup`].
//! [`Certificates::ask`] answers it with proofs, all against one root that
//! [`Roots`] trusts:
//!
//! 1. the CA's certificate, under the root's object ID, which is the realm's
//!    (default 17 of C30a's notes);
//! 2. the leaf, under the CA's object ID, which the first record names;
//! 3. the leaf's principal, if the certificate names one. If its branch is
//!    revoked, so is the leaf. If it isn't there or isn't active, the leaf isn't
//!    listed (default 28).
//!
//! **An answer stands for as long as the realm lets a node go without a
//! confirmation** ([`Status::stands_until`]). After that a connection that
//! rests on it is closed, unless it was asked for again. When the service's
//! eventcount advances, whoever keeps connections asks again for each of
//! them.
//!
//! **A record lists a certificate for what its `profile` says, and for nothing
//! else** (ADR 0083). `aspis-x509` has checked what the certificate says of
//! itself, and here the realm says what it was issued for. A workload's never
//! opens a node's connection, and a CA is a CA's. A profile that this version
//! doesn't know lists nothing.

use alloc::vec::Vec;

use aspis_object_id::ObjectId;
use aspis_tree::{
    Hash, Key, Path, Proof, RECORD_MAX, hash,
    key::{IssuerPart, expiry_week},
    proof::Answer,
    record::{self, Entry, PrincipalState, profile},
    root::VerifiedRoot,
};
use aspis_x509::path::{LeafUse, Listing, Lookup, TreeStatus, TreeStatuses};

use crate::{
    octets::{from_array, staleness_s},
    pace::{Next, Pace, Stale},
    roots::{Problem, Roots, add, is_fresh},
    source::{Refused, SECOND, Time, World},
};

/// How often one answer is begun before the caller has to wait: the epoch may
/// move between two proofs.
pub const STARTS: u32 = 8;

/// What the tree says of a path of certificates.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Status {
    /// For `aspis_x509::path::NeedsTree::resolve`.
    pub statuses: TreeStatuses,
    /// The epoch that says so.
    pub epoch: u64,
    /// The time from which on nobody may rely on it.
    pub stands_until: Time,
}

/// Why an answer isn't finished.
enum Stop {
    /// The epoch moved, or an answer doesn't fit the root. A newer root may
    /// show why.
    Again(Problem),
    Later,
}

/// Asks the service about certificates, one path at a time.
pub struct Certificates<W> {
    roots: Roots<W>,
    /// For how many seconds an answer stands, by the realm's record under the
    /// root with this hash.
    limit: Option<(Hash, u32)>,
    pace: Pace,
    problem: Option<Problem>,
}

impl<W: World> Certificates<W> {
    /// With these roots. `seed` is any number that differs between programs.
    pub fn new(roots: Roots<W>, seed: u64) -> Self {
        Self {
            roots,
            limit: None,
            pace: Pace::new(!seed),
            problem: None,
        }
    }

    /// Whom it trusts, and what it knows of the newest root.
    pub const fn roots(&self) -> &Roots<W> {
        &self.roots
    }

    /// The same, to change it.
    pub const fn roots_mut(&mut self) -> &mut Roots<W> {
        &mut self.roots
    }

    /// How many seconds the realm lets a node go without a confirmation, by its
    /// own record under the root of the last answer.
    pub fn staleness_s(&self) -> Option<u32> {
        self.limit.map(|(_, limit)| limit)
    }

    /// What was last wrong.
    pub fn problem(&self) -> Option<Problem> {
        self.roots.problem().or(self.problem)
    }

    /// The service's eventcount has advanced. The newest root is asked for at
    /// the next step or question.
    pub fn changed(&mut self) {
        self.roots.changed();
    }

    /// Follows the newest root, with at most one call. The owner calls it when
    /// [`Next`] says so, so that a question finds a fresh root.
    pub fn step(&mut self, now: Time) -> Next {
        self.roots.step(now)
    }

    /// What the tree says of these certificates. It makes several calls: at
    /// most 4 proofs and what it takes to read a longer record, for each of at
    /// most [`STARTS`] starts, and what a newer root takes in between.
    ///
    /// **`Stale` is no answer about the peer.** A new peer isn't accepted, and
    /// an answer that was given before stands for as long as it said.
    pub fn ask(&mut self, lookup: &Lookup<'_>, now: Time) -> Result<Status, Stale> {
        if self.roots.is_due(now) {
            self.roots.refresh(now);
        }
        for start in 0..STARTS {
            if start > 0 {
                self.roots.refresh(now);
            }
            let Some(root) = self.roots.newest().copied() else {
                break;
            };
            match self.answer(&root, lookup, now) {
                Ok(Some(status)) => {
                    self.problem = None;
                    self.pace.done(now, 0);
                    return Ok(status);
                }
                // The root is too old.
                Ok(None) => return Err(self.roots.next().stale(now)),
                Err(Stop::Again(problem)) => self.problem = Some(problem),
                Err(Stop::Later) => {
                    self.problem = Some(Problem::NoAnswer);
                    break;
                }
            }
        }
        // Several questions at one time are one failure.
        if self.pace.is_due(now) {
            self.pace.failed(now);
        }
        Err(Next::At(self.pace.at).stale(now))
    }

    fn answer(
        &mut self,
        root: &VerifiedRoot,
        lookup: &Lookup<'_>,
        now: Time,
    ) -> Result<Option<Status>, Stop> {
        let limit = self.limit(root)?;
        let confirmed = self.roots.confirmed();
        let Some(then) = confirmed.filter(|_| is_fresh(confirmed, now, limit)) else {
            return Ok(None);
        };
        Ok(Some(Status {
            statuses: self.statuses(root, lookup)?,
            epoch: root.body().epoch().get(),
            stands_until: then.after(u64::from(limit) * SECOND),
        }))
    }

    /// The realm's own limit. It is asked for once for each root.
    fn limit(&mut self, root: &VerifiedRoot) -> Result<u32, Stop> {
        if let Some((of, limit)) = self.limit
            && of == *root.hash()
        {
            return Ok(limit);
        }
        let wrong = || Stop::Again(Problem::WrongTree);
        let Got::Record(octets) = self.get(root, &Key::Realm.path())? else {
            return Err(wrong());
        };
        let (realm, domain) = self.roots.realm().ok_or_else(wrong)?;
        let limit = staleness_s(&octets, realm, domain.as_str()).ok_or_else(wrong)?;
        self.limit = Some((*root.hash(), limit));
        Ok(limit)
    }

    fn statuses(&mut self, root: &VerifiedRoot, lookup: &Lookup<'_>) -> Result<TreeStatuses, Stop> {
        let realm = *root.body().realm();
        let (of_ca, of_leaf) = profiles(lookup);
        let (ca, issuer) = self.certificate(root, &realm, &lookup.ca, of_ca)?;
        let mut statuses = TreeStatuses {
            ca,
            // Without the CA's record nobody knows where to look.
            leaf: TreeStatus::NotListed,
        };
        let Some(issuer) = issuer else {
            return Ok(statuses);
        };
        let (leaf, principal) = self.certificate(root, &issuer, &lookup.leaf, of_leaf)?;
        statuses.leaf = leaf;
        if let (Some(listed), Some(named)) = (principal, lookup.principal) {
            statuses.leaf = if listed == *named {
                self.principal(root, named)?
            } else {
                TreeStatus::NotListed
            };
        }
        Ok(statuses)
    }

    /// What the tree says of one certificate that must have this profile, and
    /// whom its record names if it is listed.
    fn certificate(
        &mut self,
        root: &VerifiedRoot,
        issuer: &ObjectId,
        listing: &Listing<'_>,
        profile: u8,
    ) -> Result<(TreeStatus, Option<ObjectId>), Stop> {
        let not_listed = Ok((TreeStatus::NotListed, None));
        // Another realm's tree lists what that realm issued.
        let own = self.roots.realm();
        if own.is_none_or(|(_, domain)| domain != listing.realm()) {
            return not_listed;
        }
        let Some(path) = path_of(issuer, listing) else {
            return not_listed;
        };
        let octets = match self.get(root, &path)? {
            Got::Record(octets) => octets,
            Got::Revoked => return Ok((TreeStatus::Revoked, None)),
            Got::Absent => return not_listed,
        };
        let Ok(Entry::Certificate(found)) = record::check(&path, &octets) else {
            return not_listed;
        };
        // The path has 12 octets of a hash of the issuer's ID.
        let same = found.profile == profile
            && found.issuer == issuer.octets()
            && from_array::<32, 32>(&found.signed_part) == *listing.tbs_hash;
        if !same {
            return not_listed;
        }
        let principal = ObjectId::from_octets(found.principal);
        Ok((TreeStatus::Listed, Some(principal)))
    }

    /// What the state of a principal makes of its certificate.
    fn principal(&mut self, root: &VerifiedRoot, id: &ObjectId) -> Result<TreeStatus, Stop> {
        let path = Key::Principal(*id).path();
        Ok(match self.get(root, &path)? {
            Got::Revoked => TreeStatus::Revoked,
            Got::Absent => TreeStatus::NotListed,
            Got::Record(octets) => match record::check(&path, &octets) {
                Ok(Entry::Principal(p)) if p.state == PrincipalState::ACTIVE => TreeStatus::Listed,
                _ => TreeStatus::NotListed,
            },
        })
    }

    /// What the tree of this root has at a path, by a proof.
    fn get(&mut self, root: &VerifiedRoot, path: &Path) -> Result<Got, Stop> {
        let wrong = Stop::Again(Problem::WrongTree);
        let proved = self.roots.w.prove(path)?;
        if proved.epoch != root.body().epoch().get() {
            return Err(Stop::Again(Problem::NoAnswer));
        }
        let proof = Proof::decode(&proved.proof).ok();
        let answer = proof.and_then(|p| p.check(&root.body().contents().tree, path).ok());
        let hash = match answer.ok_or(wrong)? {
            Answer::Present(hash) => hash,
            Answer::Revoked { .. } => return Ok(Got::Revoked),
            Answer::Absent => return Ok(Got::Absent),
        };
        let octets = match proved.record {
            Some(record) => record,
            None => self.long_record(proved.epoch, path)?,
        };
        if hash::record(&octets) != hash {
            return Err(Stop::Again(Problem::WrongTree));
        }
        Ok(Got::Record(octets))
    }

    /// A record that `prove` leaves out.
    fn long_record(&mut self, epoch: u64, path: &Path) -> Result<Vec<u8>, Stop> {
        let (mut octets, mut length) = (Vec::new(), None);
        // As many calls as the longest record takes in parts of 8,192.
        for _ in 0..RECORD_MAX / 8_192 {
            let part = self.roots.w.record(epoch, path, octets.len() as u32)?;
            let whole = add(&mut octets, &mut length, part, RECORD_MAX as u32);
            if whole.map_err(Stop::Again)? {
                return Ok(octets);
            }
        }
        Err(Stop::Again(Problem::Malformed))
    }
}

/// What a proof showed.
enum Got {
    Record(Vec<u8>),
    Revoked,
    Absent,
}

impl From<Refused> for Stop {
    fn from(e: Refused) -> Self {
        match e {
            Refused::NotNow => Self::Later,
            _ => Self::Again(Problem::NoAnswer),
        }
    }
}

/// The profiles that the records of a path's CA and of its leaf must have.
fn profiles(lookup: &Lookup<'_>) -> (u8, u8) {
    let (ca, leaf) = match lookup.leaf_use {
        LeafUse::RpcNode => (profile::RPC_CA, profile::NODE),
        LeafUse::Workload => (profile::RPC_CA, profile::WORKLOAD),
        LeafUse::HttpsServer => (profile::HTTPS_CA, profile::HTTPS_SERVER),
    };
    // The root certified the CA of the leaf's realm, which may be another.
    if lookup.ca.realm() == lookup.leaf.realm() {
        (ca, leaf)
    } else {
        (profile::OTHER_REALM_CA, leaf)
    }
}

/// Where a certificate's record is. `None` if it can have none: its serial
/// number needs more than 16 octets, or it ends before 1970 or too late (ADR
/// 0084, rule 4).
fn path_of(issuer: &ObjectId, listing: &Listing<'_>) -> Option<Path> {
    let mut number = listing.serial.as_octets();
    while let [0, rest @ ..] = number {
        number = rest;
    }
    let mut serial = [0; 16];
    let from = serial.len().checked_sub(number.len())?;
    serial.get_mut(from..)?.copy_from_slice(number);
    let key = Key::Certificate {
        issuer: IssuerPart::of(issuer),
        week: expiry_week(listing.not_after.seconds())?,
        serial,
    };
    Some(key.path())
}
