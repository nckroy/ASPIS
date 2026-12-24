// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whom to trust, which signed root is the newest, and how old that is.
//!
//! **Whom it trusts comes from its owner,** through [`Roots::new`], and not
//! from the service. The one exception is [`Roots::on_this_node`].
//!
//! **Its age is the time since the request went out whose answer confirmed
//! the newest epoch.** An answer that isn't current confirms nothing, since a
//! revocation may wait behind it, so the age goes on. Nor does an answer that
//! fails a check, whatever is wrong with it.
//!
//! The order of what it checks, for a root of a new key or with a new CRL:
//! the CRL under the root's certificate, that its number doesn't go down, and
//! whether it revokes the key in use; the key's certificate; that it isn't
//! revoked, and that its generation doesn't go down; then the signature. The
//! root is then for [`Follower`] to take or to refuse.
//!
//! **A certificate and a CRL are checked at the real date when they are new
//! here,** and not again. So an expiry stops nothing that runs, and a node that
//! never saw them refuses them once they have expired (record 0091, not
//! written yet; defaults 34 and 61 of C30a's notes).

use alloc::vec::Vec;
use core::num::{NonZeroU32, NonZeroU64};

use aspis_crypto::hash::sha3_256;
use aspis_interfaces::aspis::tree::v1::types::FileKind;
use aspis_object_id::ObjectId;
use aspis_tree::{
    Hash,
    root::{self, Follower, Refusal, SignedRoot, TreeKey, VerifiedRoot},
};
use aspis_x509::{
    CaName, Certificate, Crl, EnterpriseNumber, RealmDomain, SerialNumber, TrustAnchor, UnixTime,
    Validity, VerifiedCrl, path::validate_tree_signer,
};

use crate::{
    pace::{Next, Pace},
    source::{Part, Refused, SECOND, Time, World},
};

/// The longest time between two questions for the newest root when all goes
/// well, in nanoseconds. The shortest time that a realm may set is 120 s.
pub const POLL: u64 = 30 * SECOND;

/// The longest certificate (`aspis.tree`'s `max_certificate`).
const CERTIFICATE: usize = 10_240;
/// The longest CRL (`aspis.authz`'s `max_crl`).
const CRL: u32 = 65_536;
/// The most calls that one new key can take: the root, `trust`, a CRL in parts
/// of 8,192 octets, and the root's certificate in two. A source that sends
/// shorter parts has to start over.
pub(crate) const CALLS: u32 = 1 + 1 + CRL / 8_192 + 2;

/// What a node knows of its realm without asking the service, and what it has
/// seen before.
#[derive(Clone, Copy, Debug)]
pub struct Pins<'a> {
    /// The realm.
    pub realm: ObjectId,
    /// Its domain name.
    pub domain: &'a str,
    /// The root's certificate, whose fingerprint a person has compared.
    pub root_certificate: &'a [u8],
    /// What [`Roots::seen`] gave before the last stop, or nothing on a first
    /// start.
    pub seen: Seen,
}

/// What was seen of the realm. **A node keeps it on its disk (C30b), and
/// begins with it after a restart,** or it could be shown an older tree, in
/// which a revocation is missing.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Seen {
    /// The highest generation of the tree's key. No lower one is taken.
    pub generation: u32,
    /// The highest number of a CRL. No lower one is taken.
    pub crl_number: u64,
    /// SHA3-256 of the certificate of the tree's key that was accepted last,
    /// if there was one. It and the CRL of `crl_number` aren't held to their
    /// dates again.
    pub accepted: Option<[u8; 32]>,
    /// The epoch and the hash of the last root of `generation` that was taken.
    pub root: Option<(NonZeroU64, Hash)>,
    /// The key of `generation` signed two histories.
    pub forked: bool,
}

impl Seen {
    /// Whether a root of the same generation can come after what was seen.
    /// It remembers a fork.
    fn allows(&mut self, root: &VerifiedRoot) -> Result<(), Problem> {
        let Some((epoch, hash)) = self.root else {
            return if self.forked {
                Err(Problem::Fork)
            } else {
                Ok(())
            };
        };
        let (body, same) = (root.body(), *root.hash() == hash);
        let follows = body.epoch().get() - 1 != epoch.get() || body.previous() == Some(&hash);
        self.forked |= (body.epoch() == epoch && !same) || !follows;
        if self.forked {
            return Err(Problem::Fork);
        }
        if body.epoch() < epoch {
            return Err(Problem::Older);
        }
        Ok(())
    }
}

/// Why the newest root wasn't taken, or can't be used. For a log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Problem {
    /// The service gave no answer, or can't say now.
    NoAnswer,
    /// The service has no root that it may serve.
    NoRoot,
    /// A later epoch waits for its signature, so the newest root confirms
    /// nothing.
    Waiting,
    /// ASPIS has no enterprise number, so no certificate can be checked (ADR
    /// 0083, rule 9).
    NoNumber,
    /// The root's certificate isn't a root's, or is another realm's.
    Anchor,
    /// The certificate of the tree's key isn't right, isn't valid today, or
    /// certifies another key under a generation that is known.
    Certificate,
    /// The CRL isn't right, isn't valid today, or is another one with a number
    /// that is known.
    Crl,
    /// The CRL's number is lower than one that was seen.
    OldCrl,
    /// The root revoked the key that signs the tree. Nothing is used until a
    /// newer generation comes.
    Revoked,
    /// The key is of a lower generation than one that was seen.
    OldKey,
    /// The octets aren't a root that the certified key signed for this realm.
    Root,
    /// Its epoch is lower than that of a root that was taken.
    Older,
    /// The key signed two histories. Nothing is used until a newer generation
    /// comes.
    Fork,
    /// An answer isn't what the interface says.
    Malformed,
    /// The tree that the service gave isn't the one that was signed.
    WrongTree,
    /// The tree is larger than this program's [`Bounds`](crate::Bounds).
    TooLarge,
}

/// The realm, once it is known.
struct Whom {
    realm: ObjectId,
    anchor: TrustAnchor,
    follower: Follower,
}

/// The key that signs the tree.
struct Key {
    key: TreeKey,
    serial: SerialNumber,
    revoked: bool,
}

/// The newest CRL.
#[derive(Default)]
struct List {
    /// Its number, or the lowest that is taken.
    number: u64,
    /// SHA3-256 of it, once it was seen here.
    hash: Option<[u8; 32]>,
}

/// A root that needs papers which aren't here yet, and what has come of them.
struct Fetch {
    root: SignedRoot,
    current: bool,
    crl_number: u64,
    sent: Time,
    /// The certificate of the tree's key, and the CRL's length.
    trust: Option<(Vec<u8>, u32)>,
    crl: Vec<u8>,
    root_certificate: File,
}

/// A file in parts.
#[derive(Default)]
struct File {
    octets: Vec<u8>,
    length: Option<u32>,
}

impl File {
    fn is_whole(&self) -> bool {
        self.length.is_some_and(|n| self.octets.len() == n as usize)
    }
}

/// Adds a part of something that has at most `most` octets, and says whether
/// it is whole.
pub(crate) fn add(
    to: &mut Vec<u8>,
    length: &mut Option<u32>,
    part: Part,
    most: u32,
) -> Result<bool, Problem> {
    let whole = to.len().saturating_add(part.octets.len());
    let same = length.is_none_or(|length| length == part.length);
    if !same || part.length > most || part.octets.is_empty() || whole > part.length as usize {
        return Err(Problem::Malformed);
    }
    to.extend_from_slice(&part.octets);
    *length = Some(part.length);
    Ok(whole == part.length as usize)
}

/// The newest signed root that can be trusted.
pub struct Roots<W> {
    pub(crate) w: W,
    number: Option<EnterpriseNumber>,
    /// Whether the service is believed about whom to trust.
    on_trust: bool,
    whom: Option<Whom>,
    /// The lowest generation that is taken.
    generation: u32,
    accepted: Option<[u8; 32]>,
    /// What was seen before this program began.
    before: Seen,
    list: List,
    key: Option<Key>,
    fetch: Option<Fetch>,
    confirmed: Option<Time>,
    /// How often trust was lost. What was taken before the last time is never
    /// used again.
    era: u32,
    pace: Pace,
    /// The service's eventcount advanced while papers for a root were fetched.
    /// So there may be a newer root than that one.
    again: bool,
    problem: Option<Problem>,
}

impl<W: World> Roots<W> {
    /// Roots under a certificate that the owner has from elsewhere. A service
    /// that has another realm, or that forges one, is refused.
    ///
    /// Without an enterprise `number` no certificate can be checked, so no
    /// root is ever taken. ASPIS has none yet. `seed` is any number that
    /// differs between replicas, and only spreads their waits.
    pub fn new(
        w: W,
        number: Option<EnterpriseNumber>,
        pins: &Pins<'_>,
        seed: u64,
    ) -> Result<Self, Problem> {
        let domain = RealmDomain::parse(pins.domain).map_err(|_| Problem::Anchor)?;
        let root = Certificate::decode(pins.root_certificate).map_err(|_| Problem::Anchor)?;
        let anchor = TrustAnchor::from_root(&root, &domain).map_err(|_| Problem::Anchor)?;
        let mut roots = Self::nothing(w, number, seed);
        roots.whom = Some(Whom::new(pins.realm, anchor));
        roots.generation = pins.seen.generation.max(1);
        roots.accepted = pins.seen.accepted;
        roots.list.number = pins.seen.crl_number;
        roots.before = pins.seen;
        Ok(roots)
    }

    /// **Roots that take the service on this node at its word about whom to
    /// trust,** at each start of the program: the realm, the root's
    /// certificate, and that the dates of its certificates were right when it
    /// accepted them. So they find a mistake of the service, and not a lie. A
    /// service that forged the root's certificate would be believed.
    ///
    /// **Only for a program on the founding node** (default 33 of C30a's
    /// notes). There the service is a part of what the node trusts, and there
    /// is nowhere else to get the certificate from. Every other node takes
    /// [`Self::new`], with a certificate whose fingerprint a person compared
    /// (C36).
    pub fn on_this_node(w: W, number: Option<EnterpriseNumber>, seed: u64) -> Self {
        let mut roots = Self::nothing(w, number, seed);
        roots.on_trust = true;
        roots
    }

    fn nothing(w: W, number: Option<EnterpriseNumber>, seed: u64) -> Self {
        Self {
            w,
            number,
            on_trust: false,
            whom: None,
            generation: 1,
            accepted: None,
            before: Seen::default(),
            list: List::default(),
            key: None,
            fetch: None,
            confirmed: None,
            era: 0,
            pace: Pace::new(seed),
            again: false,
            problem: None,
        }
    }

    // ---- What it knows ---------------------------------------------------

    /// The newest root, if it may be used. **It says nothing of its age:** see
    /// [`Self::confirmed`].
    pub fn newest(&self) -> Option<&VerifiedRoot> {
        let whom = self.whom.as_ref()?;
        let revoked = self.key.as_ref().is_none_or(|key| key.revoked);
        if revoked || whom.follower.is_forked() {
            return None;
        }
        whom.follower.last()
    }

    /// When the request went out whose answer last confirmed that no epoch is
    /// newer than one that was taken.
    pub const fn confirmed(&self) -> Option<Time> {
        self.confirmed
    }

    /// Whether the newest root was confirmed less than so many seconds ago.
    pub fn is_fresh(&self, now: Time, staleness_s: u32) -> bool {
        self.newest().is_some() && is_fresh(self.confirmed, now, staleness_s)
    }

    /// The realm and its domain name, once they are known.
    pub fn realm(&self) -> Option<(&ObjectId, &RealmDomain)> {
        let whom = self.whom.as_ref()?;
        Some((&whom.realm, whom.anchor.name().realm()))
    }

    /// What a node keeps for its next start ([`Pins`]). It has to be on the
    /// disk before anything is decided from [`Self::newest`].
    pub fn seen(&self) -> Seen {
        let here = self.whom.as_ref().map(|whom| &whom.follower);
        let here = here.and_then(|f| Some((f.last()?, f.is_forked())));
        let of_now = |root: &VerifiedRoot| root.body().generation().get() == self.generation;
        let (root, forked) = match here.filter(|(root, _)| of_now(root)) {
            Some((root, forked)) => (Some((root.body().epoch(), *root.hash())), forked),
            None if self.before.generation == self.generation => {
                (self.before.root, self.before.forked)
            }
            None => (None, false),
        };
        Seen {
            generation: self.generation,
            crl_number: self.list.number,
            accepted: self.accepted,
            root,
            forked,
        }
    }

    /// What was last wrong, until something goes well again.
    pub const fn problem(&self) -> Option<Problem> {
        self.problem
    }

    /// The service that it reads from.
    pub const fn world(&mut self) -> &mut W {
        &mut self.w
    }

    pub(crate) const fn era(&self) -> u32 {
        self.era
    }

    // ---- What it does ----------------------------------------------------

    /// When to call [`Self::step`] again.
    pub const fn next(&self) -> Next {
        if self.fetch.is_some() {
            Next::Now
        } else {
            Next::At(self.pace.at)
        }
    }

    /// The service's eventcount has advanced, so it is asked at once, or as
    /// soon as the papers are here that are being fetched.
    pub fn changed(&mut self) {
        self.pace.hurry();
        self.again = self.fetch.is_some();
    }

    pub(crate) fn is_due(&self, now: Time) -> bool {
        self.fetch.is_some() || self.pace.is_due(now)
    }

    /// Does what is due at this time, with at most one call.
    pub fn step(&mut self, now: Time) -> Next {
        if !self.is_due(now) {
            return self.next();
        }
        let done = match self.fetch.take() {
            Some(fetch) => self.fetch_more(fetch),
            None => self.ask(now),
        };
        match done {
            // More papers are needed.
            Ok(()) if self.fetch.is_some() => {}
            Ok(()) => {
                self.problem = None;
                self.pace.done(now, POLL);
                if core::mem::take(&mut self.again) {
                    self.pace.hurry();
                }
            }
            Err(problem) => {
                self.problem = Some(problem);
                self.pace.failed(now);
                self.again = false;
            }
        }
        self.next()
    }

    /// Asks for the newest root now, and for whatever that takes.
    pub(crate) fn refresh(&mut self, now: Time) {
        self.pace.hurry();
        for _ in 0..CALLS {
            self.step(now);
            if self.fetch.is_none() {
                return;
            }
        }
        // It sends less in each part than it could.
        self.fetch = None;
        self.problem = Some(Problem::Malformed);
        self.pace.failed(now);
    }

    fn ask(&mut self, now: Time) -> Result<(), Problem> {
        let newest = self.w.newest()?;
        let octets = newest.root.ok_or(Problem::NoRoot)?;
        if octets.len() > root::MAX_LEN {
            return Err(Problem::Malformed);
        }
        let root = SignedRoot::decode(&octets).map_err(|_| Problem::Root)?;
        let generation = root.body().generation().get();
        if newest.crl_number < self.list.number {
            return Err(Problem::OldCrl);
        }
        if generation < self.generation {
            return Err(Problem::OldKey);
        }
        let known = self
            .key
            .as_ref()
            .is_some_and(|key| key.key.generation().get() == generation);
        if known && newest.crl_number == self.list.number {
            return self.take(&root, newest.current, now);
        }
        self.fetch = Some(Fetch {
            root,
            current: newest.current,
            crl_number: newest.crl_number,
            sent: now,
            trust: None,
            crl: Vec::new(),
            root_certificate: File::default(),
        });
        Ok(())
    }

    /// Gets one more paper or a part of one. Once all are here, checks them,
    /// and then the root for which they were needed.
    fn fetch_more(&mut self, mut fetch: Fetch) -> Result<(), Problem> {
        let whole = match &fetch.trust {
            None => {
                let trust = self.w.trust()?;
                let long = trust.certificate.len() > CERTIFICATE || trust.crl_length > CRL;
                if long || trust.crl_length == 0 {
                    return Err(Problem::Malformed);
                }
                fetch.trust = Some((trust.certificate, trust.crl_length));
                false
            }
            Some((_, length)) if fetch.crl.len() < *length as usize => {
                let from = fetch.crl.len() as u32;
                let part = self.w.file(FileKind::CRL, from)?;
                add(&mut fetch.crl, &mut Some(*length), part, CRL)?
            }
            Some(_) => {
                let file = &mut fetch.root_certificate;
                let from = file.octets.len() as u32;
                let part = self.w.file(FileKind::ROOT_CERTIFICATE, from)?;
                add(&mut file.octets, &mut file.length, part, CERTIFICATE as u32)?
            }
        };
        if !whole || (self.whom.is_none() && !fetch.root_certificate.is_whole()) {
            self.fetch = Some(fetch);
            return Ok(());
        }
        let done = self
            .learn(&fetch)
            .and_then(|()| self.take(&fetch.root, fetch.current, fetch.sent));
        let taken = |whom: &Whom| whom.follower.last().is_some();
        if self.on_trust && !self.whom.as_ref().is_some_and(taken) {
            // Nothing is believed of a service whose first root doesn't fit
            // what it says of the realm.
            (self.whom, self.key, self.accepted) = (None, None, None);
            self.generation = 1;
            self.list = List::default();
        }
        done
    }

    /// Checks the papers, and goes by them from now on.
    fn learn(&mut self, fetch: &Fetch) -> Result<(), Problem> {
        let number = self.number.ok_or(Problem::NoNumber)?;
        let (certificate, _) = fetch.trust.as_ref().ok_or(Problem::Malformed)?;
        let whom = match self.whom.take() {
            Some(whom) => whom,
            // On this node the service says who the root is.
            None => Whom::on_trust(fetch)?,
        };
        let whom = self.whom.insert(whom);

        let list = Crl::decode(&fetch.crl).map_err(|_| Problem::Crl)?;
        let list = list.verify(&whom.anchor).map_err(|_| Problem::Crl)?;
        // A revocation counts at once, whatever else is wrong.
        let revokes = |key: &&mut Key| !key.revoked && list.find(&key.serial).is_some();
        if let Some(key) = self.key.as_mut().filter(revokes) {
            key.revoked = true;
            self.era += 1;
            self.confirmed = None;
        }
        if list.number() < self.list.number.max(fetch.crl_number) {
            return Err(Problem::OldCrl);
        }
        let hash = sha3_256(&fetch.crl);
        let known = list.number() == self.list.number;
        if known && self.list.hash.is_some_and(|seen| seen != hash) {
            return Err(Problem::Crl);
        }
        let seen = known && (self.list.hash.is_some() || self.accepted.is_some());
        let date = match self.w.date().filter(|_| !self.on_trust) {
            Some(date) => Some(UnixTime::new(date).map_err(|_| Problem::Certificate)?),
            None => None,
        };
        if !seen && date.is_some_and(|now| !holds(&list, now)) {
            return Err(Problem::Crl);
        }
        self.list = List {
            number: list.number(),
            hash: Some(hash),
        };

        let tree = Certificate::decode(certificate).map_err(|_| Problem::Certificate)?;
        let hash_of_tree = sha3_256(certificate);
        let first = |validity: &Validity| validity.not_before();
        let both = first(whom.anchor.validity()).max(first(tree.validity()));
        let accepted = self.accepted == Some(hash_of_tree);
        let now = date.filter(|_| !accepted).unwrap_or(both);
        let signer = validate_tree_signer(&tree, &whom.anchor, number, now)
            .map_err(|_| Problem::Certificate)?
            .resolve(&list)
            .map_err(|_| Problem::Revoked)?;
        let generation = NonZeroU32::new(signer.generation()).ok_or(Problem::Certificate)?;
        if generation.get() < self.generation {
            return Err(Problem::OldKey);
        }
        let key = TreeKey::new(generation, signer.key().clone());
        let other = |k: &Key| k.key.generation() == generation && k.key.id() != key.id();
        if self.key.as_ref().is_some_and(other) {
            return Err(Problem::Certificate);
        }
        self.generation = generation.get();
        self.accepted = Some(hash_of_tree);
        self.key = Some(Key {
            key,
            serial: *tree.serial(),
            revoked: false,
        });
        Ok(())
    }

    /// Takes a root by the key that is known, or refuses it.
    fn take(&mut self, root: &SignedRoot, current: bool, sent: Time) -> Result<(), Problem> {
        let (Some(whom), Some(key)) = (&mut self.whom, &self.key) else {
            return Err(Problem::Root);
        };
        if key.revoked {
            return Err(Problem::Revoked);
        }
        if root.body().generation() < key.key.generation() {
            // A new key came between the root and its papers. The next try has
            // that key's root.
            return Err(Problem::OldKey);
        }
        let root = root
            .verify(&whom.realm, &key.key)
            .map_err(|_| Problem::Root)?;
        // The follower knows of no root from before this program began.
        let generation = root.body().generation().get();
        let last = whom.follower.last();
        let is_first = last.is_none_or(|last| last.body().generation().get() < generation);
        if is_first && self.before.generation == generation {
            self.before.allows(&root)?;
        }
        whom.follower.accept(&root).map_err(|refusal| {
            if refusal == Refusal::Fork {
                self.era += 1;
                self.confirmed = None;
            }
            match refusal {
                Refusal::Fork | Refusal::Forked => Problem::Fork,
                Refusal::OldKey => Problem::OldKey,
                Refusal::Older => Problem::Older,
                Refusal::Realm => Problem::Root,
            }
        })?;
        if !current {
            return Err(Problem::Waiting);
        }
        self.confirmed = self.confirmed.max(Some(sent));
        Ok(())
    }
}

/// Whether a confirmation is younger than so many seconds.
pub(crate) fn is_fresh(confirmed: Option<Time>, now: Time, staleness_s: u32) -> bool {
    confirmed.is_some_and(|then| now.since(then) < u64::from(staleness_s) * SECOND)
}

/// Whether a CRL is a current one at this date.
fn holds(list: &VerifiedCrl, now: UnixTime) -> bool {
    Validity::new(list.this_update(), list.next_update()).is_some_and(|dates| dates.contains(now))
}

impl Whom {
    fn new(realm: ObjectId, anchor: TrustAnchor) -> Self {
        Self {
            realm,
            anchor,
            follower: Follower::new(realm),
        }
    }

    /// Whoever the service says that the root is. Its certificate and the
    /// signed root must agree, which the caller finds out next.
    fn on_trust(fetch: &Fetch) -> Result<Self, Problem> {
        let bad = Problem::Anchor;
        let root = Certificate::decode(&fetch.root_certificate.octets).map_err(|_| bad)?;
        let name = CaName::parse(root.subject()).map_err(|_| bad)?;
        let anchor = TrustAnchor::from_root(&root, name.realm()).map_err(|_| bad)?;
        Ok(Self::new(*fetch.root.body().realm(), anchor))
    }
}

impl From<Refused> for Problem {
    fn from(_: Refused) -> Self {
        Self::NoAnswer
    }
}
