// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The state machine of a node that joins a realm and stays in it.
//!
//! **It decides from what is stored and from what the key service has,** each
//! time anew ([`Node::plan`]). So it needs no steps of its own on the disk:
//! after a crash, or a call that nobody answered, it looks at both again and
//! finds what is still to be done.
//!
//! **One key signs at every time,** and a certificate for it is in force. The
//! change goes so:
//!
//! 1. The key service makes the next key, and the CA gives a certificate for
//!    it. Both the node's certificates are stored.
//! 2. The old key goes on for as long as the realm lets a node go without a
//!    newer tree. Until then some node may not know the new certificate.
//! 3. The next key takes the old one's place, in one write of the key service,
//!    and then its certificate does.
//!
//! What is lost by a restart are the waits alone, which begin again.

use alloc::{boxed::Box, vec::Vec};

use aspis_crypto::{composite::CompositeVerifyingKey, hash::sha3_256};
use aspis_interfaces::aspis::identity::v1::types;
use aspis_object_id::{ObjectId, Uuid, well_known::node_object};
use aspis_tree_replica::{Time, source::SECOND};
use aspis_x509::{
    Certificate, EnterpriseNumber, RealmDomain, TrustAnchor, UnixTime,
    fingerprint::Fingerprint,
    genesis::{GenesisStatement, verify_genesis},
};

use crate::{
    answer::{self, Asked, Bad, Server},
    outside::{
        Ca, EarlierKey, FarError, Founding, KeyError, Keys, Note, Outside, Problem, Refusal,
        Signed, Way, Which,
    },
    request::Request,
    stored::{Address, Kept, MAX_ADDRESSES, Realm, Stored},
};

const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
const DAY: i64 = 86_400;

/// How often the machine looks when nothing is to be done. A date that was
/// changed is noticed then at the latest.
pub const IDLE: u64 = MINUTE;
/// How long another node may take for one answer.
pub const FAR_LIMIT: u64 = MINUTE;
/// So many refusals over a certificate in a row, and the node asks as one
/// that has none.
pub const REFUSALS: u32 = 3;
/// So many calls to the key service or the disk may fail before the node
/// says so and asks less often.
const LOST: u32 = 3;
/// How long the machine waits for a key service that is still at its start.
const START: u64 = 2 * SECOND;
/// How long an old key goes on if the realm's own number isn't known.
const STALENESS: u32 = 600;

/// How a node stands. For whoever looks at it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// It belongs to no realm, as far as is known.
    None,
    /// It asks for its first certificate.
    Joining,
    /// It has a certificate that is in force.
    Member,
    /// It had one, and asks for another.
    Returning,
}

impl State {
    /// Its number on the wire.
    pub const fn number(self) -> types::State {
        match self {
            Self::None => types::State::NONE,
            Self::Joining => types::State::JOINING,
            Self::Member => types::State::MEMBER,
            Self::Returning => types::State::RETURNING,
        }
    }
}

/// `status` of `aspis.identity/1`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Status {
    /// How it stands.
    pub state: State,
    /// Why the last try failed.
    pub problem: Option<Problem>,
    /// The node's UUID.
    pub node: Option<Uuid>,
    /// The realm that it belongs to or wants to join.
    pub domain: Option<RealmDomain>,
    /// Its fingerprint.
    pub fingerprint: Option<[u8; 32]>,
    /// The lowest number of the tree's key that it accepts.
    pub key_number: Option<u32>,
    /// When the certificate in use ends.
    pub not_after: Option<i64>,
}

/// `credentials`: what the network server shows and checks others against.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Credentials<'a> {
    /// The realm's domain name.
    pub domain: &'a RealmDomain,
    /// Its object ID.
    pub realm: &'a ObjectId,
    /// The root's certificate, in DER.
    pub root_certificate: &'a [u8],
    /// The node's certificate, in DER.
    pub certificate: &'a [u8],
    /// The CA's. None for a founding node's first certificate, which no peer
    /// accepts.
    pub ca_certificate: Option<&'a [u8]>,
    /// The key that the certificate is for.
    pub key: &'a ObjectId,
}

/// Why a person's order isn't carried out (the errors of `aspis.identity/1`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Declined {
    /// Something that it needs doesn't answer. It may be ordered again.
    NotNow,
    /// The node has no certificate that is in force.
    NoCertificate,
    /// It belongs to a realm already.
    HasRealm,
    /// There is no address, too many, or one that no node can have.
    BadAddress,
    /// The number is 0, or lower than one that a checked answer had. Or it is
    /// a higher one, for a founding node.
    BadKeyNumber,
    /// It is another node.
    OtherNode,
    /// The node holds keys of the realm.
    FoundingNode,
    /// The key service has a row that can't be read, which may be a key of the
    /// realm.
    UnreadableKey,
}

/// What is to be done next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Plan {
    /// Nothing, but for looking at whether this is a founding node.
    LookForRealm,
    /// The stored record is for an identity that the node no longer has.
    NewIdentity,
    /// The identity is tied to another realm, so it can do nothing.
    TiedElsewhere,
    /// The next key signs, so its certificate is the one in use.
    Promote,
    /// The certificate that is to be the next one is of no use.
    DropNext,
    /// The next key can take over.
    Switch(ObjectId),
    /// The key service has another emergency key than the realm, or none.
    TakeEmergency,
    /// A key that is no longer needed.
    Destroy(ObjectId),
    /// The node needs a certificate.
    Ask(Which, Way),
    /// Nothing before this time.
    Wait(Time),
}

/// A try to get a certificate, as far as it got.
struct Try {
    which: Which,
    way: Way,
    /// Its call to another node has to be answered by then.
    until: Time,
    server: Option<Server>,
    key: Option<ObjectId>,
    request: Option<Vec<u8>>,
}

/// What the key service gave for a request. **It outlives a try,** since
/// making it can take longer than the 10 s that a server waits for a first
/// call's request. The next try then has it at hand.
struct Made {
    /// The key that is to be certified.
    key: ObjectId,
    /// The node, and its realm.
    node: Uuid,
    domain: RealmDomain,
    /// The node whose CA it is for.
    ca: Uuid,
    /// The date at which this was begun.
    at: i64,
    genesis_certificate: Option<Vec<u8>>,
    genesis_key: Option<Vec<u8>>,
    key_hash: Option<[u8; 32]>,
    signed: Option<Signed>,
    /// The outer one is whether it was asked for.
    earlier: Option<Option<EarlierKey>>,
}

impl Made {
    /// Whether it can still be used. The genesis key's certificate lasts 7
    /// days, and none that is older than one goes out.
    fn is_for(&self, key: &ObjectId, stored: &Stored, date: i64) -> bool {
        let is_fresh = (self.at..=self.at.saturating_add(DAY)).contains(&date);
        self.key == *key && self.node == stored.node && self.domain == stored.domain && is_fresh
    }
}

/// Why a step wasn't done.
enum Trouble {
    /// The key service.
    Keys,
    /// The disk.
    Storage,
    /// There is no date.
    NoDate,
    /// The try for a certificate failed.
    Try(Problem),
    /// The connection was refused over a certificate.
    Certificate,
    /// Another node's answer isn't here yet.
    Pending,
}

impl From<KeyError> for Trouble {
    fn from(_: KeyError) -> Self {
        Self::Keys
    }
}

/// The machine. Its owner calls [`Self::work`] at the time that this returns,
/// and when something changed: the key service, the date, or an answer that
/// was pending.
pub struct Node<W> {
    w: W,
    /// ASPIS's enterprise number. Without one no certificate of the tree's key
    /// can be checked, so the node joins nothing (ADR 0083, rule 9).
    number: Option<EnterpriseNumber>,
    stored: Option<Box<Stored>>,
    /// The record has to be read before anything else.
    read: bool,
    /// It can't be read, so nothing is done in this boot.
    damaged: bool,
    /// What the key service had when it was last asked.
    keys: Option<Keys>,
    /// It has to be asked again first.
    look: bool,
    trying: Option<Box<Try>>,
    made: Option<Box<Made>>,
    /// Nothing is done before.
    rest: Time,
    /// It rests because the key service or the disk failed, so being woken
    /// doesn't end that.
    is_firm: bool,
    /// No certificate is asked for before.
    ask_at: Time,
    /// Tries in a row that failed.
    tries: u32,
    /// Refusals over a certificate in a row.
    refusals: u32,
    /// Calls in a row to the key service or the disk that failed.
    lost: u32,
    /// When the next key takes over.
    switch_at: Option<Time>,
    /// The key service refused the emergency key itself.
    bad_emergency: bool,
    /// When the log last had the UUID.
    said: Option<Time>,
    problem: Option<Problem>,
    /// What was last told, and the key of the certificate in use.
    told: Option<(Status, Option<ObjectId>)>,
}

impl<W: Outside> Node<W> {
    /// The machine at the program's start.
    pub fn new(w: W, number: Option<EnterpriseNumber>) -> Self {
        Self {
            w,
            number,
            stored: None,
            read: true,
            damaged: false,
            keys: None,
            look: true,
            trying: None,
            made: None,
            rest: Time(0),
            is_firm: false,
            ask_at: Time(0),
            tries: 0,
            refusals: 0,
            lost: 0,
            switch_at: None,
            bad_emergency: false,
            said: None,
            problem: None,
            told: None,
        }
    }

    /// What is outside.
    pub const fn outside(&mut self) -> &mut W {
        &mut self.w
    }

    // ---- What it knows -----------------------------------------------------

    /// How the node stands. The program asks after each [`Self::work`].
    pub fn status(&mut self) -> Status {
        let date = self.date();
        self.status_at(date)
    }

    fn date(&mut self) -> Option<UnixTime> {
        self.w.date().and_then(|date| UnixTime::new(date).ok())
    }

    fn status_at(&self, date: Option<UnixTime>) -> Status {
        let stored = self.stored.as_deref();
        let used = self.in_use();
        let state = match stored {
            None => State::None,
            Some(stored) if stored.is_waiting() => State::None,
            Some(stored) if stored.current.is_none() && stored.next.is_none() => State::Joining,
            Some(_) if self.is_member(date) => State::Member,
            Some(_) => State::Returning,
        };
        Status {
            state,
            problem: self.problem,
            node: self.keys.as_ref().and_then(|keys| keys.node),
            domain: stored.map(|stored| stored.domain.clone()),
            fingerprint: stored.map(|stored| stored.fingerprint),
            key_number: stored.map(|stored| stored.key_number),
            not_after: used.map(|kept| kept.dates().not_after().seconds()),
        }
    }

    /// The certificate of the key that signs now.
    fn in_use(&self) -> Option<&Kept> {
        let signs = self.keys.as_ref()?.operational?;
        let stored = self.stored.as_deref()?;
        [&stored.current, &stored.next]
            .into_iter()
            .flatten()
            .find(|kept| kept.key == signs)
    }

    /// Whether the node has a certificate that is in force, as far as it
    /// knows. Without a date it can't say that one has ended.
    fn is_member(&self, date: Option<UnixTime>) -> bool {
        let holds = |kept: &Kept| date.is_none_or(|now| kept.dates().contains(now));
        let used = match (&self.keys, &self.stored) {
            // Which key signs isn't known yet. It is the same as at the last
            // stop, unless something happened that is found in a moment.
            (None, Some(stored)) => stored.current.as_ref(),
            _ => self.in_use(),
        };
        self.refusals < REFUSALS && used.is_some_and(holds)
    }

    /// What the network server needs.
    pub fn credentials(&mut self) -> Result<Credentials<'_>, Declined> {
        if self.keys.is_none() || (self.read && self.stored.is_none()) {
            return Err(Declined::NotNow);
        }
        let date = self.date();
        let holds = |kept: &&Kept| date.is_none_or(|now| kept.dates().contains(now));
        let kept = self.in_use().filter(holds);
        let kept = kept.ok_or(Declined::NoCertificate)?;
        let stored = self.stored.as_deref().ok_or(Declined::NoCertificate)?;
        let realm = stored.realm.as_ref().ok_or(Declined::NoCertificate)?;
        Ok(Credentials {
            domain: &stored.domain,
            realm: &realm.id,
            root_certificate: &realm.root_certificate,
            certificate: &kept.certificate,
            ca_certificate: kept.ca_certificate.as_deref(),
            key: &kept.key,
        })
    }

    // ---- What it hears -----------------------------------------------------

    /// The key service or the date has changed, or a pending call has its
    /// answer.
    pub fn woken(&mut self) {
        self.look = true;
        if !self.is_firm {
            self.rest = Time(0);
        }
    }

    /// The network server was refused by the founding node, or refused it,
    /// over a certificate. After [`REFUSALS`] in a row the node asks as one
    /// that has none. **No answer at all is no refusal.**
    pub fn refused(&mut self) {
        self.refusals = self.refusals.saturating_add(1);
        if self.refusals == REFUSALS {
            self.ask_at = Time(0);
            self.tries = 0;
            self.woken();
        }
    }

    /// The network server has a good connection to the founding node.
    pub fn accepted(&mut self) {
        self.refusals = 0;
    }

    // ---- What a person orders ----------------------------------------------

    fn known(&self) -> Result<&Keys, Declined> {
        let keys = self.keys.as_ref().ok_or(Declined::NotNow)?;
        if self.read || self.damaged || keys.stopped {
            return Err(Declined::NotNow);
        }
        Ok(keys)
    }

    /// `join`. Until the node has its first certificate it may be called
    /// again, with something else.
    pub fn join(
        &mut self,
        domain: RealmDomain,
        fingerprint: [u8; 32],
        key_number: u32,
        addresses: &[Address],
    ) -> Result<(), Declined> {
        let keys = self.known()?;
        let node = keys.node.ok_or(Declined::NotNow)?;
        let is_tied = keys.realm.as_ref().is_some_and(|realm| *realm != domain);
        let has_one = |stored: &Stored| {
            let certified = stored.current.is_some() || stored.next.is_some();
            stored.node == node && (stored.founding || certified)
        };
        if is_tied || self.stored.as_deref().is_some_and(has_one) {
            return Err(Declined::HasRealm);
        }
        if key_number == 0 {
            return Err(Declined::BadKeyNumber);
        }
        good(addresses)?;
        // A former identity may have known this realm.
        let known = self.stored.as_deref().filter(|stored| {
            stored.domain == domain && stored.fingerprint == fingerprint && !stored.founding
        });
        let realm = known.and_then(|stored| stored.realm.clone());
        if realm.as_ref().is_some_and(|r| key_number < r.key_number) {
            return Err(Declined::BadKeyNumber);
        }
        let stored = Stored {
            node,
            founding: false,
            domain,
            fingerprint,
            key_number,
            addresses: addresses.to_vec(),
            realm,
            current: None,
            next: None,
            ended: None,
        };
        self.order(stored)
    }

    /// `realm_moved`. Without addresses the old ones stay. A number that is too
    /// high can be taken back until an answer has shown that it is right.
    pub fn realm_moved(&mut self, addresses: &[Address], key_number: u32) -> Result<(), Declined> {
        self.known()?;
        let stored = self.stored.as_deref().filter(|s| !s.is_waiting());
        let mut stored = stored.cloned().ok_or(Declined::NotNow)?;
        // What an answer proved doesn't go back.
        let least = stored.realm.as_ref().map_or(1, |realm| realm.key_number);
        // A founding node hears of a repair from its own authorization
        // service. A person who mistyped would shut the whole realm out.
        let is_too_high = stored.founding && key_number > stored.key_number;
        if key_number < least || is_too_high {
            return Err(Declined::BadKeyNumber);
        }
        if !addresses.is_empty() {
            good(addresses)?;
            stored.addresses = addresses.to_vec();
        }
        stored.key_number = key_number;
        self.order(stored)
    }

    /// Stores what a person said, and begins with it at once.
    fn order(&mut self, stored: Stored) -> Result<(), Declined> {
        self.give_up();
        self.save(stored).map_err(|_| Declined::NotNow)?;
        self.problem = None;
        self.said = None;
        self.tries = 0;
        self.refusals = 0;
        (self.rest, self.ask_at) = (Time(0), Time(0));
        self.tell();
        Ok(())
    }

    /// `start_over`: ends this node's identity. The key service then asks for
    /// a reboot. **The new identity joins nothing by itself:** the person may
    /// want it in another realm, and asking the old one would tie it there.
    pub fn start_over(&mut self, node: &Uuid) -> Result<(), Declined> {
        let keys = self.known()?;
        if keys.node.ok_or(Declined::NotNow)? != *node {
            return Err(Declined::OtherNode);
        }
        if self.stored.as_deref().is_some_and(|stored| stored.founding) {
            return Err(Declined::FoundingNode);
        }
        self.give_up();
        self.woken();
        // That a person wants it is stored first. If the identity then goes
        // on, the next certificate takes it out again.
        let was = self.stored.as_deref().cloned();
        if let Some(mut stored) = was.clone().filter(|s| !s.is_waiting()) {
            stored.ended = Some(*node);
            self.save(stored).map_err(|_| Declined::NotNow)?;
        }
        let declined = match self.w.renounce(node) {
            Ok(()) => return Ok(()),
            Err(KeyError::OtherNode) => Declined::OtherNode,
            Err(KeyError::HasRealmKey) => Declined::FoundingNode,
            Err(KeyError::UnreadableKey) => Declined::UnreadableKey,
            // It may have been done.
            Err(_) => return Err(Declined::NotNow),
        };
        if let Some(was) = was {
            let _ = self.save(was);
        }
        Err(declined)
    }

    // ---- What it does ------------------------------------------------------

    /// Does one thing, if there is something to do, and says when to call
    /// again. It makes a few calls at most to what is outside, and one alone
    /// that can take long.
    pub fn work(&mut self, now: Time) -> Time {
        if now < self.rest {
            return self.rest;
        }
        self.is_firm = false;
        let wait = match self.step(now) {
            Ok(wait) => wait,
            Err(trouble) => {
                self.is_firm = matches!(trouble, Trouble::Keys | Trouble::Storage);
                self.failed(trouble, now)
            }
        };
        self.rest = now.after(wait);
        self.tell();
        self.rest
    }

    /// Says that something changed, if it did.
    fn tell(&mut self) {
        let date = self.date();
        let now = (self.status_at(date), self.in_use().map(|kept| kept.key));
        if self.told.as_ref() == Some(&now) {
            return;
        }
        let was = self.told.as_ref().and_then(|(status, _)| status.problem);
        if let Some(problem) = now.0.problem.filter(|_| now.0.problem != was) {
            self.w.note(Note::Trouble(problem));
        }
        self.told = Some(now);
        self.w.changed();
    }

    /// Ends a try, and what it has open.
    fn give_up(&mut self) {
        if self.trying.take().is_some() {
            self.w.hang_up();
        }
    }

    fn failed(&mut self, trouble: Trouble, now: Time) -> u64 {
        let problem = match trouble {
            Trouble::Pending => {
                let until = self.trying.as_ref().map_or(now, |t| t.until);
                if now < until {
                    return until.since(now);
                }
                self.try_failed(Problem::NoAnswer, now);
                return 0;
            }
            Trouble::Try(problem) => {
                self.try_failed(problem, now);
                return 0;
            }
            // A node that shows no certificate has none that could be refused.
            Trouble::Certificate if self.trying.as_ref().is_none_or(|t| t.way == Way::Enroll) => {
                self.try_failed(Problem::OtherRealm, now);
                return 0;
            }
            Trouble::Certificate => {
                self.give_up();
                self.refusals = self.refusals.saturating_add(1);
                self.tries = 0;
                let wait = match self.refusals {
                    0..REFUSALS => SECOND << self.refusals.saturating_sub(1),
                    _ => 0,
                };
                self.ask_at = now.after(wait);
                return 0;
            }
            Trouble::NoDate => {
                self.give_up();
                self.problem = Some(Problem::NoDate);
                return 0;
            }
            Trouble::Keys => Problem::Keys,
            Trouble::Storage => Problem::Storage,
        };
        // Whatever was asked for may have been done.
        self.give_up();
        self.look = true;
        self.lost = self.lost.saturating_add(1);
        if self.lost < LOST {
            return SECOND;
        }
        self.problem = Some(problem);
        MINUTE
    }

    /// A try to get a certificate failed. The next one comes later each time,
    /// and there is always a next one.
    fn try_failed(&mut self, problem: Problem, now: Time) {
        let way = self.trying.as_ref().map(|t| t.way);
        self.give_up();
        self.problem = Some(problem);
        let (first, most) = match way {
            Some(Way::Renew) => (MINUTE, HOUR),
            _ => (30 * SECOND, 5 * MINUTE),
        };
        let wait = first.saturating_mul(1 << self.tries.min(16)).min(most);
        self.tries = self.tries.saturating_add(1);
        self.ask_at = now.after(wait);
    }

    fn step(&mut self, now: Time) -> Result<u64, Trouble> {
        if self.damaged {
            return Ok(IDLE);
        }
        if self.read {
            self.load(now)?;
            return Ok(0);
        }
        if self.look || self.keys.is_none() {
            let keys = self.w.keys()?;
            let is_ready = keys.node.is_some() && keys.operational.is_some();
            let stopped = keys.stopped;
            self.look = false;
            self.keys = Some(keys);
            if stopped {
                self.give_up();
                self.problem = Some(Problem::Keys);
            }
            if stopped || !is_ready {
                self.look = true;
                return Ok(if stopped { IDLE } else { START });
            }
        }
        if self.trying.is_some() {
            self.go_on(now)?;
            return Ok(0);
        }
        let date = self.date();
        let plan = self.plan(now, date);
        match plan {
            Plan::Wait(until) => {
                self.lost = 0;
                self.look = true;
                return Ok(until.since(now).min(IDLE));
            }
            Plan::LookForRealm => return self.look_for_realm(),
            Plan::TiedElsewhere => {
                self.problem = Some(Problem::TiedElsewhere);
                self.look = true;
                return Ok(IDLE);
            }
            Plan::NewIdentity => self.new_identity()?,
            Plan::Promote => {
                let mut stored = self.record()?;
                stored.current = stored.next.take();
                self.save(stored)?;
                // It was the former certificate that others refused.
                self.refusals = 0;
                self.w.note(Note::Switched);
            }
            Plan::DropNext => {
                let mut stored = self.record()?;
                let dropped = stored.next.take();
                // A key that has a certificate already gets no other one.
                let has = self.keys.as_ref().and_then(|keys| keys.next);
                if let Some(dropped) = dropped.filter(|kept| Some(kept.key) == has) {
                    self.look = true;
                    self.destroy(&dropped.key)?;
                }
                self.save(stored)?;
            }
            Plan::Switch(key) => {
                self.look = true;
                self.w.switch_key(&key).or_else(|e| match e {
                    // The row is of no use. The look shows it as gone.
                    KeyError::Damaged | KeyError::NoSuchKey => Ok(()),
                    e => Err(e),
                })?;
                self.switch_at = None;
            }
            Plan::TakeEmergency => self.take_emergency()?,
            Plan::Destroy(key) => {
                self.look = true;
                self.destroy(&key)?;
            }
            Plan::Ask(which, way) => self.begin(which, way, now),
        }
        Ok(0)
    }

    /// What is to be done, by what is stored, by what the key service has and
    /// by the date.
    fn plan(&self, now: Time, date: Option<UnixTime>) -> Plan {
        let (Some(stored), Some(keys)) = (self.stored.as_deref(), self.keys.as_ref()) else {
            return Plan::LookForRealm;
        };
        if keys.node != Some(stored.node) {
            return Plan::NewIdentity;
        }
        if stored.is_waiting() {
            return Plan::Wait(now.after(IDLE));
        }
        if keys.realm.as_ref().is_some_and(|r| *r != stored.domain) {
            return Plan::TiedElsewhere;
        }
        let member = self.is_member(date);
        if let Some(next) = &stored.next {
            let holds = date.is_none_or(|now| kept_holds(next, now));
            if keys.operational == Some(next.key) {
                return Plan::Promote;
            }
            if keys.next != Some(next.key) || !holds {
                return Plan::DropNext;
            }
            // An old key that is of no use needn't go on.
            let at = self.switch_at.unwrap_or(now);
            if !member || at <= now {
                return Plan::Switch(next.key);
            }
        }
        if let Some(realm) = &stored.realm
            && let Some(key) = &realm.emergency
            && !self.bad_emergency
            && keys.realm.is_some()
            && keys.emergency != Some(sha3_256(key))
        {
            return Plan::TakeEmergency;
        }
        let has_own = self.in_use().is_some_and(|k| k.ca_certificate.is_some());
        if member
            && has_own
            && let Some(former) = keys.former.first()
        {
            return Plan::Destroy(*former);
        }
        if stored.next.is_some() {
            return Plan::Wait(self.switch_at.unwrap_or(now));
        }

        // After a repair of the realm nothing of the old CA counts.
        let known = stored.knows_the_tree();
        let way = if member && known {
            let due = |kept: &Kept| date.is_some_and(|now| kept.renew_at <= now.seconds());
            if !self.in_use().is_some_and(due) {
                return Plan::Wait(now.after(IDLE));
            }
            Way::Renew
        } else {
            Way::Enroll
        };
        if now < self.ask_at {
            return Plan::Wait(self.ask_at);
        }
        // Whoever answers was looked at once, and can't be checked further.
        if date.is_none() && self.problem == Some(Problem::NoDate) {
            return Plan::Wait(now.after(IDLE));
        }
        // A key that has a certificate, or had one, gets no other.
        let which = if self.in_use().is_some() || keys.next.is_some() {
            Which::Next
        } else {
            Which::Operational
        };
        Plan::Ask(which, way)
    }

    /// Ends a key, or finds that it is gone.
    fn destroy(&mut self, key: &ObjectId) -> Result<(), KeyError> {
        self.w.destroy(key).or_else(|e| match e {
            KeyError::NoSuchKey => Ok(()),
            e => Err(e),
        })
    }

    // ---- The disk ------------------------------------------------------------

    fn load(&mut self, now: Time) -> Result<(), Trouble> {
        let octets = self.w.load().map_err(|_| Trouble::Storage)?;
        self.read = false;
        let Some(octets) = octets else {
            self.stored = None;
            return Ok(());
        };
        match Stored::decode(&octets) {
            Some(stored) => {
                // The wait for a next key begins again.
                self.switch_at = Some(end_of_old_key(&stored, now));
                self.stored = Some(Box::new(stored));
            }
            None => {
                self.stored = None;
                self.damaged = true;
                self.problem = Some(Problem::Damaged);
            }
        }
        Ok(())
    }

    fn record(&self) -> Result<Stored, Trouble> {
        self.stored.as_deref().cloned().ok_or(Trouble::Storage)
    }

    /// Stores a new record. If nobody knows whether it was stored, the next
    /// step reads it.
    fn save(&mut self, stored: Stored) -> Result<(), Trouble> {
        let octets = stored.encode().ok_or(Trouble::Storage)?;
        if self.w.save(&octets).is_err() {
            self.read = true;
            return Err(Trouble::Storage);
        }
        self.stored = Some(Box::new(stored));
        Ok(())
    }

    /// The first record of a founding node.
    fn look_for_realm(&mut self) -> Result<u64, Trouble> {
        let found = self.w.founding().map_err(|_| Trouble::Storage)?;
        self.look = true;
        let Some(found) = found else {
            self.problem = None;
            return Ok(IDLE);
        };
        let Some(stored) = self.founded(found)? else {
            // The ceremony left something that doesn't fit this node.
            self.problem = Some(Problem::BadAnswer);
            return Ok(IDLE);
        };
        self.save(stored)?;
        self.problem = None;
        Ok(0)
    }

    fn founded(&mut self, found: Founding) -> Result<Option<Stored>, Trouble> {
        let keys = self.keys.as_ref().ok_or(Trouble::Keys)?;
        let node = keys.node.ok_or(Trouble::Keys)?;
        let key = keys.operational.ok_or(Trouble::Keys)?;
        let genesis_key = self.w.public_key(None)?;
        let own_hash = sha3_256(&self.w.public_key(Some(&key))?);
        let Some((anchor, said)) = first_certificate(&found, &genesis_key) else {
            return Ok(None);
        };
        if said.node() != node {
            return Ok(None);
        }
        let key_hash = sha3_256(&said.key().to_bytes());
        // If the node has another key by now, that one has no certificate, and
        // the node asks for one.
        let kept = Kept::new(key, key_hash, found.certificate, None);
        Ok(Some(Stored {
            node,
            founding: true,
            domain: found.domain,
            fingerprint: *Fingerprint::of(&anchor).as_octets(),
            key_number: found.key_number.max(1),
            addresses: Vec::new(),
            realm: Some(Realm {
                id: found.realm,
                root_certificate: found.root_certificate,
                key_number: found.key_number.max(1),
                crl_number: 0,
                tree_certificate: None,
                root: None,
                forked: false,
                staleness_s: STALENESS,
                emergency: None,
                registry: None,
            }),
            current: kept.filter(|_| key_hash == own_hash),
            next: None,
            ended: None,
        }))
    }

    /// The node has another identity than when the record was written. What it
    /// knows of the realm stays, and it joins again, unless a person ended the
    /// old one: then it waits for their word.
    fn new_identity(&mut self) -> Result<(), Trouble> {
        let node = self.keys.as_ref().and_then(|keys| keys.node);
        let node = node.ok_or(Trouble::Keys)?;
        let mut stored = self.record()?;
        stored.node = node;
        // Nobody founds a realm twice.
        stored.founding = false;
        (stored.current, stored.next) = (None, None);
        self.save(stored)?;
        self.w.note(Note::NewIdentity(node));
        Ok(())
    }

    fn take_emergency(&mut self) -> Result<(), Trouble> {
        let stored = self.stored.as_deref().ok_or(Trouble::Storage)?;
        let realm = stored.realm.as_ref();
        let key = realm.and_then(|realm| realm.emergency.as_deref());
        self.look = true;
        match self
            .w
            .take_emergency(&stored.domain, key.ok_or(Trouble::Storage)?)
        {
            // It is the realm's own mistake, and asking again doesn't help.
            Err(KeyError::Bad) => self.bad_emergency = true,
            other => other?,
        }
        Ok(())
    }

    // ---- A try -----------------------------------------------------------------

    fn begin(&mut self, which: Which, way: Way, now: Time) {
        if way == Way::Enroll
            && let Some(node) = self.keys.as_ref().and_then(|keys| keys.node)
            && self.said.is_none_or(|said| now.since(said) >= HOUR)
        {
            self.said = Some(now);
            self.w.note(Note::Asks(node));
        }
        let key = match which {
            Which::Operational => self.keys.as_ref().and_then(|keys| keys.operational),
            // The key service says so if there is one already.
            Which::Next => None,
        };
        self.trying = Some(Box::new(Try {
            which,
            way,
            until: now.after(FAR_LIMIT),
            server: None,
            key,
            request: None,
        }));
    }

    /// The next thing of a try.
    fn go_on(&mut self, now: Time) -> Result<(), Trouble> {
        // It is put back whatever happens, so that its connection is closed.
        let mut trying = self.trying.take().ok_or(Trouble::Keys)?;
        let done = self.advance(&mut trying, now);
        self.trying = Some(trying);
        if let Some(stored) = done? {
            let way = self.trying.as_ref().map_or(Way::Renew, |t| t.way);
            self.finish(stored, way, now)?;
        }
        Ok(())
    }

    /// Does one thing, and gives the new record once there is a certificate.
    fn advance(&mut self, t: &mut Try, now: Time) -> Result<Option<Stored>, Trouble> {
        let stored = self.stored.as_deref().ok_or(Trouble::Storage)?;
        let ca = Ca {
            node: stored.realm.as_ref().and_then(|r| r.registry.as_ref()),
            addresses: &stored.addresses,
            is_here: stored.founding,
        };
        // First whatever needs no other node.
        let Some(key) = t.key else {
            self.look = true;
            t.key = Some(self.w.make_next()?);
            return Ok(None);
        };
        // **Then who the server is.** Only after that is the identity tied to
        // the realm.
        if t.way == Way::Enroll && !stored.founding && t.server.is_none() {
            let chain = self.w.chain(&ca).map_err(far)?;
            if !answer::is_root(&chain.root, &stored.domain, &stored.fingerprint) {
                return Err(Trouble::Try(Problem::OtherRealm));
            }
            let date = self.w.date().and_then(|date| UnixTime::new(date).ok());
            let date = date.ok_or(Trouble::NoDate)?;
            let server = answer::check_server(&chain, &stored.domain, &stored.fingerprint, date);
            t.server = Some(server.map_err(bad)?);
            t.until = now.after(FAR_LIMIT);
            return Ok(None);
        }
        let own = self.keys.as_ref().and_then(|keys| keys.node);
        let own = own.ok_or(Trouble::Keys)?;
        if t.request.is_none() {
            // The CA is on the node that showed its certificates, or that gave
            // the last one. A founding node asks itself.
            let known = stored.realm.as_ref().and_then(|r| r.registry.as_ref());
            let ca = match t.server.as_ref().map(|server| &server.node).or(known) {
                Some(ca) if !stored.founding => ca.authority(),
                _ => own,
            };
            let date = self.w.date().ok_or(Trouble::NoDate)?;
            if !self
                .made
                .as_deref()
                .is_some_and(|m| m.is_for(&key, stored, date))
            {
                self.made = None;
            }
            let made = self.made.get_or_insert_with(|| {
                Box::new(Made {
                    key,
                    node: stored.node,
                    domain: stored.domain.clone(),
                    ca,
                    at: date,
                    genesis_certificate: None,
                    genesis_key: None,
                    key_hash: None,
                    signed: None,
                    earlier: None,
                })
            });
            if made.ca != ca {
                (made.ca, made.signed) = (ca, None);
            }
            let Some(genesis_certificate) = &made.genesis_certificate else {
                self.look = true;
                let vouched = self.w.certify(&stored.domain, date, t.which)?;
                made.genesis_certificate = Some(vouched);
                return Ok(None);
            };
            let Some(genesis_key) = &made.genesis_key else {
                made.genesis_key = Some(self.w.public_key(None)?);
                return Ok(None);
            };
            if made.key_hash.is_none() {
                made.key_hash = Some(sha3_256(&self.w.public_key(Some(&key))?));
                return Ok(None);
            }
            let Some(signed) = &made.signed else {
                made.signed = Some(self.w.request(t.which, &ca)?);
                return Ok(None);
            };
            let Some(earlier) = &made.earlier else {
                made.earlier = Some(match self.w.succession() {
                    Ok(said) => Some(said),
                    Err(KeyError::NoSuchKey) => None,
                    Err(e) => return Err(e.into()),
                });
                return Ok(None);
            };
            let keys = self.keys.as_ref().ok_or(Trouble::Keys)?;
            let mut addresses = self.w.addresses();
            addresses.retain(Address::is_good);
            addresses.truncate(MAX_ADDRESSES);
            let request = Request {
                genesis_key,
                genesis_certificate,
                signing_request: &signed.request,
                asking: &signed.asking,
                boots: keys.boots,
                counted: keys.counted,
                addresses: &addresses,
                earlier: earlier.as_ref(),
            };
            t.request = Some(request.encode().ok_or(Trouble::Keys)?);
            t.until = now.after(FAR_LIMIT);
        }
        let key_hash = self.made.as_ref().and_then(|made| made.key_hash);
        let key_hash = key_hash.ok_or(Trouble::Keys)?;
        let request = t.request.as_deref().ok_or(Trouble::Keys)?;
        let octets = match t.way {
            Way::Enroll => self.w.enroll(&ca, request),
            Way::Renew => self.w.renew(&ca, request),
        };
        let octets = match octets {
            Err(FarError::Ca(Refusal::UsedKey)) => {
                return Err(self.end_key(&key, Problem::Ca(Refusal::UsedKey)));
            }
            other => other.map_err(far)?,
        };

        let node = node_object(stored.node).ok_or(Trouble::Keys)?;
        let date = self.w.date().and_then(|date| UnixTime::new(date).ok());
        let asked = Asked {
            node: &node,
            key_hash: &key_hash,
            server: t.server.as_ref(),
        };
        let date = date.ok_or(Trouble::NoDate)?;
        let checked = match answer::check(&octets, stored, &asked, self.number, date) {
            Ok(checked) => checked,
            // The key got its certificate in an earlier try whose answer was
            // lost, long ago.
            Err(Bad::Ended) => return Err(self.end_key(&key, Problem::WrongDate)),
            Err(e) => return Err(bad(e)),
        };
        let kept = Kept::new(
            key,
            key_hash,
            checked.certificate,
            Some(checked.ca_certificate),
        );
        let kept = kept.ok_or(Trouble::Try(Problem::BadAnswer))?;
        let mut new = stored.clone();
        let number = checked.realm.key_number;
        if number > new.key_number {
            self.w.note(Note::KeyNumber(number));
        }
        new.key_number = number;
        new.realm = Some(checked.realm);
        new.ended = None;
        match t.which {
            Which::Operational => (new.current, new.next) = (Some(kept), None),
            Which::Next => new.next = Some(kept),
        }
        Ok(Some(new))
    }

    /// Ends a key for which the CA gives no certificate, so that the next try
    /// has another.
    fn end_key(&mut self, key: &ObjectId, problem: Problem) -> Trouble {
        (self.look, self.made) = (true, None);
        // If this isn't answered, the CA says the same again.
        if self.w.destroy(key).is_ok() {
            self.w.note(Note::KeyEnded);
        }
        Trouble::Try(problem)
    }

    /// Stores what a try brought.
    fn finish(&mut self, stored: Stored, way: Way, now: Time) -> Result<(), Trouble> {
        self.give_up();
        self.made = None;
        // An old key goes on only with a certificate that is in force. **That
        // the node was refused doesn't show that it isn't:** anybody on the way
        // can forge a refusal, and other nodes may not know the new certificate
        // yet. If the founding node refuses the old one again, the change comes
        // at once ([`Self::plan`]).
        let date = self.date();
        let goes_on = |kept: &Kept| date.is_none_or(|now| kept.dates().contains(now));
        let switch_at = match self.in_use().is_some_and(goes_on) {
            true => end_of_old_key(&stored, now),
            false => now,
        };
        self.save(stored)?;
        self.switch_at = Some(switch_at);
        self.lost = 0;
        self.look = true;
        self.problem = None;
        self.said = None;
        (self.tries, self.refusals) = (0, 0);
        self.bad_emergency = false;
        self.w.note(Note::Certified(way));
        Ok(())
    }
}

/// Until when an old key goes on after the next one's certificate came: until
/// no node may decide any more from a tree without it.
fn end_of_old_key(stored: &Stored, now: Time) -> Time {
    let staleness = stored.realm.as_ref().map_or(STALENESS, |r| r.staleness_s);
    now.after(u64::from(staleness) * SECOND)
}

/// The realm's root, and what a founding node's genesis key said of its first
/// operational key. Whether that is still in force isn't asked here.
fn first_certificate(
    found: &Founding,
    genesis_key: &[u8],
) -> Option<(TrustAnchor, GenesisStatement)> {
    let root = Certificate::decode(&found.root_certificate).ok()?;
    let anchor = TrustAnchor::from_root(&root, &found.domain).ok()?;
    let genesis_key = CompositeVerifyingKey::from_bytes(genesis_key).ok()?;
    let certificate = Certificate::decode(&found.certificate).ok()?;
    let first = certificate.validity().not_before();
    let said = verify_genesis(&certificate, &genesis_key, &found.domain, first).ok()?;
    Some((anchor, said))
}

fn kept_holds(kept: &Kept, now: UnixTime) -> bool {
    kept.dates().contains(now)
}

/// Whether a person gave addresses that nodes can have.
fn good(addresses: &[Address]) -> Result<(), Declined> {
    let good =
        (1..=MAX_ADDRESSES).contains(&addresses.len()) && addresses.iter().all(Address::is_good);
    good.then_some(()).ok_or(Declined::BadAddress)
}

fn far(e: FarError) -> Trouble {
    match e {
        FarError::Pending => Trouble::Pending,
        FarError::NoAnswer => Trouble::Try(Problem::NoAnswer),
        FarError::Certificate => Trouble::Certificate,
        FarError::Ca(refusal) => Trouble::Try(Problem::Ca(refusal)),
    }
}

fn bad(e: Bad) -> Trouble {
    Trouble::Try(match e {
        Bad::OtherRealm => Problem::OtherRealm,
        Bad::OldKeyNumber => Problem::OldKeyNumber,
        Bad::Ended | Bad::Dates => Problem::WrongDate,
        Bad::Wrong => Problem::BadAnswer,
    })
}
