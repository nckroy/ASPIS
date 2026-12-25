// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm's certificate authority (CA) for calls between nodes
//! (`aspis.ca/1`; ADR 0095, rule 3).
//!
//! **The checks, in this order:**
//!
//! 1. that there is a date, and the request's length;
//! 2. the genesis key's certificate, and
//! 3. the new key's own signatures ([`crate::request`]), and that no other
//!    node had that key;
//! 4. how the node stands in the tree;
//! 5. that the founding node has a certificate of this CA, unless it is the
//!    one that asks;
//! 6. the node's keys until now ([`crate::history`]);
//! 7. **the policy decision point (PDP), last before anything is signed.**
//!
//! **Then it records first and answers second:** the row, the set for the
//! tree, the signature under the tree's new root, the answer. One request is
//! under way at a time, and each call of [`Registry::work`] does one thing of
//! it. If anything changed in between, the checks from 4 on are made again.

use alloc::{boxed::Box, collections::BTreeMap, vec, vec::Vec};

use aspis_crypto::{
    composite::{CompositeSignature, SIGNATURE_LEN},
    hash::sha3_256,
};
use aspis_interfaces::aspis::{
    ca::v1::{MINOR, consts, types},
    tree::v1::types::FileKind,
};
use aspis_object_id::{Uuid, authority, well_known::node_object};
use aspis_policy::principals::ENROLL;
use aspis_tree::{Path, key::Key, root::SignedRoot};
use aspis_tree_replica::{Time, source::SECOND};
use aspis_x509::{
    Certificate, Serial, UnixTime, Validity, WriteError,
    issue::NodeSpec,
    path::{Purpose, validate},
    time::life,
};
use idl_rt::{
    view::{Array, Bytes, Seq, Unknown},
    wire::{EncodeCx, Writer},
};

use crate::{
    history::{Asked, History, KeyHash, Suspension, Verdict},
    look::{self, At, Listed, Standing},
    outside::{NoAnswer, Note, Outside, Question, Trouble, file},
    request::{self, Proven},
    rows::{Former, Pending, Row},
    service::{LOOKS, NotSent, Registry, SET_LIMIT, SIGNED_LIMIT, Settled, TRIES, has_ended},
};

/// The action of `renew`, as the PDP has it. That of `enroll` is
/// [`ENROLL`].
pub const RENEW: &str = "aspis.ca/1/renew";

/// Requests that wait while one is under way, at most.
pub const WAITING: usize = 4;
/// How many of these may come from nodes that showed no certificate. So known
/// nodes get their places whatever strangers send.
pub const STRANGERS: usize = 1;
/// From the request to the answer, at most.
pub const ANSWER_LIMIT: u64 = 60 * SECOND;
/// Between two certificates of one node, at least. **This and [`LISTED`] hold
/// up no request that doesn't prove the newest key:** that one may be the only
/// sign that somebody has a copy of the node's disk, and the sixth of them in
/// 14 days stops the node anyway.
pub const EVERY: u64 = 30 * SECOND;
/// The PDP's time.
pub const POLICY_LIMIT: u64 = 5 * SECOND;
/// The key service's.
pub const SIGN_LIMIT: u64 = 10 * SECOND;
/// Certificates of one node that haven't ended, at most. One that asks for more
/// waits until the first of them has. So no node fills the audit log, which
/// keeps each of them for a year. The tree lists one for some days after its
/// end, and then it doesn't count.
pub const LISTED: usize = 8;

/// The longest answer (`aspis.ca/1`).
pub const MAX_ANSWER: usize = 192 << 10;

/// What the CA says instead of a certificate: the errors of `aspis.ca/1`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// The proofs don't hold, or an administrator chose another key.
    Refused,
    /// Nobody has approved the node, or policy gives it no certificate.
    NotApproved,
    /// Its approval has ended.
    ApprovalEnded,
    /// It was removed, for good.
    Removed,
    /// It is stopped until an administrator decides.
    Suspended,
    /// Not at the moment.
    NotNow,
    /// The new key was used before.
    UsedKey,
}

/// The two ways to ask.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Way {
    /// `enroll`.
    Enroll,
    /// `renew`.
    Renew,
}

/// Where a request comes from, as the network server says it. **What the
/// request itself says of it isn't asked.**
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum From {
    /// A program on this node, so this node.
    Here,
    /// The node at the other end of an ordinary connection.
    Node(Uuid),
    /// Somebody on a connection where only this node showed a certificate.
    Stranger,
}

/// Which request an answer is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ticket(pub u64);

/// An answer that is ready.
pub(crate) type Answered = (Ticket, Result<Vec<u8>, Refusal>);

/// A request.
#[derive(Debug)]
pub(crate) struct Job {
    ticket: Ticket,
    way: Way,
    from: From,
    /// When its answer is of no more use.
    until: Time,
    /// How often the checks from 4 on were made.
    looks: usize,
    stage: Stage,
}

/// How far it has come.
#[derive(Debug)]
enum Stage {
    /// It waits, or nothing was looked at.
    Asked(Vec<u8>),
    /// Its proofs hold.
    Proven(Box<Proven>),
    /// Only the PDP can still say no.
    Judged(Box<Judged>),
    /// It has said yes.
    Allowed(Box<Judged>),
    /// The certificate is in the row. The tree is next.
    Stored(Box<Proven>),
    /// The tree has it.
    Recorded(Uuid),
}

/// A request that passed the checks up to 6.
#[derive(Debug)]
struct Judged {
    proven: Box<Proven>,
    /// The node's row as it was, if it had one.
    was: Option<Row>,
    /// Its keys, once the certificate is signed.
    history: History,
    /// When its last certificate began.
    last: Option<i64>,
    /// The epoch in which the tree was looked at.
    epoch: u64,
}

/// What one step came to.
enum Step {
    Go(Stage),
    End(Result<Vec<u8>, Refusal>),
}

impl core::convert::From<Refusal> for Step {
    fn from(refusal: Refusal) -> Self {
        Self::End(Err(refusal))
    }
}

/// How a node stands with everything that a verdict needs.
struct Known {
    /// What the row says now, or that of a node that has none.
    history: History,
    was: Option<Row>,
    in_force: bool,
    /// It had a certificate before.
    known: bool,
    last: Option<i64>,
    /// How many of its certificates in the tree haven't ended.
    good: usize,
    epoch: u64,
}

impl<O: Outside> Registry<O> {
    /// Takes a request. The answer comes with [`Self::take`], once
    /// [`Self::work`] was called often enough, and within [`ANSWER_LIMIT`].
    pub fn ask(&mut self, way: Way, from: From, octets: Vec<u8>) -> Result<Ticket, Refusal> {
        if octets.len() > request::MAX_REQUEST || (way, from) == (Way::Renew, From::Stranger) {
            return Err(Refusal::Refused);
        }
        let waiting = self.jobs.iter().skip(1);
        let strangers = waiting.filter(|job| job.from == From::Stranger).count();
        let is_full = self.jobs.len() > WAITING
            || (from == From::Stranger && !self.jobs.is_empty() && strangers >= STRANGERS);
        if !self.serves() || is_full {
            return Err(Refusal::NotNow);
        }
        self.tickets = self.tickets.wrapping_add(1);
        let ticket = Ticket(self.tickets);
        let until = self.outside.now().after(ANSWER_LIMIT);
        self.jobs.push_back(Job {
            ticket,
            way,
            from,
            until,
            looks: 0,
            stage: Stage::Asked(octets),
        });
        Ok(ticket)
    }

    /// An answer that is ready.
    pub fn take(&mut self) -> Option<(Ticket, Result<Vec<u8>, Refusal>)> {
        self.done.pop_front()
    }

    /// Whoever asked is gone. A certificate that is signed already goes into
    /// the tree all the same.
    pub fn give_up(&mut self, ticket: Ticket) {
        self.jobs.retain(|job| job.ticket != ticket);
        self.done.retain(|(of, _)| *of != ticket);
    }

    /// Does the next thing of the request that is under way. False if there is
    /// none.
    pub(crate) fn go_on(&mut self, now: Time) -> bool {
        let Some(mut job) = self.jobs.pop_front() else {
            return false;
        };
        let stage = core::mem::replace(&mut job.stage, Stage::Asked(Vec::new()));
        let step = if now >= job.until {
            Refusal::NotNow.into()
        } else {
            self.step(&mut job, stage)
        };
        match step {
            Step::Go(stage) => {
                job.stage = stage;
                self.jobs.push_front(job);
            }
            Step::End(answer) => self.done.push_back((job.ticket, answer)),
        }
        true
    }

    fn step(&mut self, job: &mut Job, stage: Stage) -> Step {
        match stage {
            Stage::Asked(octets) => self.prove(job, &octets),
            Stage::Proven(proven) => {
                job.looks += 1;
                if job.looks > LOOKS {
                    return Refusal::NotNow.into();
                }
                self.judge(job, proven)
            }
            Stage::Judged(judged) => self.ask_policy(job, judged),
            Stage::Allowed(judged) => self.issue(job, *judged),
            Stage::Stored(proven) => self.record(job, proven),
            Stage::Recorded(node) => match self.answer(&node, job.until) {
                Ok(octets) => Step::End(Ok(octets)),
                Err(refusal) => refusal.into(),
            },
        }
    }

    /// Checks 1 to 3, as far as the request shows them itself.
    fn prove(&mut self, job: &Job, octets: &[u8]) -> Step {
        let date = self
            .outside
            .date()
            .and_then(|date| UnixTime::new(date).ok());
        let own = self.realm.node;
        let proven = match request::read(octets, &self.realm.domain, own, date) {
            Ok(proven) => proven,
            Err(request::Refusal::NoDate) => return Refusal::NotNow.into(),
            Err(_) => return Refusal::Refused.into(),
        };
        let is_theirs = match job.from {
            From::Here => proven.node == own,
            From::Node(node) => proven.node == node,
            From::Stranger => true,
        };
        if !is_theirs {
            return Refusal::Refused.into();
        }
        // The realm's CA may have another certificate since the last request.
        if !self.read_papers(job.until) {
            return Refusal::NotNow.into();
        }
        Step::Go(Stage::Proven(Box::new(proven)))
    }

    /// The rest of check 3, and those from 4 to 6.
    fn judge(&mut self, job: &Job, proven: Box<Proven>) -> Step {
        let node = proven.node;
        let new = sha3_256(&proven.key.to_bytes());
        if self.rows.is_anothers(&node, &new) {
            return Refusal::UsedKey.into();
        }
        // What was decided of this node before comes first.
        let pending = self.rows.find(&node).and_then(|(_, row)| row.pending);
        if pending.is_some()
            && let Err(e) = self.settle(&node, job.until)
        {
            self.trouble(e);
            return match pending {
                Some(Pending::SUSPENSION) => Refusal::Suspended.into(),
                _ => Refusal::NotNow.into(),
            };
        }
        let date = self
            .outside
            .date()
            .and_then(|date| UnixTime::new(date).ok());
        let Some(now) = date else {
            return Refusal::NotNow.into();
        };
        if !self.catch_up(job.until) {
            return Refusal::NotNow.into();
        }
        let known = match self.known(&proven, &new, now) {
            Ok(Ok(known)) => known,
            Ok(Err(refusal)) => return refusal.into(),
            Err(e) => {
                self.trouble(e);
                return Refusal::NotNow.into();
            }
        };
        let asked = Asked::new(&proven, now, known.in_force, known.known);
        let (history, verdict) = known.history.ask(&asked);
        let clock = self.outside.now();
        let has_new = is_early(&mut self.certified, &node, clock);
        // A machine that is refused can't keep the right one from its
        // certificate, nor from being heard.
        let is_news = known.was.is_none() || known.history.is_news(&asked, verdict);
        match verdict {
            Verdict::Same => {
                if is_news {
                    self.remember(&node, known.was, history, None);
                }
                Step::Go(Stage::Recorded(node))
            }
            Verdict::UsedKey => Refusal::UsedKey.into(),
            Verdict::Issue { aside: None } if has_new || known.good >= LISTED => {
                Refusal::NotNow.into()
            }
            Verdict::Issue { .. } => Step::Go(Stage::Judged(Box::new(Judged {
                proven,
                was: known.was,
                history,
                last: known.last,
                epoch: known.epoch,
            }))),
            Verdict::Refused | Verdict::Suspended => {
                if is_news {
                    if verdict == Verdict::Refused {
                        self.outside.note(Note::Odd(node, history.warning));
                    }
                    self.remember(&node, known.was, history, None);
                }
                match verdict {
                    Verdict::Refused => Refusal::Refused.into(),
                    _ => Refusal::Suspended.into(),
                }
            }
            Verdict::Suspend(why) => {
                self.outside.note(Note::Suspended(node, why));
                // From here on the row refuses, whatever becomes of the tree.
                if !self.remember(&node, known.was, history, Some(Pending::SUSPENSION)) {
                    return Refusal::NotNow.into();
                }
                if let Err(e) = self.settle(&node, job.until) {
                    self.trouble(e);
                }
                Refusal::Suspended.into()
            }
        }
    }

    /// Stores what the registry remembers of a node that gets nothing new.
    fn remember(
        &mut self,
        node: &Uuid,
        was: Option<Row>,
        history: History,
        pending: Option<Pending>,
    ) -> bool {
        let slot = self.rows.find(node).map(|(n, _)| n);
        let Some(n) = slot.or_else(|| self.free_slot()) else {
            return false;
        };
        let mut row = was.unwrap_or_else(|| Row::new(*node));
        row.history = history;
        row.pending = pending.or(row.pending);
        self.save(n, row).is_ok()
    }

    /// Checks 4 and 5, and what check 6 needs.
    fn known(
        &self,
        proven: &Proven,
        new: &KeyHash,
        now: UnixTime,
    ) -> Result<Result<Known, Refusal>, NotSent> {
        let tree = self.tree()?;
        let papers = self.papers.as_ref().ok_or(NotSent::NotNow)?;
        let (node, date) = (proven.node, Some(now.seconds()));
        let id = node_object(node).ok_or(NotSent::Damaged)?;
        let all = look::certificates(tree.records, &papers.id)?;
        // A key that the tree knows as another's, also after this registry
        // lost its store, and one that is a node's genesis key.
        let is_anothers = |listed: &Listed| listed.key == *new && listed.principal != id.octets();
        let as_genesis = node_object(authority::node(&proven.key.to_bytes()));
        let as_genesis = match as_genesis {
            Some(id) => look::principal(tree.records, &id)?,
            None => At::Absent,
        };
        if all.iter().any(is_anothers) || !matches!(as_genesis, At::Absent) {
            return Ok(Err(Refusal::UsedKey));
        }
        let standing = match look::principal(tree.records, &id)? {
            At::Removed => return Ok(Err(Refusal::Removed)),
            At::Principal(record, _) => look::standing(&record),
            At::Absent | At::Other => None,
        };
        let standing = match standing {
            None => return Ok(Err(Refusal::NotApproved)),
            Some(Standing::Admitted(Some(end))) if has_ended(end, date) => {
                return Ok(Err(Refusal::ApprovalEnded));
            }
            Some(standing) => standing,
        };
        let is_founding = node == self.realm.node;
        let own = node_object(self.realm.node).ok_or(NotSent::Damaged)?;
        let is_good = |listed: &Listed| listed.not_after >= now.seconds();
        let founder = |listed: &&Listed| listed.principal == own.octets() && is_good(listed);
        if !is_founding && !all.iter().any(|listed| founder(&listed)) {
            return Ok(Err(Refusal::NotNow));
        }

        let mut listed = all;
        listed.retain(|listed| listed.principal == id.octets());
        let good = listed.iter().filter(|listed| is_good(listed)).count();
        if is_founding {
            // The ceremony's, which the node's genesis key signed.
            listed.extend(look::certificates(tree.records, &id)?);
        }
        let last = listed.iter().map(|listed| listed.not_before).max();
        let was = self.rows.find(&node).map(|(_, row)| row.clone());
        let mut history = match (&was, standing) {
            // Whatever it had before it was approved doesn't count.
            (_, Standing::Admitted(_)) => History::default(),
            (Some(row), _) => row.history.clone(),
            // The founding node's first request, or the store was lost. **The
            // tree still knows the newest key.** So a machine that an
            // administrator had shut out can't come back as if nobody knew it.
            (None, _) => {
                let newest = listed.iter().max_by_key(|listed| listed.not_before);
                newest.map_or_else(History::default, |newest| {
                    let since = UnixTime::new(newest.not_before).unwrap_or(now);
                    History::begun(newest.key, since)
                })
            }
        };
        // **The tree says whether a node is suspended.** The row is what the
        // registry had decided, and its store may be older or empty.
        match standing {
            Standing::Suspended if history.suspended.is_none() => {
                history.suspended = Some(Suspension::TWO_MACHINES);
                history.bound = false;
            }
            Standing::Suspended => {}
            _ => history.suspended = None,
        }
        let newest = history.newest().map(|newest| newest.key);
        let is_newest = |listed: &Listed| Some(listed.key) == newest && is_good(listed);
        let in_force = if newest == Some(*new) {
            // It gets this very one again, so the registry must have it.
            let has = was.as_ref().and_then(|row| row.certificate.as_deref());
            let has = has.and_then(|der| Certificate::decode(der).ok());
            let has = has.and_then(|has| look::path_of(&has, &papers.id));
            listed.iter().any(|l| is_newest(l) && Some(l.path) == has)
        } else {
            listed.iter().any(is_newest)
        };
        Ok(Ok(Known {
            history,
            was,
            in_force,
            known: !matches!(standing, Standing::Admitted(_)),
            last,
            good,
            epoch: tree.epoch,
        }))
    }

    /// Check 7.
    fn ask_policy(&mut self, job: &Job, judged: Box<Judged>) -> Step {
        let Some(node) = node_object(judged.proven.node) else {
            return Refusal::Refused.into();
        };
        let question = Question {
            node,
            action: match job.way {
                Way::Enroll => ENROLL,
                Way::Renew => RENEW,
            },
            min_epoch: judged.epoch,
        };
        let until = job.until.min(self.outside.now().after(POLICY_LIMIT));
        for _ in 0..TRIES {
            if self.outside.now() >= until {
                break;
            }
            match self.outside.may(&question, until) {
                Ok(true) => return Step::Go(Stage::Allowed(judged)),
                // It may know more by now than what was looked at here.
                Ok(false) if self.is_newer(judged.epoch) => {
                    return Step::Go(Stage::Proven(judged.proven));
                }
                Ok(false) => {
                    self.outside.note(Note::Denied(judged.proven.node));
                    return Refusal::NotApproved.into();
                }
                Err(NoAnswer) => {}
            }
        }
        self.outside.note(Note::Trouble(Trouble::Policy));
        Refusal::NotNow.into()
    }

    fn is_newer(&self, epoch: u64) -> bool {
        self.tree().is_ok_and(|tree| tree.epoch > epoch)
    }

    /// Signs the certificate, checks it as a peer would, and stores it.
    fn issue(&mut self, job: &Job, judged: Judged) -> Step {
        let node = judged.proven.node;
        // An administrator may have decided something in between.
        if self.rows.find(&node).map(|(_, row)| row) != judged.was.as_ref() {
            return Step::Go(Stage::Proven(judged.proven));
        }
        let signed = match self.certify(&judged, job.until) {
            Ok(signed) => signed,
            Err(Ok(refusal)) => return refusal.into(),
            Err(Err(trouble)) => {
                self.outside.note(Note::Trouble(trouble));
                return Refusal::NotNow.into();
            }
        };
        let (certificate, now) = signed;
        let Judged {
            proven,
            was,
            history,
            ..
        } = judged;
        let slot = self.rows.find(&node).map(|(n, _)| n);
        let Some(n) = slot.or_else(|| self.free_slot()) else {
            self.outside.note(Note::Trouble(Trouble::NoSpace));
            return Refusal::NotNow.into();
        };
        let said = proven.earlier.filter(|earlier| earlier.node != node);
        let former = said.map(|said| Former {
            node: said.node,
            proved: self.had_key(&said.node, &said.key),
            said: now,
        });
        let row = Row {
            node,
            genesis_key: Some(proven.genesis_key.to_bytes().to_vec()),
            genesis_certificate: Some(proven.genesis_certificate.clone()),
            certificate: Some(certificate.as_der().to_vec()),
            pending: Some(Pending::CERTIFICATE),
            chosen_by: None,
            history,
            former: former.or(was.and_then(|was| was.former)),
            addresses: proven.addresses.clone(),
        };
        let clock = self.outside.now();
        self.certified.insert(node, clock);
        if self.save(n, row).is_err() {
            return Refusal::NotNow.into();
        }
        Step::Go(Stage::Stored(proven))
    }

    /// Whether the realm knows the key as that node's: by its row, or by a
    /// certificate that is still in the tree.
    fn had_key(&self, node: &Uuid, key: &KeyHash) -> bool {
        let row = self.rows.find(node);
        if row.is_some_and(|(_, row)| row.history.knows(key)) {
            return true;
        }
        let (Ok(tree), Some(papers), Some(id)) = (self.tree(), &self.papers, node_object(*node))
        else {
            return false;
        };
        let all = look::certificates(tree.records, &papers.id).unwrap_or_default();
        all.iter()
            .any(|l| l.key == *key && l.principal == id.octets())
    }

    /// The certificate, and the date at which it was made.
    fn certify(
        &mut self,
        judged: &Judged,
        until: Time,
    ) -> Result<(Certificate, UnixTime), Result<Refusal, Trouble>> {
        let now = self
            .outside
            .date()
            .and_then(|date| UnixTime::new(date).ok());
        let now = now.ok_or(Ok(Refusal::NotNow))?;
        let mut random = [0; 16];
        let serial = (0..TRIES).find_map(|_| {
            self.outside.random(&mut random).ok()?;
            Serial::from_random(&random).ok()
        });
        let serial = serial.ok_or(Err(Trouble::Entropy))?;
        let papers = self.papers.as_ref().ok_or(Err(Trouble::Papers))?;
        let dates = dates(now, judged.last, papers.ca.validity()).ok_or(Ok(Refusal::NotNow))?;
        let spec = NodeSpec {
            ca: &papers.ca,
            node: judged.proven.node,
            key: &judged.proven.key,
            validity: dates,
        };
        let unsigned = spec.unsigned(serial).map_err(|e| match e {
            // The genesis key, or the CA's own.
            WriteError::KeyReuse => Ok(Refusal::Refused),
            _ => Err(Trouble::Papers),
        })?;
        let digest = unsigned.prehash();
        let until = until.min(self.outside.now().after(SIGN_LIMIT));
        let mut signature = None;
        for _ in 0..TRIES {
            if signature.is_none() && self.outside.now() < until {
                signature = self.outside.sign(&digest, until).ok();
            }
        }
        let signature: Option<[u8; SIGNATURE_LEN]> = signature.and_then(|s| s.try_into().ok());
        let signature = signature.ok_or(Err(Trouble::Keys))?;
        let signature = CompositeSignature::from_bytes(&signature);
        let signature = signature.map_err(|_| Err(Trouble::Keys))?;
        let certificate = unsigned
            .finish(&signature)
            .map_err(|_| Err(Trouble::Keys))?;
        let papers = self.papers.as_ref().ok_or(Err(Trouble::Papers))?;
        let anchor = &self.realm.anchor;
        let realm = &self.realm.domain;
        let purpose = Purpose::RpcNode;
        validate(&certificate, &[&papers.der], anchor, realm, purpose, now)
            .map_err(|_| Err(Trouble::Papers))
            .map(|_needs_the_tree| (certificate, now))
    }

    /// Gets the certificate into the tree.
    fn record(&mut self, job: &Job, proven: Box<Proven>) -> Step {
        let node = proven.node;
        let until = job.until;
        let limit = self.outside.now().after(SET_LIMIT + SIGNED_LIMIT);
        match self.settle(&node, until.min(limit)) {
            Ok(Settled::Recorded(_)) => Step::Go(Stage::Recorded(node)),
            // The node was removed or stopped, or its approval was taken back.
            Ok(Settled::Dropped) => Step::Go(Stage::Proven(proven)),
            Err(e) => {
                self.trouble(e);
                Refusal::NotNow.into()
            }
        }
    }

    // ---- The answer -----------------------------------------------------------

    /// The node's certificate, with all that it needs to check it.
    fn answer(&mut self, node: &Uuid, until: Time) -> Result<Vec<u8>, Refusal> {
        // The tree may go on between two proofs, and then all are read again.
        for _ in 0..LOOKS {
            if self.outside.now() >= until || !self.catch_up(until) {
                break;
            }
            let wanted = self.wanted(node)?;
            let Some(parts) = self.parts(wanted) else {
                continue;
            };
            return parts.encode().ok_or(Refusal::NotNow);
        }
        self.outside.note(Note::Trouble(Trouble::Authorization));
        Err(Refusal::NotNow)
    }

    /// The certificate, and what has to be proved. **Here the tree is asked a
    /// last time how the node stands.**
    fn wanted(&self, node: &Uuid) -> Result<(Vec<u8>, Vec<Path>, u64), Refusal> {
        let no = Refusal::NotNow;
        let (tree, papers) = (
            self.tree().map_err(|_| no)?,
            self.papers.as_ref().ok_or(no)?,
        );
        let id = node_object(*node).ok_or(no)?;
        let own = node_object(self.realm.node).ok_or(no)?;
        match look::principal(tree.records, &id).map_err(|_| no)? {
            At::Removed => return Err(Refusal::Removed),
            At::Principal(record, _) => match look::standing(&record) {
                Some(Standing::Active) => {}
                Some(Standing::Suspended) => return Err(Refusal::Suspended),
                _ => return Err(Refusal::NotApproved),
            },
            _ => return Err(Refusal::NotApproved),
        }
        let (_, row) = self.rows.find(node).ok_or(no)?;
        let der = row.certificate.clone().ok_or(no)?;
        let certificate = Certificate::decode(&der).map_err(|_| no)?;
        let path = look::path_of(&certificate, &papers.id).ok_or(no)?;
        // This node's network server may still show the one before its newest.
        let mut servers = look::certificates(tree.records, &papers.id).map_err(|_| no)?;
        servers.retain(|listed| listed.principal == own.octets());
        servers.sort_by_key(|listed| core::cmp::Reverse(listed.not_before));
        let servers = servers.iter().map(|listed| listed.path).take(2);
        let mut paths = vec![Key::Realm.path(), papers.path];
        let others = [Key::Principal(own).path(), Key::Principal(id).path(), path];
        for path in others.into_iter().chain(servers) {
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
        Ok((der, paths, tree.epoch))
    }

    /// Reads the rest. None if something doesn't answer, or the tree went on.
    fn parts(&mut self, wanted: (Vec<u8>, Vec<Path>, u64)) -> Option<Parts> {
        let (certificate, paths, least) = wanted;
        let trust = self.outside.trust().ok()?;
        let most = consts::MAX_CRL as usize;
        let crl = file(&mut self.outside, FileKind::CRL, most).ok()?;
        let root = self.outside.newest().ok()?.root?;
        let epoch = SignedRoot::decode(&root).ok()?.body().epoch().get();
        let mut proofs = Vec::with_capacity(paths.len());
        for path in paths {
            let proved = self.outside.prove(&path).ok()?;
            if proved.epoch != epoch || epoch < least {
                return None;
            }
            // Each of them is there: this node's tree has them.
            proofs.push((path, proved.record?, proved.proof));
        }
        Some(Parts {
            certificate,
            ca_certificate: self.papers.as_ref()?.der.clone(),
            root_certificate: self.realm.root.clone(),
            tree_certificate: trust.certificate,
            crl,
            root,
            proofs,
        })
    }
}

/// The period of a certificate that is made now. **It begins later than the
/// node's last one did,** also if the clock stands still or went back a
/// little: a peer goes on with the connection whose certificate is the later
/// one. None if it would have to begin in the future, or the CA's own has
/// ended.
fn dates(now: UnixTime, last: Option<i64>, ca: &Validity) -> Option<Validity> {
    let usual = now.seconds().checked_sub(life::BACKDATE)?;
    let from = last.map_or(usual, |last| usual.max(last.saturating_add(1)));
    if from > now.seconds() || !ca.contains(now) {
        return None;
    }
    let begun = UnixTime::new(from.checked_add(life::BACKDATE)?).ok()?;
    let period = Validity::issued(begun, life::NODE).ok()?;
    Validity::new(period.not_before(), period.not_after().min(ca.not_after()))
}

/// An answer in parts.
struct Parts {
    certificate: Vec<u8>,
    ca_certificate: Vec<u8>,
    root_certificate: Vec<u8>,
    tree_certificate: Vec<u8>,
    crl: Vec<u8>,
    root: Vec<u8>,
    proofs: Vec<(Path, Vec<u8>, Vec<u8>)>,
}

impl Parts {
    /// None if a part is longer than the interface lets it be.
    fn encode(&self) -> Option<Vec<u8>> {
        let proofs = self
            .proofs
            .iter()
            .map(|(path, record, proof)| types::Proof {
                path: Array(Seq::Slice(path.as_octets())),
                record: Some(Bytes::Borrowed(record)),
                proof: Bytes::Borrowed(proof),
            });
        let proofs: Vec<_> = proofs.collect();
        let answer = types::Answer {
            certificate: Bytes::Borrowed(&self.certificate),
            ca_certificate: Bytes::Borrowed(&self.ca_certificate),
            root_certificate: Bytes::Borrowed(&self.root_certificate),
            tree_certificate: Bytes::Borrowed(&self.tree_certificate),
            crl: Bytes::Borrowed(&self.crl),
            root: Bytes::Borrowed(&self.root),
            proofs: Seq::Slice(&proofs),
            unknown_: Unknown::default(),
        };
        let cx = EncodeCx {
            minor: MINOR,
            ..EncodeCx::ANY
        };
        let mut measured = Writer::measure();
        answer.encode(&mut measured, &cx).ok()?;
        let mut octets = vec![0; measured.len()];
        answer.encode(&mut Writer::new(&mut octets), &cx).ok()?;
        (octets.len() <= MAX_ANSWER).then_some(octets)
    }
}

/// Whether the node is in the list since less than [`EVERY`].
fn is_early(since: &mut BTreeMap<Uuid, Time>, node: &Uuid, now: Time) -> bool {
    since.retain(|_, then| now.since(*then) < EVERY);
    since.contains_key(node)
}
