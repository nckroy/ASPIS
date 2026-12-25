// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The registry as a state machine, and the two things that everything else
//! rests on: how a set of changes is handed to the authorization service, and
//! how a row gets into the tree.
//!
//! **A row comes first and the tree second.** What the registry has decided of
//! a node is stored in the node's row, marked [`Pending`], and the set for the
//! tree is worked out from the row and the tree as they are
//! ([`Registry::settle`]). So a crash between the two costs nothing: whoever
//! looks next finds the mark, and either the tree has it, or it is sent again,
//! or it means nothing any more.

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

use aspis_object_id::{ObjectId, Uuid, well_known::node_object};
use aspis_policy::Records;
use aspis_tree::{
    key::Key,
    record::{self, Entry, PrincipalState},
};
use aspis_tree_replica::{Time, source::SECOND, tree::Held};
use aspis_x509::{CaCertificate, Certificate, ProfileError, RealmDomain, TrustAnchor, UnixTime};
use idl_rt::view::{Array, Bytes, Seq};

use aspis_interfaces::aspis::tree::v1::types::FileKind;

use crate::{
    ca::Job,
    look::{self, At, Listed, Standing, Unreadable},
    outside::{Change, Epoch, NoAnswer, NotMade, Note, Outside, Set, Trouble, file},
    rows::{Pending, ROWS, Row, Rows},
};

/// How often a set is worked out again, at most, while others come first.
pub const LOOKS: usize = 4;
/// How often a call is made, at most, whose answer was lost.
pub const TRIES: usize = 3;
/// How long the authorization service has for a set.
pub const SET_LIMIT: u64 = 30 * SECOND;
/// How long an epoch that is stored may wait for its signature.
pub const SIGNED_LIMIT: u64 = 15 * SECOND;
/// How long the tree is watched for a set whose answer was lost, before it is
/// sent again.
const LOST_LIMIT: u64 = 5 * SECOND;
/// The longest certificate.
const MAX_CERTIFICATE: usize =
    aspis_interfaces::aspis::registry::v1::consts::MAX_CERTIFICATE as usize;
/// The first wait before something is tried again that nobody waits for, and
/// the longest.
const AGAIN: (u64, u64) = (2 * SECOND, 60 * SECOND);
/// When the registry looks for approvals that ended.
const HOUR: u64 = 3_600 * SECOND;

/// The realm, as the node knows it.
#[derive(Clone, Debug)]
pub struct Realm {
    /// The realm's object, which is also its root's.
    pub id: ObjectId,
    /// Its domain name.
    pub domain: RealmDomain,
    /// The root's certificate, in DER.
    pub(crate) root: Vec<u8>,
    pub(crate) anchor: TrustAnchor,
    /// The node that this runs on: the founding node.
    pub node: Uuid,
}

impl Realm {
    /// The realm with this root, on the founding node `node`.
    pub fn new(
        id: ObjectId,
        domain: RealmDomain,
        root: &Certificate,
        node: Uuid,
    ) -> Result<Self, ProfileError> {
        Ok(Self {
            id,
            anchor: TrustAnchor::from_root(root, &domain)?,
            domain,
            root: root.as_der().to_vec(),
            node,
        })
    }
}

/// The CA that signs, as the realm's own files and the tree have it.
#[derive(Debug)]
pub(crate) struct Papers {
    /// Its certificate, in DER.
    pub der: Vec<u8>,
    pub ca: CaCertificate,
    /// Its object, by which the tree has the certificates that it issued.
    pub id: ObjectId,
    /// Where the tree has its own certificate.
    pub path: aspis_tree::Path,
}

/// How far a start has come.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Start {
    /// This slot is read next.
    Row(usize),
    /// The tree and the realm's files are.
    Realm,
    Done,
}

/// Something that is tried again after a wait, which doubles.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Again {
    at: Time,
    wait: u64,
}

impl Again {
    const fn new() -> Self {
        Self {
            at: Time(0),
            wait: AGAIN.0,
        }
    }

    fn failed(&mut self, now: Time) {
        self.at = now.after(self.wait);
        self.wait = (2 * self.wait).min(AGAIN.1);
    }
}

/// The registry and the CA, over what is outside of them.
#[derive(Debug)]
pub struct Registry<O> {
    pub(crate) outside: O,
    pub(crate) realm: Realm,
    pub(crate) rows: Rows,
    pub(crate) papers: Option<Papers>,
    start: Start,
    /// The epoch that this node's tree has to come to before anything is
    /// decided on it, since this registry knows that it is stored.
    behind: Option<u64>,
    /// The requests for certificates. The first is under way.
    pub(crate) jobs: VecDeque<Job>,
    pub(crate) done: VecDeque<crate::ca::Answered>,
    pub(crate) tickets: u64,
    /// When each node last got a new certificate.
    pub(crate) certified: BTreeMap<Uuid, Time>,
    again: Again,
    look_at: Time,
}

/// What became of a set.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Sent {
    /// It made this epoch.
    Made(u64),
    /// Another set came first, and this one was never made.
    Moved,
}

/// Why nobody can say that a set was made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NotSent {
    /// It is stored, and has no signature yet.
    Unsigned(u64),
    /// Nobody knows.
    Unknown,
    /// Not now. Nothing was changed.
    NotNow,
    /// Nothing was changed: it needs a date, and there is none.
    NoDate,
    /// Others came first each time. Nothing was changed.
    Others,
    /// Nothing was changed: there is no room.
    NoSpace,
    /// Nothing was changed: it was refused.
    Fault,
    /// Nothing was changed: the tree can't be read.
    Damaged,
}

impl From<Unreadable> for NotSent {
    fn from(_: Unreadable) -> Self {
        Self::Damaged
    }
}

/// What became of a row that was pending.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Settled {
    /// The tree has it, since this epoch at the latest.
    Recorded(u64),
    /// It means nothing any more.
    Dropped,
}

/// What a pending row needs.
enum Todo {
    /// The tree has all of it.
    Nothing,
    /// It can't come into the tree any more.
    Drop,
    Set(Vec<Change>),
}

/// Whether a row was stored.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NotStored {
    /// The old one is still there.
    No,
    /// Nobody knows.
    Unknown,
}

impl<O: Outside> Registry<O> {
    /// A registry that has read nothing yet.
    pub fn new(outside: O, realm: Realm) -> Self {
        Self {
            outside,
            realm,
            rows: Rows::new(),
            papers: None,
            start: Start::Row(0),
            behind: None,
            jobs: VecDeque::new(),
            done: VecDeque::new(),
            tickets: 0,
            certified: BTreeMap::new(),
            again: Again::new(),
            look_at: Time(0),
        }
    }

    /// What is outside.
    pub fn outside(&self) -> &O {
        &self.outside
    }

    /// The same, to change it.
    pub fn outside_mut(&mut self) -> &mut O {
        &mut self.outside
    }

    /// Whether it has read all that it needs.
    pub fn serves(&self) -> bool {
        self.start == Start::Done
    }

    /// The rows, for whoever looks at the registry from outside.
    pub fn rows(&self) -> &Rows {
        &self.rows
    }

    /// Does the next thing, and says when it wants to be called again. It is
    /// also called after each request that was taken.
    pub fn work(&mut self) -> Time {
        let now = self.outside.now();
        if self.start != Start::Done {
            return self.start(now);
        }
        if self.go_on(now) {
            return now;
        }
        let pending = self.rows.all().find(|(_, row)| row.pending.is_some());
        let Some((_, row)) = pending else {
            if now >= self.look_at {
                self.look_at = now.after(HOUR);
                if let Err(e) = self.end_approvals(now.after(SET_LIMIT)) {
                    self.trouble(e);
                    self.look_at = now.after(AGAIN.1);
                }
            }
            return self.look_at;
        };
        if now < self.again.at {
            return self.again.at;
        }
        let node = row.node;
        match self.settle(&node, now.after(SET_LIMIT + SIGNED_LIMIT)) {
            Ok(_) if self.is_pending(&node) => self.again.failed(now),
            Ok(_) => self.again = Again::new(),
            Err(e) => {
                self.trouble(e);
                self.again.failed(now);
            }
        }
        self.again.at.max(now)
    }

    fn is_pending(&self, node: &Uuid) -> bool {
        let row = self.rows.find(node);
        row.is_some_and(|(_, row)| row.pending.is_some())
    }

    /// Reads the store, and then what the realm says of its CA.
    fn start(&mut self, now: Time) -> Time {
        let done = match self.start {
            Start::Row(n) => match self.outside.read_row(n) {
                Ok(octets) => {
                    if !self.rows.load(n, &octets) {
                        self.outside.note(Note::DamagedRow(n));
                    }
                    self.start = if n + 1 < ROWS {
                        Start::Row(n + 1)
                    } else {
                        Start::Realm
                    };
                    true
                }
                Err(NoAnswer) => {
                    self.outside.note(Note::Trouble(Trouble::Storage));
                    false
                }
            },
            Start::Realm => {
                let read = self.read_papers(now.after(SET_LIMIT));
                if read {
                    self.start = Start::Done;
                    let rows = self.rows.all().count();
                    self.outside.note(Note::Serves(rows));
                }
                read
            }
            Start::Done => true,
        };
        if done {
            self.again = Again::new();
            return now;
        }
        self.again.failed(now);
        self.again.at
    }

    // ---- The tree -----------------------------------------------------------

    /// Waits until the tree has all that this registry knows of. False if it
    /// hasn't by then.
    pub(crate) fn catch_up(&mut self, until: Time) -> bool {
        if let Some(epoch) = self.behind {
            let limit = self.outside.now().after(SIGNED_LIMIT);
            if !self.outside.reach(epoch, until.min(limit)) {
                return false;
            }
            self.behind = None;
        }
        self.outside.tree().is_some()
    }

    /// The tree. Only after [`Self::catch_up`].
    pub(crate) fn tree(&self) -> Result<Epoch<'_>, NotSent> {
        self.outside.tree().ok_or(NotSent::NotNow)
    }

    /// Reads the CA's certificate, and finds its object in the tree.
    pub(crate) fn read_papers(&mut self, until: Time) -> bool {
        if !self.catch_up(until) {
            return false;
        }
        let found = self.papers_now();
        let is_found = found.is_ok();
        match found {
            Ok(papers) => self.papers = Some(papers),
            Err(trouble) => self.outside.note(Note::Trouble(trouble)),
        }
        is_found
    }

    fn papers_now(&mut self) -> Result<Papers, Trouble> {
        let kind = FileKind::RPC_CA_CERTIFICATE;
        let der = file(&mut self.outside, kind, MAX_CERTIFICATE);
        let der = der.map_err(|NoAnswer| Trouble::Authorization)?;
        let bad = Trouble::Papers;
        let certificate = Certificate::decode(&der).map_err(|_| bad)?;
        let ca = CaCertificate::from_certificate(&certificate, &self.realm.anchor);
        let ca = ca.map_err(|_| bad)?;
        let path = look::path_of(&certificate, &self.realm.id).ok_or(bad)?;
        let tree = self.outside.tree().ok_or(Trouble::Authorization)?;
        let Ok(Held::Record(octets)) = tree.records.get(&path) else {
            return Err(bad);
        };
        let Ok(Entry::Certificate(listed)) = record::check(&path, octets) else {
            return Err(bad);
        };
        let is_it = listed.signed_part.iter().eq(certificate.tbs_hash())
            && listed.profile == record::profile::RPC_CA;
        Ok(Papers {
            der,
            ca,
            id: is_it
                .then(|| ObjectId::from_octets(listed.principal))
                .ok_or(bad)?,
            path,
        })
    }

    // ---- Handing in -----------------------------------------------------------

    /// Hands a set in. If the answer is lost, the tree is asked, and the same
    /// set is sent again: it can't be made twice.
    pub(crate) fn send(&mut self, set: &Set, until: Time) -> Result<Sent, NotSent> {
        let mut is_lost = false;
        for _ in 0..TRIES {
            let now = self.outside.now();
            if now >= until {
                break;
            }
            let limit = until.min(now.after(SET_LIMIT));
            let why = match self.outside.submit(set, limit) {
                Ok(epoch) => {
                    self.behind = Some(epoch);
                    return Ok(Sent::Made(epoch));
                }
                Err(NotMade::Unsigned(epoch)) => {
                    self.behind = Some(epoch);
                    return Err(NotSent::Unsigned(epoch));
                }
                Err(NotMade::Moved(next)) => {
                    self.behind = Some(next.saturating_sub(1));
                    if !is_lost {
                        return Ok(Sent::Moved);
                    }
                    if !self.catch_up(until) {
                        return Err(NotSent::Unknown);
                    }
                    return self.was_made(set);
                }
                Err(NotMade::Unknown) => {
                    is_lost = true;
                    let limit = until.min(self.outside.now().after(LOST_LIMIT));
                    if self.outside.reach(set.next, limit) {
                        return self.was_made(set);
                    }
                    continue;
                }
                Err(NotMade::NotNow) => NotSent::NotNow,
                Err(NotMade::NoSpace) => NotSent::NoSpace,
                Err(NotMade::Fault) => NotSent::Fault,
            };
            // An earlier one may be stored all the same.
            return Err(if is_lost { NotSent::Unknown } else { why });
        }
        Err(if is_lost {
            NotSent::Unknown
        } else {
            NotSent::NotNow
        })
    }

    /// The tree has the set's epoch, or a later one. Whether that epoch is the
    /// set's.
    fn was_made(&self, set: &Set) -> Result<Sent, NotSent> {
        let tree = self.tree().map_err(|_| NotSent::Unknown)?;
        for change in set.changes() {
            let (path, wanted) = match change {
                Change::Put { path, record, .. } => (path, Some(&record[..])),
                Change::Delete { path, .. } | Change::Revoke { path } => (path, None),
            };
            let held = tree.records.get(path).map_err(|_| NotSent::Damaged)?;
            let is_there = match (held, change) {
                (Held::Revoked { .. }, Change::Revoke { .. }) => true,
                (Held::Absent, Change::Delete { .. }) => true,
                (Held::Record(octets), Change::Put { .. }) => Some(octets) == wanted,
                _ => false,
            };
            if !is_there {
                return Ok(Sent::Moved);
            }
        }
        Ok(Sent::Made(set.next))
    }

    // ---- The rows ---------------------------------------------------------------

    /// Stores a row in its slot, and takes it.
    pub(crate) fn save(&mut self, n: usize, row: Row) -> Result<(), NotStored> {
        // One that this library made has an encoding.
        let octets = row.encode().ok_or(NotStored::No)?;
        if self.outside.write_row(n, &octets).is_err() {
            match self.outside.read_row(n) {
                Ok(there) if there == octets => {}
                other => {
                    self.outside.note(Note::Trouble(Trouble::Storage));
                    return Err(match other {
                        Ok(_) => NotStored::No,
                        Err(NoAnswer) => NotStored::Unknown,
                    });
                }
            }
        }
        // No other slot has the node: it was looked for before.
        if self.rows.put(n, row) {
            Ok(())
        } else {
            Err(NotStored::No)
        }
    }

    /// The slot for a node that has none yet: an empty one, or that of a node
    /// that isn't in the realm any more. Until then such a row still helps:
    /// it knows the keys that the node had.
    pub(crate) fn free_slot(&self) -> Option<usize> {
        let free = self.rows.free();
        free.or_else(|| {
            let tree = self.tree().ok()?;
            let is_gone = |row: &Row| {
                node_object(row.node).is_none_or(|id| {
                    matches!(
                        look::principal(tree.records, &id),
                        Ok(At::Absent | At::Removed)
                    )
                })
            };
            let mut all = self.rows.all();
            all.find(|(_, row)| is_gone(row)).map(|(n, _)| n)
        })
    }

    /// Makes the tree and a pending row agree. **The set is worked out from
    /// both as they are,** so it doesn't matter who asks, how often, or what
    /// became of an earlier try. The audit log gets the name of whoever wanted
    /// it, and the log its lines, each time that a row is settled. After a
    /// crash a line may be there twice, and none is missing.
    pub(crate) fn settle(&mut self, node: &Uuid, until: Time) -> Result<Settled, NotSent> {
        let (mut looks, mut is_made) = (0, false);
        loop {
            if !self.catch_up(until) {
                // A set of this row's may be in the tree by now, so nobody
                // may say that nothing was changed.
                return Err(if is_made {
                    NotSent::Unknown
                } else {
                    NotSent::NotNow
                });
            }
            let date = self.outside.date();
            let tree = self.tree()?;
            let epoch = tree.epoch;
            let Some((n, row)) = self.rows.find(node) else {
                return Ok(Settled::Dropped);
            };
            let papers = self.papers.as_ref().ok_or(NotSent::NotNow)?;
            let todo = todo(row, tree.records, papers, &self.realm, date)?;
            let actor = match row.pending {
                Some(Pending::CERTIFICATE) => node_object(*node),
                Some(Pending::RESUMPTION) => row.chosen_by,
                _ => None,
            };
            let mut row = row.clone();
            match todo {
                Todo::Nothing => {
                    if let Some(pending) = row.pending.take() {
                        match pending {
                            Pending::CERTIFICATE => {
                                self.outside.note(Note::Certified(*node));
                                self.note_request(&row);
                            }
                            Pending::RESUMPTION => self.outside.note(Note::Resumed(*node)),
                            _ => {}
                        }
                        (row.genesis_key, row.chosen_by) = (None, None);
                        // If this fails the row stays pending, and the tree is
                        // asked once more later. What was decided counts.
                        let _ = self.save(n, row);
                    }
                    return Ok(Settled::Recorded(epoch));
                }
                Todo::Drop => {
                    if row.pending.take() == Some(Pending::CERTIFICATE) {
                        row.certificate = None;
                        self.outside.note(Note::Dropped(*node));
                        self.note_request(&row);
                    }
                    (row.genesis_key, row.chosen_by) = (None, None);
                    let _ = self.save(n, row);
                    return Ok(Settled::Dropped);
                }
                Todo::Set(changes) => {
                    let next = epoch.checked_add(1).ok_or(NotSent::Damaged)?;
                    let set = Set::new(changes, next, actor);
                    match self.send(&set, until)? {
                        Sent::Made(_) => is_made = true,
                        Sent::Moved if looks + 1 < LOOKS => looks += 1,
                        Sent::Moved => return Err(NotSent::Others),
                    }
                }
            }
        }
    }

    /// What was worth a line about the request that brought this row its
    /// certificate. It was the last thing that the newest key asked.
    fn note_request(&mut self, row: &Row) {
        let history = &row.history;
        let asked = history.newest().map(|newest| newest.asked);
        if history.returned.is_some() && history.returned == asked {
            self.outside.note(Note::Returned(row.node));
        }
        if history.warned.is_some() && history.warned == asked {
            self.outside.note(Note::Odd(row.node, history.warning));
        }
    }

    pub(crate) fn trouble(&mut self, why: NotSent) {
        let what = match why {
            NotSent::NoSpace => Trouble::NoSpace,
            NotSent::NoDate => Trouble::NoDate,
            NotSent::Fault => Trouble::Fault,
            NotSent::Damaged => Trouble::Tree,
            _ => Trouble::Authorization,
        };
        self.outside.note(Note::Trouble(what));
    }
}

/// What the tree needs to have all that a pending row says.
fn todo(
    row: &Row,
    tree: &dyn Records,
    papers: &Papers,
    realm: &Realm,
    date: Option<i64>,
) -> Result<Todo, NotSent> {
    let Some(pending) = row.pending else {
        return Ok(Todo::Nothing);
    };
    let id = node_object(row.node).ok_or(Unreadable)?;
    let path = Key::Principal(id).path();
    let At::Principal(mut principal, was) = look::principal(tree, &id)? else {
        // It was removed, or its approval was taken back.
        return Ok(Todo::Drop);
    };
    let Some(standing) = look::standing(&principal) else {
        return Ok(Todo::Drop);
    };
    let is_past = |end: i64| date.is_some_and(|date| end < date);
    let mut listed = look::certificates(tree, &papers.id)?;
    listed.retain(|listed| listed.principal == id.octets());
    let mut changes = Vec::new();
    let delete = |listed: &Listed| Change::Delete {
        path: listed.path,
        was: listed.hash,
    };
    let put = |changes: &mut Vec<Change>, principal| -> Result<(), Unreadable> {
        let record = record::encode(&Entry::Principal(principal)).map_err(|_| Unreadable)?;
        changes.push(Change::Put {
            path,
            record,
            was: Some(was),
        });
        Ok(())
    };
    match pending {
        Pending::CERTIFICATE => {
            let (Some(der), Some(proof)) = (&row.certificate, &row.genesis_certificate) else {
                return Ok(Todo::Drop);
            };
            let certificate = Certificate::decode(der).map_err(|_| Unreadable)?;
            let at = look::path_of(&certificate, &papers.id).ok_or(Unreadable)?;
            match tree.get(&at).map_err(Unreadable::from)? {
                Held::Record(_) => return Ok(Todo::Nothing),
                Held::Revoked { .. } => return Ok(Todo::Drop),
                Held::Absent => {}
            }
            let may = match standing {
                // It lets the node in for good. Whether the approval has ended
                // by now needs a date.
                Standing::Admitted(Some(_)) if date.is_none() => return Err(NotSent::NoDate),
                Standing::Admitted(ends) => ends.is_none_or(|end| !has_ended(end, date)),
                Standing::Active => true,
                Standing::Suspended => false,
            };
            if !may || is_past(certificate.validity().not_after().seconds()) {
                return Ok(Todo::Drop);
            }
            let record = look::certificate_record(&certificate, &papers.id, &id);
            changes.push(Change::Put {
                path: at,
                record: record.ok_or(Unreadable)?,
                was: None,
            });
            if let Standing::Admitted(_) = standing {
                let key = row.genesis_key.as_deref().ok_or(Unreadable)?;
                let proof = aspis_crypto::hash::sha3_256(proof);
                principal.state = PrincipalState::ACTIVE;
                principal.expires = None;
                principal.genesis_proof = Some(Array(Seq::Slice(&proof)));
                principal.genesis_key = Some(Bytes::Borrowed(key));
                put(&mut changes, principal)?;
            }
            // Those of the keys that were pushed aside.
            let known = &row.history.keys;
            let left = |listed: &&Listed| {
                let mut known = known.iter();
                known.any(|known| known.key == listed.key && known.left.is_some())
            };
            changes.extend(listed.iter().filter(left).map(delete));
            // The founding node's first one, which its own genesis key signed
            // (ADR 0029, rule 5).
            if row.node == realm.node {
                let first = look::certificates(tree, &id)?;
                changes.extend(
                    first
                        .iter()
                        .map(|first| Change::Revoke { path: first.path }),
                );
            }
        }
        Pending::SUSPENSION => {
            if standing != Standing::Active {
                return Ok(Todo::Nothing);
            }
            principal.state = PrincipalState::SUSPENDED;
            put(&mut changes, principal)?;
        }
        Pending::RESUMPTION => {
            let newest = row.history.newest().map(|newest| newest.key);
            if standing == Standing::Suspended {
                principal.state = PrincipalState::ACTIVE;
                put(&mut changes, principal)?;
            }
            let others = listed.iter().filter(|listed| Some(listed.key) != newest);
            changes.extend(others.map(delete));
        }
        _ => return Ok(Todo::Drop),
    }
    Ok(if changes.is_empty() {
        Todo::Nothing
    } else {
        Todo::Set(changes)
    })
}

/// Whether an approval has ended. Without a date nobody can say, so it hasn't.
pub(crate) fn has_ended(end: UnixTime, date: Option<i64>) -> bool {
    date.is_some_and(|date| end.seconds() <= date)
}
