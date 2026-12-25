// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What administrators do with the realm's nodes and accounts
//! (`aspis.registry/1`; ADR 0095, rule 4).
//!
//! **Whether the caller may is asked before,** of the policy decision point,
//! as for any call. Here is what nobody may do: remove the realm's own parts,
//! this node, or the last administrator, or have two nodes of one name.
//!
//! **Removing ends one principal,** with the services of a removed node, one
//! by one. A whole authority is never revoked, and what an account passed on
//! stays.

use alloc::vec::Vec;
use core::ops::ControlFlow;

use aspis_interfaces::aspis::registry::v1::{
    consts,
    types::{self, Date, Given, NodeDetail, NodeRow, NodeState, Peer, WaitsFor},
};
use aspis_names::name::is_node_name;
use aspis_object_id::{Class, ObjectId, Uuid, well_known::node_object};
use aspis_policy::{
    administrators, keeps_an_administrator,
    records::{Place, Records},
};
use aspis_tree::{
    Path, Prefix,
    key::Key,
    record::{self, Entry, PrincipalKind, PrincipalRecord, PrincipalState, check},
};
use aspis_tree_replica::Time;
use aspis_x509::UnixTime;
use idl_rt::view::{Array, Seq, Str, Unknown};

use crate::{
    history::{KeyHash, ResumeError},
    look::{self, At, Listed, Standing, Unreadable},
    outside::{Change, Epoch, Note, Outside, Set},
    rows::{self, Pending, ROWS, Row},
    service::{LOOKS, NotSent, NotStored, Registry, SET_LIMIT, Sent, Settled, has_ended},
};

/// How many numbers the ceremony reserves for the realm's own objects, from
/// the realm's on (`RESERVED` of `aspis-ceremony`). A service with one of them
/// is a part of the realm.
pub const FOUNDERS: u64 = 32;

/// An approval that ended is deleted this long after its end, in seconds.
/// Until then the node hears that it ended.
pub const KEPT: i64 = 7 * 86_400;

/// Changes in one set, at most (`aspis.authz/1`).
const MAX_CHANGES: usize = 64;
/// Records and markers that one page of `passed_on` looks at, at most.
const PAGE_LOOKS: usize = 4_096;
/// The tree of grants (ADR 0084, rule 1).
const GRANTS: u8 = 1;

const DAY: i64 = 86_400;

/// Why nothing was done: the errors of `aspis.registry/1`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(missing_docs)] // The interface has a line for each.
pub enum Error {
    NotNow(WaitsFor),
    Unknown,
    Removed,
    Known,
    BadName,
    NameTaken(Uuid),
    BadDays,
    TooMany,
    InUse,
    LastAdministrator,
    OwnNode,
    Needed,
    NotSuspended,
    UnknownKey,
    NoSpace,
    Unsigned(u64),
    Unfinished,
    Internal,
}

impl From<NotSent> for Error {
    fn from(why: NotSent) -> Self {
        match why {
            NotSent::Unsigned(epoch) => Self::Unsigned(epoch),
            NotSent::Unknown => Self::Unfinished,
            NotSent::NotNow => Self::NotNow(WaitsFor::AUTHORIZATION),
            NotSent::NoDate => Self::NotNow(WaitsFor::DATE),
            NotSent::Others => Self::NotNow(WaitsFor::OTHERS),
            NotSent::NoSpace => Self::NoSpace,
            NotSent::Fault | NotSent::Damaged => Self::Internal,
        }
    }
}

impl From<Unreadable> for Error {
    fn from(_: Unreadable) -> Self {
        Self::Internal
    }
}

/// What `revoke` left.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Revoked {
    /// The epoch without it.
    pub epoch: u64,
    /// How many services ended with a node.
    pub ended: usize,
    /// How many grants that go on it gave, with those of the services that
    /// ended with it.
    pub given: usize,
    /// The people and groups that the node's authority made, the first of
    /// them.
    pub staying: Vec<ObjectId>,
    /// How many there are.
    pub staying_all: usize,
}

/// A page of what an account passed on.
#[derive(Clone, PartialEq, Debug)]
pub struct Passed {
    /// The tree's epoch.
    pub epoch: u64,
    /// The grants.
    pub rows: Vec<Given<'static>>,
    /// Where the next page goes on, or None at the end.
    pub next: Option<Path>,
}

/// A set, and what the caller hears of it.
struct Plan<T> {
    changes: Vec<Change>,
    answer: T,
}

impl<O: Outside> Registry<O> {
    // ---- What changes something -----------------------------------------------

    /// `admit`: approves a node for so many days, under a name. It gives the
    /// epoch, and the approval's end.
    pub fn admit(
        &mut self,
        actor: ObjectId,
        node: Uuid,
        name: &str,
        days: u8,
    ) -> Result<(u64, UnixTime), Error> {
        if !(1..=consts::MAX_DAYS).contains(&days) {
            return Err(Error::BadDays);
        }
        if !is_node_name(name.as_bytes()) {
            return Err(Error::BadName);
        }
        let id = node_object(node).ok_or(Error::Unknown)?;
        let done = self.change(actor, |tree, date| {
            let date = date.ok_or(Error::NotNow(WaitsFor::DATE))?;
            let was = match look::principal(tree, &id)? {
                At::Absent => None,
                At::Removed => return Err(Error::Removed),
                At::Principal(found, was) => match look::standing(&found) {
                    Some(Standing::Admitted(Some(end))) if has_ended(end, Some(date)) => Some(was),
                    // Asked again after a lost answer.
                    Some(Standing::Admitted(Some(end))) if found.name.as_deref() == Some(name) => {
                        return Ok(Plan {
                            changes: Vec::new(),
                            answer: end,
                        });
                    }
                    _ => return Err(Error::Known),
                },
                At::Other => return Err(Error::Known),
            };
            let nodes = look::nodes(tree, None)?;
            let mut others = nodes.iter().filter(|(other, ..)| *other != node);
            if let Some((other, ..)) = others.find(|(_, r, _)| r.name.as_deref() == Some(name)) {
                return Err(Error::NameTaken(*other));
            }
            if was.is_none() && nodes.len() >= ROWS {
                return Err(Error::TooMany);
            }
            let end = date.checked_add(i64::from(days) * DAY);
            let end = end.and_then(|end| UnixTime::new(end).ok());
            let end = end.ok_or(Error::NotNow(WaitsFor::DATE))?;
            let record = record::encode(&Entry::Principal(PrincipalRecord {
                principal: id.octets(),
                kind: PrincipalKind::NODE,
                state: PrincipalState::ADMITTED,
                groups: Seq::Slice(&[]),
                issuer: None,
                genesis_key: None,
                genesis_proof: None,
                name: Some(Str::Borrowed(name)),
                expires: Some(look::date(end)),
                unknown_: Unknown::default(),
            }));
            let record = record.map_err(|_| Error::Internal)?;
            let path = Key::Principal(id).path();
            Ok(Plan {
                changes: [Change::Put { path, record, was }].into(),
                answer: end,
            })
        });
        // Whoever asks again after a lost answer gets the line again: the
        // first one may never have been written.
        if is_done(&done) {
            self.outside.note(Note::Approved(node));
        }
        done
    }

    /// `withdraw`: takes back an approval that nobody used.
    pub fn withdraw(&mut self, actor: ObjectId, node: Uuid) -> Result<u64, Error> {
        let id = node_object(node).ok_or(Error::Unknown)?;
        let done = self.change(actor, |tree, _| match look::principal(tree, &id)? {
            At::Absent | At::Other => Err(Error::Unknown),
            At::Removed => Err(Error::Removed),
            At::Principal(found, was) => match look::standing(&found) {
                Some(Standing::Admitted(_)) => Ok(Plan {
                    changes: [Change::Delete {
                        path: Key::Principal(id).path(),
                        was,
                    }]
                    .into(),
                    answer: (),
                }),
                _ => Err(Error::InUse),
            },
        });
        if is_done(&done) {
            self.outside.note(Note::Withdrawn(node));
        }
        done.map(|(epoch, ())| epoch)
    }

    /// `revoke`: ends a node or an account, for good. **Once the first of
    /// several sets was made, no answer says that nothing was changed.**
    pub fn revoke(&mut self, actor: ObjectId, principal: ObjectId) -> Result<Revoked, Error> {
        if principal.class() == Class::GROUP {
            return Err(Error::Unknown);
        }
        let own = node_object(self.realm.node);
        if own == Some(principal) {
            return Err(Error::OwnNode);
        }
        let realm = self.realm.id;
        let (mut ended, mut given) = (0, 0);
        let (mut is_begun, mut is_last) = (false, false);
        loop {
            // A node's services go first, and the node in the last set. So a
            // call that ends in between can simply be made again.
            let done = self.change(actor, |tree, _| {
                let kind = match look::principal(tree, &principal)? {
                    At::Absent | At::Other => return Err(Error::Unknown),
                    At::Removed => return Err(Error::Removed),
                    At::Principal(found, _) => found.kind,
                };
                if kind == PrincipalKind::SERVICE && is_founders(&realm, &principal) {
                    return Err(Error::Needed);
                }
                let mut answer = Revoked::default();
                let mut ends = Vec::new();
                if kind == PrincipalKind::NODE {
                    let made = look::made_by(tree, &principal.authority())?;
                    ends = made.services;
                    answer.staying_all = made.staying.len();
                    answer.staying = made.staying;
                    answer.staying.truncate(consts::MAX_STAYING as usize);
                }
                is_last = ends.len() < MAX_CHANGES;
                ends.truncate(MAX_CHANGES);
                answer.ended = ends.len();
                if is_last {
                    ends.push(principal);
                }
                answer.given = given_by(tree, &ends)?;
                let changes = ends.iter().map(|id| Change::Revoke {
                    path: Key::Principal(*id).path(),
                });
                let changes: Vec<_> = changes.collect();
                if kind != PrincipalKind::NODE && kind != PrincipalKind::SERVICE {
                    keeps_one(tree, &changes)?;
                }
                Ok(Plan { changes, answer })
            });
            let is_gone = match &done {
                Err(Error::Removed) => true,
                done => is_last && is_done(done),
            };
            if is_gone {
                self.outside.note(Note::Removed(principal));
            }
            let (epoch, answer) = match done {
                Ok(done) => done,
                Err(Error::Unsigned(_)) if !is_last => return Err(Error::Unfinished),
                Err(e) if is_gone || !is_begun => return Err(e),
                Err(_) => return Err(Error::Unfinished),
            };
            is_begun = true;
            ended += answer.ended;
            given += answer.given;
            if is_last {
                return Ok(Revoked {
                    epoch,
                    ended,
                    given,
                    ..answer
                });
            }
        }
    }

    /// `resume`: ends a suspension, for the machine that has this key and for
    /// no other.
    pub fn resume(&mut self, actor: ObjectId, node: Uuid, key: &KeyHash) -> Result<u64, Error> {
        let id = node_object(node).ok_or(Error::Unknown)?;
        let until = self.outside.now().after(SET_LIMIT);
        self.ready(until)?;
        // What was decided of it before comes first.
        if self
            .rows
            .find(&node)
            .is_some_and(|(_, row)| row.pending.is_some())
        {
            self.settle(&node, until)?;
            self.ready(until)?;
        }
        let tree = self.tree()?;
        let papers = self.papers.as_ref().ok_or(NotSent::NotNow)?;
        let is_suspended = match look::principal(tree.records, &id)? {
            At::Absent | At::Other => return Err(Error::Unknown),
            At::Removed => return Err(Error::Removed),
            At::Principal(found, _) => match look::standing(&found) {
                Some(Standing::Suspended) => true,
                Some(Standing::Active) => false,
                _ => return Err(Error::NotSuspended),
            },
        };
        let all = look::certificates(tree.records, &papers.id)?;
        let Some((n, was)) = self.rows.find(&node) else {
            // The store was lost. The node's next request shows its key.
            return Err(if is_suspended {
                Error::UnknownKey
            } else {
                Error::NotSuspended
            });
        };
        let was = was.clone();
        let mut history = was.history.clone();
        if is_suspended != history.suspended.is_some() {
            // The tree says it, whatever this registry has decided.
            history.suspended = is_suspended.then_some(crate::history::Suspension::TWO_MACHINES);
            history.bound &= !is_suspended;
        }
        let history = history.resume(key).map_err(|e| match e {
            ResumeError::NotSuspended => Error::NotSuspended,
            ResumeError::UnknownKey => Error::UnknownKey,
        })?;
        // The registry keeps the certificate if it is that key's, and counts.
        let certificate = was.certificate.clone().filter(|der| {
            let certificate = aspis_x509::Certificate::decode(der).ok();
            let path = certificate.and_then(|c| look::path_of(&c, &papers.id));
            let it = |listed: &Listed| Some(listed.path) == path && listed.key == *key;
            all.iter().any(it)
        });
        let row = Row {
            history,
            certificate,
            pending: Some(Pending::RESUMPTION),
            chosen_by: Some(actor),
            ..was.clone()
        };
        self.save(n, row).map_err(|e| match e {
            NotStored::No => Error::NotNow(WaitsFor::STORAGE),
            NotStored::Unknown => Error::Unfinished,
        })?;
        // It has the actor and the line for the log in it, since the registry
        // may only get this done later, by itself.
        match self.settle(&node, until) {
            Ok(Settled::Recorded(epoch)) => Ok(epoch),
            Ok(Settled::Dropped) => Err(Error::Removed),
            Err(e @ (NotSent::Unsigned(_) | NotSent::Unknown)) => Err(e.into()),
            // Nothing was changed, so nothing stays decided. If this isn't
            // stored either, the registry tries it again by itself.
            Err(e) => match self.save(n, was) {
                Ok(()) => Err(e.into()),
                Err(_) => Err(Error::Unfinished),
            },
        }
    }

    // ---- What only reads --------------------------------------------------------

    /// `nodes`: a page of the realm's nodes, from after one on, and whether
    /// others follow.
    pub fn nodes(
        &mut self,
        after: Option<Uuid>,
    ) -> Result<(u64, Vec<NodeRow<'static>>, bool), Error> {
        self.ready_to_read()?;
        let tree = self.tree()?;
        let mut nodes = look::nodes(tree.records, after)?;
        let has_more = nodes.len() > consts::MAX_PAGE as usize;
        nodes.truncate(consts::MAX_PAGE as usize);
        let listed = self.listed(tree)?;
        let rows = nodes.iter().map(|(node, record, _)| {
            let row = self.rows.find(node).map(|(_, row)| row);
            node_row(*node, record, row, &listed)
        });
        Ok((
            tree.epoch,
            rows.collect::<Option<_>>().ok_or(Error::Internal)?,
            has_more,
        ))
    }

    /// `node`: one node, with its keys.
    pub fn node(&mut self, node: Uuid) -> Result<(u64, NodeDetail<'static>), Error> {
        self.ready_to_read()?;
        let id = node_object(node).ok_or(Error::Unknown)?;
        let tree = self.tree()?;
        let record = match look::principal(tree.records, &id)? {
            At::Absent | At::Other => return Err(Error::Unknown),
            At::Removed => return Err(Error::Removed),
            At::Principal(record, _) => record,
        };
        let row = self.rows.find(&node).map(|(_, row)| row.clone());
        let listed = self.listed(tree)?;
        let shown = node_row(node, &record, row.as_ref(), &listed).ok_or(Error::Unknown)?;
        let row = row.unwrap_or_else(|| Row::new(node));
        let newest = row.history.newest().map(|newest| newest.key);
        let write = |known| rows::owned_key(known, newest);
        let is_suspended = shown.state == NodeState::SUSPENDED;
        let detail = NodeDetail {
            row: shown,
            why: row.history.suspended.filter(|_| is_suspended),
            keys: Seq::Owned(row.history.keys.iter().map(write).collect()),
            others: Seq::Owned(row.history.others.iter().map(write).collect()),
            bound: row.history.bound,
            boots: row.history.boots,
            former: row.former.map(|former| types::FormerNode {
                node: former.node.octets(),
                proved: former.proved,
                said: date(former.said),
            }),
            unknown_: Unknown::default(),
        };
        Ok((tree.epoch, detail))
    }

    /// `passed_on`: the grants that this principal gave and that still hold.
    pub fn passed_on(&mut self, principal: ObjectId, after: Option<Path>) -> Result<Passed, Error> {
        self.ready_to_read()?;
        let date = self.outside.date();
        let tree = self.tree()?;
        let under = all_grants()?;
        let after = after.filter(|after| under.covers(after));
        let mut found = Vec::new();
        let (mut looked, mut last, mut has_more) = (0, after, false);
        tree.records
            .walk(under, after, &mut |place| {
                if found.len() == consts::MAX_GRANTS as usize || looked == PAGE_LOOKS {
                    has_more = true;
                    return ControlFlow::Break(());
                }
                looked += 1;
                last = Some(place.prefix().last());
                if let Some((path, grant)) = is_grant_of(&place, &[principal])
                    && !grant.expires.as_ref().is_some_and(|end| is_over(end, date))
                {
                    found.push(Given {
                        grant: Array(Seq::Owned(path.octets().to_vec())),
                        object: grant.object,
                        grantee: grant.grantee,
                        expires: grant.expires.map(|end| Date {
                            seconds: end.seconds,
                            nanos: end.nanos,
                        }),
                    });
                }
                ControlFlow::Continue(())
            })
            .map_err(|_| Error::Internal)?;
        Ok(Passed {
            epoch: tree.epoch,
            rows: found,
            next: last.filter(|_| has_more),
        })
    }

    /// `addresses`: where the realm's active nodes may be reached, as far as
    /// they said so.
    pub fn addresses(&mut self, after: Option<Uuid>) -> Result<(Vec<Peer<'static>>, bool), Error> {
        self.ready_to_read()?;
        let nodes = look::nodes(self.tree()?.records, after)?;
        let peers = nodes.iter().filter_map(|(node, record, _)| {
            let (_, row) = self.rows.find(node)?;
            let is_active = look::standing(record) == Some(Standing::Active);
            if !is_active || row.addresses.is_empty() {
                return None;
            }
            Some(Peer {
                node: node.octets(),
                name: owned_name(record),
                addresses: Seq::Owned(row.addresses.iter().map(rows::owned_address).collect()),
                unknown_: Unknown::default(),
            })
        });
        let most = consts::MAX_PAGE as usize;
        let mut peers: Vec<_> = peers.take(most + 1).collect();
        let has_more = peers.len() > most;
        peers.truncate(most);
        Ok((peers, has_more))
    }

    // ---- What it does by itself -------------------------------------------------

    /// Deletes the approvals that ended a week ago. Until then the node hears
    /// that its approval ended.
    pub(crate) fn end_approvals(&mut self, until: Time) -> Result<(), NotSent> {
        for _ in 0..LOOKS {
            if !self.catch_up(until) {
                return Err(NotSent::NotNow);
            }
            let Some(date) = self.outside.date() else {
                return Ok(());
            };
            let tree = self.tree()?;
            let is_old = |end: UnixTime| end.seconds().saturating_add(KEPT) <= date;
            let mut changes = Vec::new();
            for (node, record, path) in look::nodes(tree.records, None)? {
                let Some(Standing::Admitted(Some(end))) = look::standing(&record) else {
                    continue;
                };
                if is_old(end)
                    && let Some(id) = node_object(node)
                    && let At::Principal(_, was) = look::principal(tree.records, &id)?
                {
                    changes.push(Change::Delete { path, was });
                }
            }
            let count = changes.len();
            if count == 0 {
                return Ok(());
            }
            let next = tree.epoch.checked_add(1).ok_or(NotSent::Damaged)?;
            let sent = self.send(&Set::new(changes, next, None), until);
            if let Ok(Sent::Made(_)) | Err(NotSent::Unsigned(_)) = sent {
                self.outside.note(Note::Ended(count));
            }
            if let Sent::Made(_) = sent? {
                return Ok(());
            }
        }
        Err(NotSent::Others)
    }

    // ---- How --------------------------------------------------------------------

    /// Works a set out, hands it in, and does both again if another came
    /// first. It gives the epoch and the plan's answer.
    fn change<T>(
        &mut self,
        actor: ObjectId,
        mut plan: impl FnMut(&dyn Records, Option<i64>) -> Result<Plan<T>, Error>,
    ) -> Result<(u64, T), Error> {
        let until = self.outside.now().after(SET_LIMIT);
        for _ in 0..LOOKS {
            self.ready(until)?;
            let date = self.outside.date();
            let Epoch { records, epoch } = self.tree()?;
            let plan = plan(records, date)?;
            if plan.changes.is_empty() {
                return Ok((epoch, plan.answer));
            }
            let next = epoch.checked_add(1).ok_or(Error::Internal)?;
            let set = Set::new(plan.changes, next, Some(actor));
            match self.send(&set, until) {
                Ok(Sent::Made(epoch)) => return Ok((epoch, plan.answer)),
                Ok(Sent::Moved) => {}
                Err(e) => {
                    self.trouble(e);
                    return Err(e.into());
                }
            }
        }
        Err(Error::NotNow(WaitsFor::OTHERS))
    }

    /// Whether anything can be decided.
    fn ready(&mut self, until: Time) -> Result<(), Error> {
        if !self.serves() {
            return Err(Error::NotNow(WaitsFor::START));
        }
        if !self.catch_up(until) {
            return Err(Error::NotNow(WaitsFor::AUTHORIZATION));
        }
        Ok(())
    }

    fn ready_to_read(&mut self) -> Result<(), Error> {
        let until = self.outside.now().after(SET_LIMIT);
        self.ready(until)
    }

    /// Every certificate of a node, and the founding node's first one.
    fn listed(&self, tree: Epoch<'_>) -> Result<Vec<Listed>, Error> {
        let papers = self.papers.as_ref().ok_or(NotSent::NotNow)?;
        let mut listed = look::certificates(tree.records, &papers.id)?;
        if let Some(own) = node_object(self.realm.node) {
            listed.extend(look::certificates(tree.records, &own)?);
        }
        Ok(listed)
    }
}

/// Whether the tree has the change, or will as soon as it is signed.
fn is_done<T>(done: &Result<T, Error>) -> bool {
    matches!(done, Ok(_) | Err(Error::Unsigned(_)))
}

/// Refuses a set that leaves the realm without an administrator who can act.
/// **If it has none before the set, the set takes none away,** and an account
/// can still be removed.
fn keeps_one(tree: &dyn Records, changes: &[Change]) -> Result<(), Error> {
    let changes: Vec<_> = changes.iter().map(Change::over).collect();
    if keeps_an_administrator(tree, &changes) == Ok(true) {
        return Ok(());
    }
    match administrators::active(tree, 1) {
        Ok(who) if !who.is_empty() => Err(Error::LastAdministrator),
        Err(aspis_policy::No::Damaged) => Err(Error::Internal),
        _ => Ok(()),
    }
}

/// Whether the ceremony made this object for the realm itself.
fn is_founders(realm: &ObjectId, id: &ObjectId) -> bool {
    let numbers = realm.sequence()..realm.sequence().saturating_add(FOUNDERS);
    id.authority() == realm.authority() && numbers.contains(&id.sequence())
}

fn all_grants() -> Result<Prefix, Error> {
    let first = Path::new(GRANTS, [0; 32]);
    let all = first.and_then(|path| Prefix::new(&path, 8));
    all.ok_or(Error::Internal)
}

/// The grant at this place, if one of these principals gave it.
fn is_grant_of<'a>(place: &Place<'a>, issuers: &[ObjectId]) -> Option<(Path, record::Grant<'a>)> {
    let Place::Record { path, octets } = place else {
        return None;
    };
    match check(path, octets) {
        Ok(Entry::Grant(grant)) if issuers.iter().any(|id| id.octets() == grant.issuer) => {
            Some((*path, grant))
        }
        _ => None,
    }
}

fn is_over(end: &record::Date, date: Option<i64>) -> bool {
    date.is_some_and(|date| end.seconds <= date)
}

/// How many grants these principals gave. One that has expired counts until it
/// is gone.
fn given_by(tree: &dyn Records, issuers: &[ObjectId]) -> Result<usize, Error> {
    let mut count = 0;
    look::walk(tree, all_grants()?, None, &mut |place| {
        count += usize::from(is_grant_of(&place, issuers).is_some());
        ControlFlow::Continue(())
    })?;
    Ok(count)
}

fn date(time: UnixTime) -> Date {
    Date {
        seconds: time.seconds(),
        nanos: 0,
    }
}

fn owned_name(record: &PrincipalRecord<'_>) -> Option<Str<'static>> {
    let name = record.name.as_deref()?;
    Some(Str::Owned(name.into()))
}

/// A node's line in the list. None if its state isn't one that there is.
fn node_row(
    node: Uuid,
    record: &PrincipalRecord<'_>,
    row: Option<&Row>,
    listed: &[Listed],
) -> Option<NodeRow<'static>> {
    let (state, ends) = match look::standing(record)? {
        Standing::Admitted(end) => (NodeState::ADMITTED, end),
        Standing::Active => (NodeState::ACTIVE, None),
        Standing::Suspended => (NodeState::SUSPENDED, None),
    };
    let own = listed.iter().filter(|l| l.principal == record.principal);
    let certificate = own.map(|listed| listed.not_after).max();
    let history = row.map(|row| row.history.clone()).unwrap_or_default();
    Some(NodeRow {
        node: node.octets(),
        name: owned_name(record),
        state,
        ends: ends.map(date),
        certificate_ends: certificate.map(|seconds| Date { seconds, nanos: 0 }),
        returns: history.returns,
        returned: history.returned.map(date),
        warning: history.warning,
        warned: history.warned.map(date),
        unknown_: Unknown::default(),
    })
}
