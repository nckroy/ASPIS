// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Step 5: the realm's IDs, then its four keys. The root's is made first,
//! since the key service stores nothing of it. So a failure there leaves
//! nothing.

use alloc::{boxed::Box, vec::Vec};

use aspis_crypto::{composite::CompositeVerifyingKey, hash::sha3_256};
use aspis_object_id::{Counter, ObjectId, Random, Uuid, authority};
use aspis_tree::record::EMERGENCY_KEY_LEN;

use super::{
    cx::Cx,
    end::{Awaited, Service, Stop},
    limits::TRIES,
    look::{goes_on, late},
    save,
};
use crate::{
    certificates::{self, KeySet, Keys},
    ids::{IDS, Ids, RESERVED},
    questions::{Fate, KeyState, Purpose},
    world::{
        EmergencyDigest, EntropyError, KeyError, Point, PublicKey, RootError, RootPublic,
        SequenceError, World,
    },
};

/// The realm's IDs, the ones of its keys, and the emergency key that goes with
/// its root key, each made by this run.
pub(super) struct Made {
    pub ids: Ids,
    pub emergency: EmergencyDigest,
    /// The public key that has this digest, for the realm's record.
    pub emergency_key: Vec<u8>,
    pub stored: Stored,
}

/// The IDs of the keys that the node's key table has.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Stored {
    pub operational: ObjectId,
    pub rpc_ca: ObjectId,
    pub https_ca: ObjectId,
    pub tree: ObjectId,
}

impl Stored {
    /// Whether the key table has these four keys, live, and none of a realm's
    /// beside them. Nothing may have come or gone before the realm is handed
    /// in.
    pub fn check<W: World>(&self, cx: &mut Cx<'_, W>) -> Result<(), Stop> {
        let own = [
            (Purpose::OPERATIONAL, self.operational),
            (Purpose::RPC_CA, self.rpc_ca),
            (Purpose::HTTPS_CA, self.https_ca),
            (Purpose::TREE, self.tree),
        ];
        let rows = cx.rows()?;
        let is_own = |purpose, key| {
            own.iter()
                .any(|own| (Some(own.0), Some(own.1)) == (purpose, key))
        };
        let other = rows.iter().find(|row| {
            row.fate() == Fate::Leftover
                && !(row.state == KeyState::LIVE && is_own(row.purpose, row.key))
        });
        if let Some(row) = other {
            return Err(Stop::Table(Some(*row)));
        }
        let are_there = own.iter().all(|(_, key)| {
            rows.iter()
                .any(|row| row.state == KeyState::LIVE && row.key == Some(*key))
        });
        if are_there {
            Ok(())
        } else {
            Err(Stop::Table(None))
        }
    }
}

/// Step 5. The public keys come beside the rest. The next step takes them,
/// since the six of them, decoded, are 260 KB.
pub(super) fn make<W: World>(cx: &mut Cx<'_, W>, node: Uuid) -> Result<(Made, Keys), Stop> {
    let operational = operational(cx)?;
    let ids = ids(cx, node)?;
    let root = root(cx, &ids.realm)?;
    let emergency_key = emergency(cx, &root)?;
    cx.log(format_args!("the root key is there, and stored nowhere"));
    let mut create = |purpose| create(cx, purpose);
    let stored = Stored {
        operational,
        rpc_ca: create(Purpose::RPC_CA)?,
        https_ca: create(Purpose::HTTPS_CA)?,
        tree: create(Purpose::TREE)?,
    };
    let genesis = public_key(cx, None)?;
    if authority::node(&genesis) != node {
        return Err(Stop::Genesis);
    }
    let mut public = |key| decoded(&*public_key(cx, Some(key))?);
    let keys = Keys::new(KeySet {
        root: decoded(&root.public_key)?,
        rpc_ca: public(&stored.rpc_ca)?,
        https_ca: public(&stored.https_ca)?,
        tree: public(&stored.tree)?,
        node: public(&stored.operational)?,
        genesis: decoded(&genesis)?,
    })
    .map_err(Stop::Certificate)?;
    let made = Made {
        ids,
        emergency: root.emergency,
        emergency_key,
        stored,
    };
    Ok((made, keys))
}

pub(super) fn decoded(key: &PublicKey) -> Result<CompositeVerifyingKey, Stop> {
    let key = CompositeVerifyingKey::from_bytes(key);
    key.map_err(|_| Stop::Certificate(certificates::Error::Key))
}

fn public_key<W: World>(
    cx: &mut Cx<'_, W>,
    key: Option<&ObjectId>,
) -> Result<Box<PublicKey>, Stop> {
    let public = cx.call(Service::Keys, |w, until| w.public_key(key, until))?;
    public.map_err(Stop::Keys)
}

/// The node's operational key, which the key service makes by itself.
fn operational<W: World>(cx: &mut Cx<'_, W>) -> Result<ObjectId, Stop> {
    let until = cx.until(cx.limits.key)?;
    let mut told = None;
    let found = cx.wait(Point::Keys, until, |cx| {
        let rows = cx.rows()?;
        let own = rows
            .iter()
            .find(|row| row.state == KeyState::LIVE && row.purpose == Some(Purpose::OPERATIONAL));
        if own.is_none() {
            searching(cx, &mut told)?;
        }
        Ok(own.and_then(|row| row.key))
    })?;
    found.ok_or_else(|| late(Awaited::Operational, told))
}

/// Stops if the key service makes no more keys in this boot.
fn searching<W: World>(
    cx: &mut Cx<'_, W>,
    told: &mut Option<super::look::Waits>,
) -> Result<(), Stop> {
    let status = cx.key_status()?;
    goes_on(cx, &status, told)?;
    match status.problem {
        Some(problem) => Err(Stop::KeysStopped(Some(problem))),
        None => Ok(()),
    }
}

fn ids<W: World>(cx: &mut Cx<'_, W>, node: Uuid) -> Result<Ids, Stop> {
    let reserved = cx.call(Service::Sequence, |w, until| {
        w.reserve(&node, RESERVED, until)
    })?;
    let (first, last) = reserved.map_err(Stop::Sequence)?;
    // The storage server has recorded it. A block that isn't as asked for, or
    // that begins too low, is refused.
    let bad = Stop::Sequence(SequenceError::Exhausted);
    let count = last.checked_sub(first).ok_or(bad.clone())? + 1;
    for _ in 0..TRIES {
        let pending = Counter::resume(first.checked_sub(1))
            .reserve(count)
            .map_err(|_| bad.clone())?;
        if pending.first() != first || count > u64::from(RESERVED) {
            return Err(bad);
        }
        let random: [[u8; Random::LEN]; IDS] = draw(cx)?;
        if random.contains(&[0; Random::LEN]) {
            // It is one of 2^40, or nobody filled it.
            continue;
        }
        return Ids::make(node, &mut pending.recorded(), &random).ok_or(bad);
    }
    Err(Stop::Zeros)
}

/// `N` arrays of random octets.
pub(super) fn draw<W: World, const N: usize, const M: usize>(
    cx: &mut Cx<'_, W>,
) -> Result<[[u8; N]; M], Stop> {
    let until = cx.until(cx.limits.call)?;
    let mut out = [[0; N]; M];
    let drawn = cx.wait(Point::Keys, until, |cx| {
        let filled = cx.call_before(Service::Entropy, until, |w, until| {
            w.generate(out.as_flattened_mut(), until)
        })?;
        Ok(match filled {
            Ok(()) => Some(()),
            Err(EntropyError::NotYet | EntropyError::NoAnswer) => None,
        })
    })?;
    drawn.ok_or(Stop::Late(Awaited::Entropy))?;
    Ok(out)
}

/// `make` of `aspis.keys.root`. A repeat for the same realm gives the same
/// key, so a lost answer does no harm.
fn root<W: World>(cx: &mut Cx<'_, W>, realm: &ObjectId) -> Result<RootPublic, Stop> {
    let until = cx.until(cx.limits.key)?;
    let mut told = None;
    let made = cx.wait(Point::Keys, until, |cx| {
        let made = cx.call_before(Service::Keys, until, |w, until| {
            w.make(realm, certificates::FIRST, until)
        })?;
        match made {
            Ok(made) => return Ok(Some(made)),
            // An earlier client's session may not be over yet.
            Err(RootError::NoSpare | RootError::NotNow(_) | RootError::Busy) => {}
            Err(error) => return Err(Stop::Root(error)),
        }
        searching(cx, &mut told)?;
        Ok(None)
    })?;
    made.ok_or_else(|| late(Awaited::Spare, told))
}

/// The emergency public key of the root key that `make` gave.
fn emergency<W: World>(cx: &mut Cx<'_, W>, made: &RootPublic) -> Result<Vec<u8>, Stop> {
    let key = save::root(cx, |w, until| w.emergency(until))?.map_err(Stop::Root)?;
    // A record with another one would have every node encrypt its copies to a
    // key that nobody has, or that somebody else has.
    if key.len() == EMERGENCY_KEY_LEN && sha3_256(&key) == made.emergency {
        Ok(key)
    } else {
        Err(Stop::EmergencyKey)
    }
}

/// `create`. If its answer was lost, the key table says what became of it.
/// Step 4 has seen that it had no key for the purpose, so one that is there
/// afterwards is this run's.
fn create<W: World>(cx: &mut Cx<'_, W>, purpose: Purpose) -> Result<ObjectId, Stop> {
    let mut until = cx.until(cx.limits.key)?;
    let mut told = None;
    let mut is_lost = false;
    let made = cx.wait(Point::Keys, until, |cx| {
        if is_lost {
            if cx.w.now() >= until {
                return Err(Stop::Late(Awaited::Change));
            }
            let rows = cx.rows()?;
            let own = rows
                .iter()
                .find(|row| row.state == KeyState::LIVE && row.purpose == Some(purpose));
            if let Some(key) = own.and_then(|row| row.key) {
                return Ok(Some(key));
            }
        }
        let end = cx.call_until(until, Stop::Late(Awaited::Change))?;
        match cx.w.create(purpose, end) {
            Ok(key) => return Ok(Some(key)),
            Err(KeyError::NoSpare | KeyError::NotNow(_)) => {}
            Err(KeyError::Unfinished | KeyError::NoAnswer) => {
                if !is_lost {
                    // From here on it is a wait for what became of it.
                    until = cx.until(cx.limits.call)?;
                }
                is_lost = true;
            }
            // The next look finds it in the key table.
            Err(KeyError::Exists(_)) if is_lost => {}
            Err(KeyError::Exists(key)) => return Err(Stop::Exists(key)),
            Err(error) => return Err(Stop::Keys(error)),
        }
        searching(cx, &mut told)?;
        Ok(None)
    })?;
    made.ok_or_else(|| late(Awaited::Spare, told))
}
