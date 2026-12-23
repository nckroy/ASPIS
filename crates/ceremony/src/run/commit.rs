// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Step 9: the authorization service stores the realm, or its new revocation
//! list (CRL). **After the first call nobody turns away:** whatever the
//! answer is, or if there is none, the run finds out what became of it.

use aspis_interfaces::aspis::authz::v1::types as authz;
use aspis_object_id::ObjectId;

use super::{
    clock::Confirmed,
    cx::Cx,
    end::{Known, Service, Stop},
    keys::Stored,
    limits::TRIES,
    look::Looked,
    save::Erased,
};
use crate::{
    genesis::Genesis,
    world::{AuthzStatus, KeyStatus, Newest, Point, SetError, Time, World},
};

/// Something that a run stopped at, with what it knows of the realm.
pub(super) struct Halt {
    pub why: Stop,
    pub realm: Known,
}

/// Why nothing is handed in yet, or never will be.
fn not_made(why: Stop) -> Halt {
    Halt {
        why,
        realm: Known::NotMade,
    }
}

/// What must hold just before the first `found`: the clock is as it was
/// confirmed, the node is the same one, it has the emergency key whose secret
/// was saved, and its key table is as this run left it.
pub(super) fn ready<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
    confirmed: &Confirmed,
    stored: &Stored,
    erased: &Erased,
) -> Result<(), Stop> {
    confirmed.check(cx)?;
    // With another one, or none, nobody could open the copies that this node
    // makes for the realm's administrators, and nobody would know.
    if is_same_node(cx, looked)?.emergency != Some(*erased.emergency()) {
        return Err(Stop::OtherEmergency);
    }
    stored.check(cx)
}

/// What the key service says, if it serves the node that the answers were for.
pub(super) fn is_same_node<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
) -> Result<KeyStatus, Stop> {
    let status = cx.key_status()?;
    if status.phase != aspis_interfaces::aspis::keys::manage::v1::types::Phase::SERVING {
        return Err(Stop::KeysStopped(status.problem));
    }
    if status.node == Some(looked.node) {
        Ok(status)
    } else {
        Err(Stop::OtherNode)
    }
}

/// How a call to store something ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Became {
    /// It is stored.
    Stored,
    /// It isn't, and it may be tried again.
    NotStored,
}

/// Hands the realm in, 3 times at most. `_` proves that its root key is
/// saved.
pub(super) fn found<W: World>(
    cx: &mut Cx<'_, W>,
    realm: &ObjectId,
    genesis: &Genesis,
    actor: &ObjectId,
    _: &Erased,
) -> Result<(), Halt> {
    // The run's own limit ends here.
    cx.deadline = cx.w.now().after(cx.limits.after_found());
    let in_doubt = |why| Halt {
        why,
        realm: Known::InDoubt(*realm),
    };
    for _ in 0..TRIES {
        let until = cx.until(cx.limits.commit).map_err(not_made)?;
        let found = cx.w.found(realm, genesis, actor, until);
        match found {
            // It is stored, and only its signature is missing. **That is no
            // refusal.**
            Ok(_) | Err(SetError::Unsigned(_)) => return Ok(()),
            // A repeat of one whose answer was lost finds the realm there.
            Err(
                SetError::NoAnswer | SetError::Unfinished | SetError::Sealed | SetError::NotNow(_),
            ) => {}
            Err(error) => return Err(not_made(Stop::Refused(error))),
        }
        let became = became(cx, |status| match (status.phase, status.realm) {
            (authz::Phase::NO_REALM, _) => Ok(Became::NotStored),
            (authz::Phase::SERVING | authz::Phase::UNSIGNED, Some(there)) => {
                if there == *realm {
                    Ok(Became::Stored)
                } else {
                    Err(Stop::OtherRealm(Some(there)))
                }
            }
            _ => Err(not_known(status)),
        });
        match became {
            Ok(Became::Stored) => return Ok(()),
            Ok(Became::NotStored) => cx.rest(Point::Authz),
            // Only a service that serves another realm says that this one
            // isn't there.
            Err(why @ Stop::OtherRealm(_)) => return Err(not_made(why)),
            Err(why) if why == Stop::Restored(Some(*realm)) => {
                return Err(Halt {
                    why,
                    realm: Known::There(*realm),
                });
            }
            Err(why) => return Err(in_doubt(why)),
        }
    }
    Err(not_made(Stop::NotStored))
}

/// Hands a CRL of this number in, 3 times at most.
pub(super) fn set_crl<W: World>(cx: &mut Cx<'_, W>, crl: &[u8], number: u64) -> Result<(), Stop> {
    cx.deadline = cx.w.now().after(cx.limits.after_found());
    for _ in 0..TRIES {
        let until = cx.until(cx.limits.commit)?;
        match cx.w.set_crl(crl, until) {
            Ok(_) | Err(SetError::Unsigned(_)) => return Ok(()),
            Err(SetError::NoAnswer | SetError::Unfinished | SetError::NotNow(_)) => {}
            // A repeat of one whose answer was lost isn't newer.
            Err(SetError::Invalid {
                why: authz::Why::NOT_NEWER,
                ..
            }) => {}
            Err(error) => return Err(Stop::Refused(error)),
        }
        let became = became(cx, |status| match status.phase {
            // Exactly this one: a higher number is no list of this run's.
            authz::Phase::SERVING | authz::Phase::UNSIGNED if status.crl_number == number => {
                Ok(Became::Stored)
            }
            authz::Phase::SERVING | authz::Phase::UNSIGNED => Ok(Became::NotStored),
            // Its numbers count for nothing then.
            _ => Err(not_known(status)),
        })?;
        if became == Became::Stored {
            return Ok(());
        }
        cx.rest(Point::Authz);
    }
    Err(Stop::NotStored)
}

/// Why this status says nothing of what became of a call: what is on the disk
/// can't be read, or isn't used.
fn not_known(status: &AuthzStatus) -> Stop {
    match status.phase {
        authz::Phase::DAMAGED => Stop::Damaged,
        authz::Phase::RESTORED => Stop::Restored(status.realm),
        phase => Stop::Phase(phase.0),
    }
}

/// Waits until the service knows what became of the last call, and says it.
fn became<W: World>(
    cx: &mut Cx<'_, W>,
    says: impl Fn(&AuthzStatus) -> Result<Became, Stop>,
) -> Result<Became, Stop> {
    let until = cx.until(cx.limits.call)?;
    let mut last = None;
    let known = cx.wait(Point::Authz, until, |cx| {
        let status = cx.call_before(Service::Authz, until, |w, until| w.authz_status(until))?;
        let status = status.map_err(|_| Stop::Silent(Service::Authz))?;
        if status.phase == authz::Phase::STARTING {
            return Ok(None);
        }
        last = Some(says(&status)?);
        Ok(last)
    })?;
    known.ok_or(Stop::Late(super::end::Awaited::Authz))
}

/// Waits for a signed root with nothing newer behind it. None if there is
/// none in time: the service goes on trying.
pub(super) fn signed<W: World>(cx: &mut Cx<'_, W>) -> Result<Option<Newest>, Stop> {
    let until: Time = cx.until(cx.limits.signature)?;
    cx.wait(Point::Authz, until, |cx| {
        let newest = cx.call_before(Service::Authz, until, |w, until| w.newest(until))?;
        // It is starting, or it is another error that a later try may not
        // have. The limit ends it.
        Ok(newest
            .ok()
            .filter(|newest| newest.current && newest.root.is_some()))
    })
}
