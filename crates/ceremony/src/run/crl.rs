// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A session that renews the realm's revocation list (CRL): the saved root
//! key is opened, signs a new list with the revocations of the old one, and
//! is erased. It makes no key and changes no record. The node keeps the
//! emergency key that it has.

use aspis_x509::{
    Crl, Validity,
    crl::{CrlSpec, Revocation},
};

use super::{
    cx::Cx,
    end::{Awaited, Stop},
    keys::decoded,
    look::{Waits, goes_on, late},
    save::{root, staged},
    sign::by_root,
    standing::Standing,
};
use crate::{
    certificates::{CRL_LIFE, Error},
    world::{Point, RootError, World},
};

/// Opens the saved root key, and compares it with the realm's root
/// certificate. A file of another realm's is refused before anything is
/// signed.
pub(super) fn open<W: World>(cx: &mut Cx<'_, W>, standing: &Standing) -> Result<(), Stop> {
    let until = cx.until(cx.limits.key)?;
    let mut told: Option<Waits> = None;
    let opened = cx.wait(Point::Keys, until, |cx| {
        let opened = match staged(cx) {
            Ok(Err(why)) => return Err(why),
            Ok(Ok((length, recovery))) => root(cx, |w, until| w.open(length, &recovery, until))?,
            // The staging area is an earlier client's.
            Err(Stop::Root(RootError::Busy)) => Err(RootError::Busy),
            Err(stop) => return Err(stop),
        };
        match opened {
            Ok(public) => Ok(Some(public.public_key)),
            Err(RootError::Busy) => {
                let status = cx.key_status()?;
                goes_on(cx, &status, &mut told)?;
                Ok(None)
            }
            Err(error) => Err(Stop::Root(error)),
        }
    })?;
    let public = opened.ok_or_else(|| late(Awaited::Change, told))?;
    if decoded(&public)? == *standing.anchor.key() {
        Ok(())
    } else {
        Err(Stop::OtherRootKey)
    }
}

/// Makes the list. If the machine was resumed, the root key is gone, and is
/// opened once more.
pub(super) fn sign<W: World>(
    cx: &mut Cx<'_, W>,
    standing: &Standing,
    number: u64,
) -> Result<Crl, Stop> {
    let crl = match list(cx, standing, number) {
        Err(Stop::Root(RootError::NoRoot)) => {
            cx.log(format_args!(
                "the root key is gone, and is opened once more"
            ));
            open(cx, standing)?;
            list(cx, standing, number)
        }
        done => done,
    }?;
    root(cx, |w, until| w.end(until))?.map_err(Stop::Root)?;
    Ok(crl)
}

fn list<W: World>(cx: &mut Cx<'_, W>, standing: &Standing, number: u64) -> Result<Crl, Stop> {
    let bad = |e: Error| Stop::Certificate(e);
    let old = standing.crl.clone().verify(&standing.anchor);
    let old = old.map_err(|e| bad(e.into()))?;
    let revocations: &[Revocation] = old.revocations();
    let now = cx.unix_time()?;
    let unsigned = CrlSpec {
        anchor: &standing.anchor,
        number,
        updates: Validity::issued(now, CRL_LIFE).map_err(|e| bad(e.into()))?,
        revocations,
    }
    .unsigned()
    .map_err(|e| bad(e.into()))?;
    by_root(cx, &unsigned)
}
