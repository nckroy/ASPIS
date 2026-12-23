// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Step 7: the root key is saved, read back, compared with the one in the
//! key service's memory, and erased there. **All of it comes before the
//! realm exists.** A crash after the commit could otherwise leave a realm
//! whose root key nobody can open.

use super::{
    cx::Cx,
    end::{Awaited, Service, Stop},
    limits::TRIES,
};
use crate::{
    disk::{Area, Body, RecoveryKey},
    world::{PIECE, Point, RootError, World},
};

/// **The proof that the root key's file and its recovery key were read back
/// from the disk, that they open the key, and that the key service has erased
/// it.** Only [`save`] makes one, and nothing is handed in without one.
pub(super) struct Erased(());

/// Step 7. If the disk gives back something else, the key is encrypted anew
/// and written again, 3 times in all.
pub(super) fn save<W: World>(cx: &mut Cx<'_, W>) -> Result<Erased, Stop> {
    for _ in 0..TRIES {
        let Some((length, recovery)) = keep(cx)? else {
            cx.log(format_args!(
                "the disk didn't give back the root key's file, which is written anew"
            ));
            continue;
        };
        let checked = root(cx, |w, until| w.check(length, &recovery, until))?;
        match checked {
            Ok(()) => {}
            Err(RootError::BadFile | RootError::OutOfOrder { .. }) => continue,
            Err(error) => return Err(Stop::Root(error)),
        }
        root(cx, |w, until| w.end(until))?.map_err(Stop::Root)?;
        cx.log(format_args!(
            "the root key is saved, was read back, and is erased from memory"
        ));
        return Ok(Erased(()));
    }
    Err(Stop::NotKept)
}

/// A call about the root key, which is made again while the key service says
/// "not now".
pub(super) fn root<W: World, T>(
    cx: &mut Cx<'_, W>,
    mut call: impl FnMut(&mut W, crate::world::Time) -> Result<T, RootError>,
) -> Result<Result<T, RootError>, Stop> {
    let until = cx.until(cx.limits.call)?;
    let done = cx.wait(Point::Keys, until, |cx| {
        let done = cx.call_before(Service::Keys, until, &mut call)?;
        match done {
            Err(RootError::NotNow(_)) => Ok(None),
            done => Ok(Some(done)),
        }
    })?;
    done.ok_or(Stop::Late(Awaited::Change))
}

/// Encrypts the key, writes the file and the recovery key, opens the disk
/// again, and stages what comes back. It gives the file's length and the
/// recovery key **as they were read,** or None if the disk failed or gave
/// back something else.
fn keep<W: World>(cx: &mut Cx<'_, W>) -> Result<Option<(u16, RecoveryKey)>, Stop> {
    root(cx, |w, until| w.seal(until))?.map_err(Stop::Root)?;
    let file = root(cx, |w, until| w.sealed(until))?.map_err(Stop::Root)?;
    let recovery = root(cx, |w, until| w.recovery(until))?.map_err(Stop::Root)?;
    let file = Body::of_file(&file);
    let Some(recovery) = Body::of_recovery_key(&recovery) else {
        return Err(Stop::Root(RootError::NotSealed));
    };
    let is_written = cx.write(Area::RootFile, &file)?.is_ok()
        && cx.write(Area::RecoveryKey, &recovery)?.is_ok()
        && cx.flush()?.is_ok()
        && cx.open_again()?.is_ok();
    drop((file, recovery));
    if !is_written {
        return Ok(None);
    }
    staged(cx)
}

/// Reads the saved file and its recovery key, and stages the file in the key
/// service. None if the disk doesn't have both.
pub(super) fn staged<W: World>(cx: &mut Cx<'_, W>) -> Result<Option<(u16, RecoveryKey)>, Stop> {
    let (Ok(Some(file)), Ok(Some(recovery))) =
        (cx.read(Area::RootFile)?, cx.read(Area::RecoveryKey)?)
    else {
        return Ok(None);
    };
    let (Some(recovery), Ok(length)) = (
        recovery.as_recovery_key(),
        // The area has 4,096 octets.
        u16::try_from(file.octets().len()),
    ) else {
        return Ok(None);
    };
    let offsets = (0..length).step_by(PIECE);
    for (offset, piece) in offsets.zip(file.octets().chunks(PIECE)) {
        let filled = root(cx, |w, until| w.fill(offset, piece, until))?;
        match filled {
            Ok(()) => {}
            // It is longer than any root key's file.
            Err(RootError::OutOfOrder { .. }) => return Ok(None),
            Err(error) => return Err(Stop::Root(error)),
        }
    }
    Ok(Some((length, recovery)))
}
