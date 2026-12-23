// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Step 7: the root key is saved, read back, compared with the one in the
//! key service's memory, and erased there. **All of it comes before the
//! realm exists.** A crash after the commit could otherwise leave a realm
//! whose root key nobody can open.
//!
//! **It is written only where question 7 was asked about.** An hour may have
//! passed since, and another disk may be there now, with the only root key of
//! another realm. So the run looks before each of its two writes ([`Held`]).

use alloc::{vec, vec::Vec};

use aspis_crypto::{Zeroizing, hash::sha3_256};

use super::{
    cx::Cx,
    end::{Awaited, Saved, Service, Stop},
    limits::TRIES,
    look::Looked,
};
use crate::{
    disk::{Area, Body, Disk, DiskError, RecoveryKey, SECTOR},
    world::{EmergencyDigest, PIECE, Point, RootError, World},
};

/// **The proof that the root key's file and its recovery key were read back
/// from the disk, that they open the key, and that the key service has erased
/// it.** Only [`save`] makes one, and nothing is handed in without one.
///
/// The key service has kept the emergency public key of that root key, for as
/// long as it runs. Its secret half was read back with the root key.
pub(super) struct Erased {
    emergency: EmergencyDigest,
}

impl Erased {
    /// Which emergency key the file that was saved can open copies for.
    pub fn emergency(&self) -> &EmergencyDigest {
        &self.emergency
    }
}

/// Step 7. If the disk doesn't give the key back, it is encrypted anew and
/// written again, 3 times in all. `emergency` is what `make` said of the key.
pub(super) fn save<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
    emergency: EmergencyDigest,
) -> Result<Erased, Stop> {
    let mut held = Held::new(looked);
    for _ in 0..TRIES {
        let Some((length, recovery)) = keep(cx, &mut held)? else {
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
        return Ok(Erased { emergency });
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
fn keep<W: World>(cx: &mut Cx<'_, W>, held: &mut Held) -> Result<Option<(u16, RecoveryKey)>, Stop> {
    root(cx, |w, until| w.seal(until))?.map_err(Stop::Root)?;
    let file = root(cx, |w, until| w.sealed(until))?.map_err(Stop::Root)?;
    let recovery = root(cx, |w, until| w.recovery(until))?.map_err(Stop::Root)?;
    let file = Body::of_file(&file);
    let Some(recovery) = Body::of_recovery_key(&recovery) else {
        return Err(Stop::Root(RootError::NotSealed));
    };
    // The recovery key goes last, and only where the whole file is. So no
    // disk but the one that is read back has both.
    let is_written = cx.open_again()?.is_ok()
        && held.write(cx, Area::RootFile, &file)?
        && held.write(cx, Area::RecoveryKey, &recovery)?
        && cx.flush()?.is_ok()
        && cx.open_again()?.is_ok();
    drop((file, recovery));
    if !is_written {
        return Ok(None);
    }
    Ok(staged(cx)?.ok())
}

/// The two areas that this step writes, in the disk's order.
const AREAS: [Area; 2] = [Area::RootFile, Area::RecoveryKey];

// They follow each other, so a sector's place in `Held::sectors` is its
// distance from the first.
const _: () = {
    let file = Area::RootFile;
    assert!(file.first() + file.sectors() == Area::RecoveryKey.first());
};

/// **What the disk must still hold in the two areas:** first what question 7
/// showed, and then what this run has written. A disk that holds anything
/// else is another one, or one that loses what it is given. Nothing is
/// written to it.
struct Held {
    /// The digests that question 7 showed, each None for zeros.
    shown: [Option<[u8; 32]>; 2],
    /// The hashes that each sector of the two areas may have. Empty before
    /// the first look. A sector has more than one if nobody knows whether a
    /// write of it was done.
    sectors: Vec<Vec<[u8; 32]>>,
}

impl Held {
    fn new(looked: &Looked) -> Self {
        Self {
            shown: [looked.root_file, looked.recovery_key],
            sectors: Vec::new(),
        }
    }

    /// Writes one of the areas, if it is still the same disk. False if the
    /// disk failed.
    fn write<W: World>(
        &mut self,
        cx: &mut Cx<'_, W>,
        area: Area,
        body: &Body,
    ) -> Result<bool, Stop> {
        if !self.is_same(cx)? {
            return Ok(false);
        }
        let mut noted = Noted {
            disk: cx.drive()?,
            held: self,
        };
        Ok(crate::disk::write(&mut noted, area, body).is_ok())
    }

    /// False if the disk doesn't answer. If it is another one, the run stops.
    fn is_same<W: World>(&mut self, cx: &mut Cx<'_, W>) -> Result<bool, Stop> {
        let is_first = self.sectors.is_empty();
        let mut there = Vec::new();
        for (area, shown) in AREAS.into_iter().zip(self.shown) {
            let mut octets = Zeroizing::new(vec![0; area.sectors() as usize * SECTOR]);
            if cx.drive()?.read(area.first(), &mut octets).is_err() {
                return Ok(false);
            }
            // As `disk::digest` gives it.
            let is_zero = octets.iter().all(|octet| *octet == 0);
            let digest = (!is_zero).then(|| sha3_256(&octets));
            if is_first && digest != shown {
                return Err(Stop::OtherDisk);
            }
            there.extend(octets.chunks(SECTOR).map(sha3_256));
        }
        if is_first {
            self.sectors = there.into_iter().map(|hash| vec![hash]).collect();
            return Ok(true);
        }
        let mut both = self.sectors.iter().zip(&there);
        if both.all(|(may, hash)| may.contains(hash)) {
            return Ok(true);
        }
        cx.log(format_args!(
            "the root key that this run may have left on a disk belongs to no realm"
        ));
        Err(Stop::OtherDisk)
    }

    /// Notes what was written from sector `first` on, or what may have been.
    fn note(&mut self, first: u32, from: &[u8], is_done: bool) {
        // Nothing before the first of the two areas is written here.
        let at = first.saturating_sub(Area::RootFile.first()) as usize;
        for (may, sector) in self.sectors.iter_mut().skip(at).zip(from.chunks(SECTOR)) {
            if is_done {
                may.clear();
            }
            may.push(sha3_256(sector));
        }
    }
}

/// The disk, with a note of each write.
struct Noted<'a, D> {
    disk: D,
    held: &'a mut Held,
}

impl<D: Disk> Disk for Noted<'_, D> {
    type Error = D::Error;

    fn read(&mut self, first: u32, to: &mut [u8]) -> Result<(), D::Error> {
        self.disk.read(first, to)
    }

    fn write(&mut self, first: u32, from: &[u8]) -> Result<(), D::Error> {
        let done = self.disk.write(first, from);
        self.held.note(first, from, done.is_ok());
        done
    }
}

/// Reads the saved file and its recovery key, and stages the file in the key
/// service. The inner error says why the disk doesn't give both.
pub(super) fn staged<W: World>(
    cx: &mut Cx<'_, W>,
) -> Result<Result<(u16, RecoveryKey), Stop>, Stop> {
    let (file, recovery) = (cx.read(Area::RootFile)?, cx.read(Area::RecoveryKey)?);
    let state = |area: &Result<Option<Body>, DiskError<_>>| match area {
        Ok(Some(_)) => Ok(Saved::There),
        Ok(None) => Ok(Saved::Missing),
        Err(DiskError::Disk(_)) => Err(Stop::Silent(Service::Disk)),
        Err(_) => Ok(Saved::Damaged),
    };
    let (is_file, is_recovery) = match (state(&file), state(&recovery)) {
        (Ok(file), Ok(recovery)) => (file, recovery),
        (Err(silent), _) | (_, Err(silent)) => return Ok(Err(silent)),
    };
    let lacks = |file, recovery| Ok(Err(Stop::NotSaved { file, recovery }));
    let (Ok(Some(file)), Ok(Some(recovery))) = (file, recovery) else {
        return lacks(is_file, is_recovery);
    };
    let Some(recovery) = recovery.as_recovery_key() else {
        return lacks(is_file, Saved::Damaged);
    };
    // The area has 4,096 octets.
    let Ok(length) = u16::try_from(file.octets().len()) else {
        return lacks(Saved::Damaged, is_recovery);
    };
    let offsets = (0..length).step_by(PIECE);
    for (offset, piece) in offsets.zip(file.octets().chunks(PIECE)) {
        let filled = root(cx, |w, until| w.fill(offset, piece, until))?;
        match filled {
            Ok(()) => {}
            // It is longer than any root key's file.
            Err(RootError::OutOfOrder { .. }) => return lacks(Saved::Damaged, is_recovery),
            Err(error) => return Err(Stop::Root(error)),
        }
    }
    Ok(Ok((length, recovery)))
}
