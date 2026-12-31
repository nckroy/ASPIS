// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! What the update program does (ADR 0111, rule 6): it keeps the system that runs,
//! if that is on trial and works.
//!
//! - [`on_trial`] says whether it is on trial, from what the loader left.
//! - [`keep`] makes it the normal one. Whoever calls it knows that the node works
//!   (rule 7).
//!
//! **The board's bootloader chooses between two systems,** a and b, by a file
//! `autoboot.txt` on its first partition. The file is one sector, and has one of two
//! texts ([`System::text`]). So another choice is a write of one sector, and there is
//! no code for a file system here.
//!
//! **Nothing but that sector is ever written,** and only if it has, octet for octet,
//! the text that names the other system. A card that somebody laid out in another
//! way, or whose file somebody edited, stays as it is.

#![no_std]
#![forbid(unsafe_code)]

use core::fmt;

use aspis_storage::disk::{BlockSession, Failed};
use bootinfo::StartedSystem;

/// The sector of `autoboot.txt`: the first file of the first partition, on a card as
/// ADR 0111 has it.
pub const CHOICE: u64 = 4_099;

/// A sector, in octets.
pub const SECTOR: usize = 512;
type Sector = [u8; SECTOR];

/// How often [`keep`] tries, if the disk's driver fails or starts anew.
pub const TRIES: u32 = 3;

/// One of the two systems between which the bootloader chooses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum System {
    A,
    B,
}

impl System {
    /// The one on this partition, as the bootloader counts them.
    pub fn of(partition: u32) -> Option<System> {
        match partition {
            2 => Some(System::A),
            3 => Some(System::B),
            _ => None,
        }
    }

    pub fn other(self) -> System {
        match self {
            System::A => System::B,
            System::B => System::A,
        }
    }

    /// The bootloader's choice when this is the normal system, and the other one is
    /// what it starts for one time. Line ends fill the sector.
    pub fn text(self) -> Sector {
        let text: &[u8] = match self {
            System::A => b"[all]\ntryboot_a_b=1\nboot_partition=2\n[tryboot]\nboot_partition=3\n",
            System::B => b"[all]\ntryboot_a_b=1\nboot_partition=3\n[tryboot]\nboot_partition=2\n",
        };
        let mut sector = [b'\n'; SECTOR];
        for (to, from) in sector.iter_mut().zip(text) {
            *to = *from;
        }
        sector
    }
}

impl fmt::Display for System {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            System::A => "system a",
            System::B => "system b",
        })
    }
}

/// Why there is nothing to keep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoTrial {
    /// The loader didn't say what was started.
    Unknown,
    /// It is neither a nor b: the recovery system, or one that didn't come from the
    /// disk.
    Neither(u32),
    /// It wasn't started for one time.
    Usual(System),
}

impl fmt::Display for NoTrial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NoTrial::Unknown => f.write_str("not on trial: the loader didn't say what it is"),
            NoTrial::Neither(n) => {
                write!(f, "not on trial: partition {n} is neither system a nor b")
            }
            NoTrial::Usual(system) => {
                write!(f, "not on trial: {system} wasn't started for one time")
            }
        }
    }
}

/// The system that runs, if it is on trial.
pub fn on_trial(started: Option<StartedSystem>) -> Result<System, NoTrial> {
    let started = started.ok_or(NoTrial::Unknown)?;
    let system = System::of(started.partition).ok_or(NoTrial::Neither(started.partition))?;
    if started.once {
        Ok(system)
    } else {
        Err(NoTrial::Usual(system))
    }
}

/// What came of [`keep`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    /// The sector names it from now on.
    Now,
    /// It did already: an earlier run has kept it.
    Before,
}

/// Why the system isn't kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotKept {
    /// The sector has neither of the two texts. Nothing was written.
    Unexpected,
    /// The disk can't be written, or is too small. Nothing was written.
    NoPlace,
    /// The disk's driver failed. Nothing was written.
    Unread(Failed),
    /// The sector was to be written, and nobody knows what it has now.
    Unsure(Failed),
    /// It was written, and doesn't have the text.
    NotAsWritten,
}

impl fmt::Display for NotKept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NotKept::Unexpected => {
                f.write_str("not kept: autoboot.txt isn't what was expected, so it stays")
            }
            NotKept::NoPlace => f.write_str("not kept: the disk has no place for autoboot.txt"),
            NotKept::Unread(why) => {
                write!(
                    f,
                    "not kept: autoboot.txt can't be read, since {}",
                    reason(*why)
                )
            }
            NotKept::Unsure(why) => write!(
                f,
                "maybe not kept: autoboot.txt was to be written, and {}",
                reason(*why)
            ),
            NotKept::NotAsWritten => {
                f.write_str("not kept: autoboot.txt doesn't read back as it was written")
            }
        }
    }
}

fn reason(why: Failed) -> &'static str {
    match why {
        Failed::Lost => "the disk's driver went away",
        Failed::Late => "the disk's driver doesn't answer",
        Failed::Device { .. } => "the disk failed",
        Failed::OutOfRange | Failed::ReadOnly => "the disk's driver refuses it",
    }
}

/// Makes `running` the normal system. After a failure of the driver's it waits, by
/// `pause`, and begins anew: what the sector has by then says what is to be done.
pub fn keep(
    session: &mut impl BlockSession,
    running: System,
    mut pause: impl FnMut(),
) -> Result<Kept, NotKept> {
    let mut last = attempt(session, running);
    // Once a write went out, a text that is there already may be this run's.
    let mut wrote = false;
    for _ in 1..TRIES {
        match last {
            Err(NotKept::Unread(_)) => {}
            Err(NotKept::Unsure(_)) => wrote = true,
            _ => break,
        }
        pause();
        last = attempt(session, running);
    }
    match last {
        Ok(Kept::Before) if wrote => Ok(Kept::Now),
        Err(NotKept::Unread(why)) if wrote => Err(NotKept::Unsure(why)),
        Err(NotKept::Unexpected) if wrote => Err(NotKept::NotAsWritten),
        last => last,
    }
}

fn attempt(session: &mut impl BlockSession, running: System) -> Result<Kept, NotKept> {
    session.begin();
    let opened = session.connect().map_err(NotKept::Unread)?;
    let info = opened.info;
    if info.read_only || info.sectors <= CHOICE || (opened.buffer as usize) < SECTOR {
        return Err(NotKept::NoPlace);
    }
    let there = look(session).map_err(|why| match why {
        Failed::OutOfRange => NotKept::NoPlace,
        why => NotKept::Unread(why),
    })?;
    if there == running.text() {
        // It may have been written and not flushed, by a run that ended there.
        return match session.flush() {
            Ok(()) => Ok(Kept::Before),
            Err(why) => Err(NotKept::Unsure(why)),
        };
    }
    if there != running.other().text() {
        return Err(NotKept::Unexpected);
    }
    // The buffer goes with the driver's run, so it is asked right before the copy.
    let is_open = session.info().map_err(NotKept::Unread)?.open;
    if !is_open {
        return Err(NotKept::Unread(Failed::Lost));
    }
    session.copy_in(&running.text()).map_err(NotKept::Unread)?;
    let written = session.write(CHOICE, 1).and_then(|()| session.flush());
    match written {
        Err(Failed::OutOfRange | Failed::ReadOnly) => return Err(NotKept::NoPlace),
        Err(why) => return Err(NotKept::Unsure(why)),
        Ok(()) => {}
    }
    if look(session).map_err(NotKept::Unsure)? != running.text() {
        return Err(NotKept::NotAsWritten);
    }
    Ok(Kept::Now)
}

fn look(session: &mut impl BlockSession) -> Result<Sector, Failed> {
    let mut sector = [0; SECTOR];
    session.read(CHOICE, 1)?;
    session.copy_out(&mut sector)?;
    Ok(sector)
}
