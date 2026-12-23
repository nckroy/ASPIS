// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The start: the partition, the volume on it, and the persisted seed.
//!
//! [`partition`] finds the one partition that may have the volume. Then
//! [`begin`] formats or mounts it. What it does depends on the partition
//! and on what the boot stub left in the page with the volume's key
//! ([`Handed`]):
//!
//! | Partition | The page has | |
//! |---|---|---|
//! | A volume | The key | Mounts |
//! | Empty | The next lock's fields, and no key | Makes a key, wraps it, formats, puts the key into the page, and mounts |
//! | Anything else | Or anything else | **Writes nothing,** says why, and ends |
//!
//! - **An empty partition with a key in the page is refused.** The stub saw
//!   a volume there a moment ago, so the disk is lying.
//! - **A volume with the next lock's fields alone is refused so far.** A
//!   server that ended between the format and the page leaves that. The key
//!   is in the volume's lock then, and `aspis_store` has no call yet that
//!   reads one. The next start of the computer has the key.
//! - **Nothing is written before every number is there.** The key, the UUID,
//!   the nonce and the first prefix are all drawn first, so a start without
//!   entropy changes nothing on the disk.
//!
//! A start that fails ends the process ([`End`]). Storage is a critical
//! entry, so the boot stops, and the log says why.
//!
//! **No secret is ever logged or printed:** not the key, not the seed, and
//! no prefix. [`Secret`] wipes what it held.

use core::fmt;

use aspis_gpt::{self as gpt, Guid, Scratch};
use aspis_object_id::Uuid;
use aspis_store::{
    Answer, BlockDevice, Error, KEY_LEN, LOCK_LEN, Numbers, Source, Store, WITNESS_LEN,
    format::root::SEED_LEN,
    mount::{MountReport, Probe},
    numbers::PREFIX_LEN,
};
use zeroize::Zeroize;

use crate::{
    calls::START_ENTROPY_MS,
    disk::{BlockSession, Disk, Unfit, Volume},
    volume::{self, Room},
};

/// How often a start asks the entropy service in vain before it ends.
pub const TRIES: u32 = 30;
/// How long it waits after each try.
pub const PAUSE_MS: u64 = 1_000;
/// How long all of it may take, the calls' own time included.
pub const PATIENCE_MS: u64 = 30_000;

/// A nonce's length in octets, for the lock.
pub const NONCE_LEN: usize = 12;

/// Octets that nobody may see: they are wiped when this goes, and it prints
/// none.
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    /// Zeros, to be filled.
    pub const fn zeros() -> Self {
        Self([0; N])
    }

    /// The octets.
    pub const fn octets(&self) -> &[u8; N] {
        &self.0
    }

    /// The octets, to fill them.
    pub const fn octets_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// What a request to the entropy service waits for (`aspis.entropy`,
/// `waits`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Waits {
    /// The generator's first seed.
    Gate,
    /// 256 bits from physical sources alone, for a long-lived key.
    Physical,
    /// The full reseed after a restore.
    Reseed,
}

/// Why the entropy service gave nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unanswered {
    /// `not_yet`: it can't answer now.
    NotYet(Waits),
    /// It can't be reached, didn't answer in time, or answered with an
    /// error of another sort.
    Gone,
}

impl fmt::Display for Unanswered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotYet(Waits::Gate) => "the entropy service waits for its first seed",
            Self::NotYet(Waits::Physical) => {
                "the entropy service waits for bits from a physical source"
            }
            Self::NotYet(Waits::Reseed) => "the entropy service waits for its reseed",
            Self::Gone => "the entropy service doesn't answer",
        })
    }
}

/// The entropy service, as those who draw see it. After an error, `out`
/// holds nothing of use. Each call has `within_ms` for all that it needs, a
/// new session included.
pub trait Random {
    /// `generate_pr`: for a long-lived key, and for nothing else.
    fn generate_pr(&mut self, out: &mut [u8], within_ms: u64) -> Result<(), Unanswered>;

    /// `generate`, for everything else.
    fn generate(&mut self, out: &mut [u8], within_ms: u64) -> Result<(), Unanswered>;
}

/// The entropy service, as the source "persisted seed" sees it.
pub trait SeedSink {
    /// Mixes the last run's seed in. It earns no credit.
    fn submit(&mut self, seed: &[u8; SEED_LEN], within_ms: u64) -> Result<(), Unanswered>;
}

/// The page that the boot stub filled, or the last run of the server in
/// this boot. It is memory of its own, which outlives the process.
pub trait Handed {
    /// Whether it has the volume's key.
    fn has_key(&self) -> bool;

    /// Whether it has the next lock's fields: the salt, the cost, the step
    /// and the key that wraps.
    fn has_next(&self) -> bool;

    /// Wraps the key of the volume with this UUID for the next lock. None if
    /// that can't be done.
    fn wrap(
        &mut self,
        key: &[u8; KEY_LEN],
        uuid: &Uuid,
        nonce: &[u8; NONCE_LEN],
    ) -> Option<[u8; LOCK_LEN]>;

    /// Puts the volume's key into the page, and then says that it is there.
    fn put_key(&mut self, key: &[u8; KEY_LEN]);

    /// Says that the next lock's fields are gone, and then clears them.
    fn clear_next(&mut self);

    /// The key, where it is in the page, and the store's witness. None
    /// without a key.
    fn open(&mut self) -> Option<(&[u8; KEY_LEN], &mut [u8; WITNESS_LEN])>;
}

/// The process: its clock and its log.
pub trait Process {
    /// The time in milliseconds, from any start.
    fn now_ms(&mut self) -> u64;

    /// Waits.
    fn sleep_ms(&mut self, ms: u64);

    /// Logs a line.
    fn log(&mut self, line: fmt::Arguments<'_>);
}

/// Why a start ended. Nothing was written, but after
/// [`End::Format`] and [`End::AfterFormat`], and by a mount that failed
/// after it had begun to put things in place.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum End {
    /// The disk has no partition for the store, or none that is certain.
    Partition(gpt::Error),
    /// The partition can't have a volume.
    Unfit(Unfit),
    /// The volume is larger than the server's memory is for.
    TooLarge,
    /// The partition holds something else, or a volume whose root records
    /// are both damaged.
    Foreign,
    /// There is a volume, and no key for it. Or there is none, and nothing
    /// to make one with.
    NoKey,
    /// The key isn't this volume's, or there is a key and no volume.
    WrongKey,
    /// The volume is older than the last run in this boot left it.
    Older,
    /// The volume is of a version that this code doesn't know.
    Unsupported,
    /// No random octets came in time.
    NoEntropy(Unanswered),
    /// The new key couldn't be wrapped.
    NotWrapped,
    /// The partition couldn't be read.
    Probe(Error),
    /// The format failed. The partition is still empty, or has the volume.
    Format(Error),
    /// The new volume was made, and couldn't be mounted.
    AfterFormat(Error),
    /// The volume couldn't be mounted.
    Mount(Error),
}

impl End {
    /// Why a mount of a volume that was there failed.
    pub const fn of_mount(e: Error) -> Self {
        match e {
            Error::WrongKey => Self::WrongKey,
            Error::Older => Self::Older,
            Error::Unsupported => Self::Unsupported,
            Error::Invalid => Self::TooLarge,
            e => Self::Mount(e),
        }
    }
}

impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Partition(e) => write!(f, "no partition for the store: {e}"),
            Self::Unfit(e) => write!(f, "the store's partition can't be used: {}", e.reason()),
            Self::TooLarge => f.write_str("the volume is too large for this server"),
            Self::Foreign => {
                f.write_str("the store's partition holds something else, or a damaged volume")
            }
            Self::NoKey => f.write_str("no key was handed over"),
            Self::WrongKey => f.write_str("the disk's key doesn't fit"),
            Self::Older => f.write_str("the disk went back to an older state"),
            Self::Unsupported => f.write_str("the disk was written by another version"),
            Self::NoEntropy(e) => write!(f, "no random numbers: {e}"),
            Self::NotWrapped => f.write_str("the new key couldn't be wrapped"),
            Self::Probe(e) => write!(f, "the store's partition can't be read: {e}"),
            Self::Format(e) => write!(f, "the new volume couldn't be made: {e}"),
            Self::AfterFormat(e) => write!(f, "the new volume couldn't be mounted: {e}"),
            Self::Mount(e) => write!(f, "the volume couldn't be mounted: {e}"),
        }
    }
}

/// Finds the store's partition on the disk, and gives it as the device
/// that the store runs on.
pub fn partition<'l, S: BlockSession>(
    mut disk: Disk<'l, S>,
    scratch: &mut Scratch,
    process: &mut impl Process,
) -> Result<Volume<'l, S>, End> {
    let found = gpt::find(&mut disk, scratch, Guid::ASPIS_STORE);
    let found = found.map_err(|e| ends(End::Partition(e), process))?;
    if let Some(why) = found.fell_back {
        process.log(format_args!(
            "the partition table is damaged ({why}), and its backup was taken"
        ));
    }
    let p = found.partition;
    let volume = disk.volume(&p);
    let volume = volume.map_err(|e| ends(End::Unfit(e), process))?;
    process.log(format_args!(
        "the store's partition is {}, sectors {} to {}",
        p.unique, p.first, p.last
    ));
    Ok(volume)
}

/// Logs why the start ends.
fn ends(why: End, process: &mut impl Process) -> End {
    process.log(format_args!("{why}"));
    why
}

/// The source of a store's one prefix: the first, which was drawn before
/// the store was opened. A later one, and the end of a prefix after a
/// restore, need the entropy service while the store runs, and aren't here
/// yet.
pub struct FirstPrefix(Option<[u8; PREFIX_LEN]>);

impl Source for FirstPrefix {
    fn ask(&mut self, sealed: Option<u32>) -> Answer {
        match sealed {
            Some(_) => Answer::Keep,
            // Once it was given, it never may be again.
            None => self.0.take().map_or(Answer::Stop, Answer::New),
        }
    }
}

impl fmt::Debug for FirstPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FirstPrefix(..)")
    }
}

/// What is left of the start's patience with the entropy service. All draws
/// share it.
struct Patience {
    tries: u32,
    until: u64,
}

impl Patience {
    fn new(process: &mut impl Process) -> Self {
        Self {
            tries: TRIES,
            until: process.now_ms().saturating_add(PATIENCE_MS),
        }
    }

    /// Draws octets, and asks again each second until there are some.
    fn draw<const N: usize>(
        &mut self,
        process: &mut impl Process,
        mut ask: impl FnMut(&mut [u8], u64) -> Result<(), Unanswered>,
    ) -> Result<Secret<N>, End> {
        let mut out = Secret::zeros();
        let mut last = Unanswered::Gone;
        loop {
            let left = self.until.saturating_sub(process.now_ms());
            if left == 0 {
                return Err(End::NoEntropy(last));
            }
            match ask(&mut out.0, left.min(START_ENTROPY_MS)) {
                // Zeros are what a broken service gives, or none at all.
                Ok(()) if out.0 != [0; N] => return Ok(out),
                Ok(()) => last = Unanswered::Gone,
                Err(why) => last = why,
            }
            self.tries = self.tries.saturating_sub(1);
            if self.tries == 0 {
                return Err(End::NoEntropy(last));
            }
            let left = self.until.saturating_sub(process.now_ms());
            process.sleep_ms(left.min(PAUSE_MS));
        }
    }
}

/// A volume that is mounted.
pub struct Begun<'m, D> {
    /// The volume.
    pub store: Store<'m, D, FirstPrefix>,
    /// What the mount found.
    pub report: MountReport,
    /// Whether this start made it.
    pub formatted: bool,
}

/// Formats or mounts the volume (module docs). It logs what it did, or why
/// it ended.
pub fn begin<'m, D: BlockDevice, H: Handed>(
    device: D,
    room: Room<'m>,
    handed: &'m mut H,
    random: &mut impl Random,
    process: &mut impl Process,
) -> Result<Begun<'m, D>, End> {
    match volume(device, room, handed, random, process) {
        Ok(begun) => {
            say(&begun, process);
            Ok(begun)
        }
        Err(why) => Err(ends(why, process)),
    }
}

fn volume<'m, D: BlockDevice, H: Handed>(
    mut device: D,
    mut room: Room<'m>,
    handed: &'m mut H,
    random: &mut impl Random,
    process: &mut impl Process,
) -> Result<Begun<'m, D>, End> {
    let found = volume::probe(&mut device, &mut room).map_err(End::Probe)?;
    let formatted = match (found, handed.has_key(), handed.has_next()) {
        // The next fields beside a key are for a new passphrase, which the
        // key service and the store change together. They wait.
        (Probe::Formatted, true, _) => false,
        (Probe::Empty, false, true) => true,
        (Probe::Foreign, ..) => return Err(End::Foreign),
        (Probe::Empty, true, _) => return Err(End::WrongKey),
        (Probe::Empty | Probe::Formatted, false, _) => return Err(End::NoKey),
    };
    let mut patience = Patience::new(process);
    let numbers = if formatted {
        first(&mut device, &mut room, handed, random, process, patience)?
    } else {
        prefix(&mut patience, random, process)?
    };
    let (key, witness) = handed.open().ok_or(End::NoKey)?;
    let mounted = volume::mount(device, room, key, witness, numbers);
    let (store, report) = mounted.map_err(|e| match formatted {
        true => End::AfterFormat(e),
        false => End::of_mount(e),
    })?;
    Ok(Begun {
        store,
        report,
        formatted,
    })
}

/// The numbers of this run, from a prefix that no other run has.
fn prefix(
    patience: &mut Patience,
    random: &mut impl Random,
    process: &mut impl Process,
) -> Result<Numbers<FirstPrefix>, End> {
    let drawn = patience.draw(process, |out, ms| random.generate(out, ms))?;
    let source = FirstPrefix(Some(*drawn.octets()));
    Numbers::new(source).map_err(|_| End::NoEntropy(Unanswered::Gone))
}

/// Makes the volume, with a key that it leaves in the page, and gives the
/// numbers that the mount goes on with.
fn first<D: BlockDevice>(
    device: &mut D,
    room: &mut Room<'_>,
    handed: &mut impl Handed,
    random: &mut impl Random,
    process: &mut impl Process,
    mut patience: Patience,
) -> Result<Numbers<FirstPrefix>, End> {
    // A volume that couldn't be mounted isn't made.
    if !room.holds(device.blocks()) {
        return Err(End::TooLarge);
    }
    let key: Secret<KEY_LEN> = patience.draw(process, |out, ms| random.generate_pr(out, ms))?;
    let uuid: Secret<{ Uuid::LEN }> = patience.draw(process, |out, ms| random.generate(out, ms))?;
    let uuid = random_uuid(*uuid.octets());
    let nonce: Secret<NONCE_LEN> = patience.draw(process, |out, ms| random.generate(out, ms))?;
    let mut numbers = prefix(&mut patience, random, process)?;
    let lock = handed.wrap(key.octets(), &uuid, nonce.octets());
    let lock = lock.ok_or(End::NotWrapped)?;
    let made = volume::format(device, room, uuid, key.octets(), &lock, &mut numbers);
    made.map_err(End::Format)?;
    handed.put_key(key.octets());
    handed.clear_next();
    Ok(numbers)
}

/// A UUID of version 4 (RFC 9562, section 5.4).
fn random_uuid(octets: [u8; Uuid::LEN]) -> Uuid {
    let mut octets = octets;
    let [_, _, _, _, _, _, version, _, variant, ..] = &mut octets;
    *version = *version & 0x0F | 0x40;
    *variant = *variant & 0x3F | 0x80;
    Uuid::from_octets(octets)
}

/// Logs what became of the volume. A start that made it says `formatted`,
/// and never `mounted`.
fn say<D: BlockDevice>(begun: &Begun<'_, D>, process: &mut impl Process) {
    let r = &begun.report;
    let info = begun.store.info();
    if begun.formatted {
        process.log(format_args!(
            "formatted a new volume of {} blocks, generation {}",
            info.blocks, r.generation
        ));
        return;
    }
    process.log(format_args!(
        "mounted the volume of {} blocks, generation {}: {} transactions replayed, \
         {} commits finished, {} objects' uncommitted changes dropped",
        info.blocks, r.generation, r.replayed, r.finished, r.dropped
    ));
    let mut why = |what, e: Option<Error>| {
        if let Some(e) = e {
            process.log(format_args!("{what}: {e}"));
        }
    };
    why("the newer root record's tree wasn't taken", r.fell_back);
    why("a root record was passed over", r.passed_over);
    why("the log ended within a transaction", r.cut);
}

/// What became of the persisted seed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Seed {
    /// Both root records have a new one.
    New,
    /// The entropy service failed, and the volume has the seed that it had,
    /// or none. It is used once more at the next start. It earns no credit,
    /// so that does no harm (ADR 0076, rule 11).
    Kept(Unanswered),
}

/// Exchanges the persisted seed, once the volume is mounted: gives the
/// entropy service the last run's, and keeps a new one for the next. An
/// error means that the volume has stopped.
///
/// A crash after the first step uses a seed twice, which does no harm
/// either.
pub fn exchange_seed<D: BlockDevice, S: Source>(
    store: &mut Store<'_, D, S>,
    sink: &mut impl SeedSink,
    random: &mut impl Random,
    process: &mut impl Process,
) -> Result<Seed, Error> {
    if let Some(seed) = store.seed() {
        // The store's own copy. No other is made.
        if let Err(why) = sink.submit(seed, START_ENTROPY_MS) {
            process.log(format_args!("the seed wasn't exchanged: {why}"));
            return Ok(Seed::Kept(why));
        }
    }
    rewrite_seed(store, random, process)
}

/// Keeps a new seed for the next start. An orderly shutdown does this once
/// more.
pub fn rewrite_seed<D: BlockDevice, S: Source>(
    store: &mut Store<'_, D, S>,
    random: &mut impl Random,
    process: &mut impl Process,
) -> Result<Seed, Error> {
    let mut seed = Secret::<SEED_LEN>::zeros();
    let drawn = random.generate(seed.octets_mut(), START_ENTROPY_MS);
    // Zeros are no seed, whoever says so.
    let real = *seed.octets() != [0; SEED_LEN];
    if let Err(why) = drawn.and_then(|()| real.then_some(()).ok_or(Unanswered::Gone)) {
        process.log(format_args!("the seed wasn't exchanged: {why}"));
        return Ok(Seed::Kept(why));
    }
    match store.replace_seed(seed.octets()) {
        Ok(()) => Ok(Seed::New),
        Err(e) => {
            process.log(format_args!("the new seed couldn't be written: {e}"));
            Err(e)
        }
    }
}
