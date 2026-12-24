// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The start: the partition, the volume on it, and the persisted seed.
//!
//! [`partition`] finds the one partition that may have the volume. Then
//! [`begin`] formats or mounts it. What it does depends on the partition
//! and on what the boot stub, or an earlier run of the server in this boot,
//! left in the [`Page`]:
//!
//! | Partition | Key | Next lock's fields | |
//! |---|---|---|---|
//! | A volume | Yes | No | Mounts |
//! | A volume | Yes | Yes | Mounts, and prepares the next lock ([`Relock`]). If the volume has it already, clears the fields |
//! | A volume | No | Yes | Takes the key out of the volume's own lock, which was made with these fields, and mounts |
//! | Empty | No | Yes | Makes a key, wraps it, formats, says in the page that the key is there, clears the fields, and mounts |
//! | Anything else | Or anything else | Or anything else | **Writes nothing,** says why, and ends |
//!
//! A witness in the page that is none ends every one of these starts.
//!
//! - **An empty partition with a key in the page is refused.** The stub saw
//!   a volume there a moment ago, so the disk is lying.
//! - **A volume with the fields alone** is what a run leaves that ended
//!   between the format and the page. No key is made a second time.
//! - **Nothing is written before every number is there.** The key, the UUID,
//!   the nonce and the first prefix are all drawn first, so a start without
//!   entropy changes nothing on the disk.
//!
//! A start that fails ends the process ([`End`]), and the log says why. The
//! root server starts the entry again within its bound. Storage is critical,
//! so past that the boot stops. **A disk without a place for a store** is no
//! failure if the boot stub handed over no page ([`End::is_no_place`]).
//!
//! **No secret is ever logged or printed:** not the key, not the seed, and
//! no prefix. [`Secret`] wipes what it held.

use core::fmt;

use aspis_gpt::{self as gpt, Guid, Scratch};
use aspis_object_id::Uuid;
use aspis_random::Heard;
use aspis_seal::Nonce;
use aspis_store::{
    BlockDevice, Error, Numbers, Source, Store,
    format::root::SEED_LEN,
    mount::{MountReport, Probe},
};
use zeroize::Zeroize;

use crate::{
    calls::{SEED_MS, START_ENTROPY_MS},
    disk::{BlockSession, Disk, Line, Unfit, Volume},
    handed::{Locked, Locks, Page, Relock, Split},
    prefixes::{self, Prefixes, Watch},
    volume::{self, Room},
};

/// How often a start asks the entropy service in vain before it ends.
pub const TRIES: u32 = 30;
/// How long it waits after each try.
pub const PAUSE_MS: u64 = 1_000;
/// How long all of it may take, the calls' own time included.
pub const PATIENCE_MS: u64 = 30_000;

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
///
/// **An answer may be older than a restore** that came while it was on its
/// way, and a copy of this computer then has the same octets. Neither method
/// has to look for that: whoever keeps the octets compares the count of
/// restores from before the call with the one after it ([`Watch::restores`];
/// ADR 0076, rule 8). [`begin`] does for the volume's key, and
/// [`Prefixes`] for each prefix.
pub trait Random {
    /// `generate_pr`: for a long-lived key, and for nothing else.
    fn generate_pr(&mut self, out: &mut [u8], within_ms: u64) -> Result<(), Unanswered>;

    /// `generate`, for everything else.
    fn generate(&mut self, out: &mut [u8], within_ms: u64) -> Result<(), Unanswered>;
}

/// The entropy service, as the source "persisted seed" sees it.
pub trait SeedSink {
    /// Mixes the last run's seed in, and says whether it did. It earns no
    /// credit.
    fn submit(&mut self, seed: &[u8; SEED_LEN], within_ms: u64) -> Result<Heard, Unanswered>;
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

/// Why a start ended. Nothing was written to the disk, but after
/// [`End::Format`] and [`End::AfterFormat`], and by a mount that failed
/// after it had begun to put things in place.
///
/// The page says what it said before, but for these: the key that came out of
/// the volume's own lock stays in it, whatever went wrong after that. So does
/// that of a new volume, once the volume is there. What the lock was made with
/// is gone then. And a mount that had begun to write has moved the witness.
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
    /// The witness in the page is none, so nobody can say how new the volume
    /// has to be.
    Witness,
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
    /// Whether the disk has no place for a store. A server that was handed no
    /// key either then has nothing to do on this node, and nobody has lost
    /// anything.
    ///
    /// **Every other end may be about a store that is there:** one behind a
    /// table that is damaged, or whose sector 0 is lost
    /// ([`gpt::Error::Unprotected`]), behind an error of the disk, or in one of
    /// two partitions. Nobody shall overlook that.
    pub const fn is_no_place(&self) -> bool {
        use gpt::Error::{NotFound, ProtectiveMbr, TooSmall};
        matches!(self, Self::Partition(ProtectiveMbr | TooSmall | NotFound))
    }

    /// Why a mount of a volume that was there failed. A start has looked at
    /// the key and the witness before, so `Invalid` is about the memory.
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
            Self::Witness => {
                f.write_str("what the last run of the server left in memory is damaged")
            }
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

/// What is left of the start's patience with the entropy service. All draws
/// share it.
///
/// Each try is a turn of the server's, so what the client of the service does
/// once in a turn it can do again.
struct Patience<'l> {
    line: &'l Line,
    tries: u32,
    until: u64,
}

impl<'l> Patience<'l> {
    fn new(line: &'l Line, process: &mut impl Process) -> Self {
        Self {
            line,
            tries: TRIES,
            until: process.now_ms().saturating_add(PATIENCE_MS),
        }
    }

    /// Asks, and asks again each second until there is an answer.
    fn ask<T>(
        &mut self,
        process: &mut impl Process,
        mut ask: impl FnMut(u64) -> Result<T, Unanswered>,
    ) -> Result<T, End> {
        let mut last = Unanswered::Gone;
        loop {
            let left = self.until.saturating_sub(process.now_ms());
            if left == 0 {
                return Err(End::NoEntropy(last));
            }
            self.line.turn();
            match ask(left.min(START_ENTROPY_MS)) {
                Ok(answer) => return Ok(answer),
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

    /// Fills `out` with octets that `ask` draws.
    fn draw(
        &mut self,
        process: &mut impl Process,
        out: &mut [u8],
        mut ask: impl FnMut(&mut [u8], u64) -> Result<(), Unanswered>,
    ) -> Result<(), End> {
        self.ask(process, |ms| {
            ask(out, ms)?;
            // Zeros are what a broken service gives, or none at all.
            let real = out.iter().any(|octet| *octet != 0);
            real.then_some(()).ok_or(Unanswered::Gone)
        })
    }

    fn nonce(
        &mut self,
        random: &mut impl Random,
        process: &mut impl Process,
    ) -> Result<Nonce, End> {
        let mut octets = [0; Nonce::LEN];
        self.draw(process, &mut octets, |out, ms| random.generate(out, ms))?;
        Nonce::new(octets).map_err(|_| End::NoEntropy(Unanswered::Gone))
    }

    /// The numbers of this run, whose first prefix no other run has.
    fn numbers<E: Random + Watch, P: Process + Clone>(
        &mut self,
        mut entropy: E,
        process: &mut P,
    ) -> Result<Numbers<Prefixes<'l, E, P>>, End> {
        let drawn = self.ask(process, |ms| prefixes::first(&mut entropy, ms))?;
        let source = Prefixes::new(entropy, process.clone(), self.line, &drawn);
        // A restore since then, and no new prefix after it.
        Numbers::new(source).map_err(|_| End::NoEntropy(Unanswered::NotYet(Waits::Reseed)))
    }
}

/// A volume that is mounted. `E` is the entropy service and `P` the process.
pub struct Begun<'m, 'l, D, E: Random + Watch, P: Process, L> {
    /// The volume.
    pub store: Store<'m, D, Prefixes<'l, E, P>>,
    /// The disk's next lock, if there is to be one. The key service's slot
    /// is stored through it.
    pub relock: Relock<'m, L>,
    /// What the mount found.
    pub report: MountReport,
    /// Whether this start made it.
    pub formatted: bool,
    /// Whether the page had the witness of an earlier run in this boot. The
    /// mount then found the volume no older than that run left it.
    pub resumed: bool,
}

/// Formats or mounts the volume (module docs). It logs what it did, or why
/// it ended.
///
/// The volume takes `entropy` for as long as it is mounted, since it draws a
/// new prefix now and then. `line` is the one that the server says its turns
/// on.
pub fn begin<'m, 'l, D, E, P, L>(
    device: D,
    room: Room<'m>,
    page: Page<'m, L>,
    entropy: E,
    line: &'l Line,
    process: &mut P,
) -> Result<Begun<'m, 'l, D, E, P, L>, End>
where
    D: BlockDevice,
    E: Random + Watch,
    P: Process + Clone,
    L: Locks,
{
    match volume(device, room, page, entropy, line, process) {
        Ok(begun) => {
            say(&begun, process);
            Ok(begun)
        }
        Err(why) => Err(ends(why, process)),
    }
}

fn volume<'m, 'l, D, E, P, L>(
    mut device: D,
    mut room: Room<'m>,
    mut page: Page<'m, L>,
    mut entropy: E,
    line: &'l Line,
    process: &mut P,
) -> Result<Begun<'m, 'l, D, E, P, L>, End>
where
    D: BlockDevice,
    E: Random + Watch,
    P: Process + Clone,
    L: Locks,
{
    let found = volume::probe(&mut device, &mut room).map_err(End::Probe)?;
    let formatted = match (found, page.has_key(), page.has_next()) {
        (Probe::Foreign, ..) => return Err(End::Foreign),
        (Probe::Empty, true, _) => return Err(End::WrongKey),
        (Probe::Empty, false, false) => return Err(End::NoKey),
        // The boot stub asks for no passphrase if the volume is of another
        // version, and hands over no key.
        (Probe::Formatted, false, false) => {
            return Err(match volume::records(&mut device, &mut room) {
                Err(Error::Unsupported) => End::Unsupported,
                _ => End::NoKey,
            });
        }
        // Before the page changes, and before there is a volume.
        _ if !page.has_whole_witness() => return Err(End::Witness),
        (Probe::Formatted, true, _) => false,
        (Probe::Formatted, false, true) => {
            unlock(&mut device, &mut room, &mut page)?;
            false
        }
        (Probe::Empty, false, true) => true,
    };
    let resumed = page.has_witness();
    let mut patience = Patience::new(line, process);
    let (numbers, nonce) = if formatted {
        let numbers = first(
            &mut device,
            &mut room,
            &mut page,
            entropy,
            process,
            patience,
        );
        // Whatever went wrong, a key of no volume doesn't stay.
        let numbers = numbers.inspect_err(|_| page.forget_drawn())?;
        page.keep_drawn();
        (numbers, None)
    } else {
        let mut nonce = None;
        if page.has_next() {
            nonce = Some(patience.nonce(&mut entropy, process)?);
        }
        (patience.numbers(entropy, process)?, nonce)
    };
    let Split { key, witness, next } = page.split().ok_or(End::NoKey)?;
    let mounted = volume::mount(device, room, key.octets(), witness, numbers);
    let (store, report) = mounted.map_err(|e| match formatted {
        true => End::AfterFormat(e),
        false => End::of_mount(e),
    })?;
    let whole = report.fell_back.is_none() && report.passed_over.is_none();
    let relock = Relock::prepare(next, key, nonce, &store, whole);
    Ok(Begun {
        store,
        relock,
        report,
        formatted,
        resumed,
    })
}

/// Takes the volume's key out of its own lock.
fn unlock<L: Locks>(
    device: &mut impl BlockDevice,
    room: &mut Room<'_>,
    page: &mut Page<'_, L>,
) -> Result<(), End> {
    let records = volume::records(device, room).map_err(|e| match e {
        Error::Unsupported => End::Unsupported,
        e => End::Probe(e),
    })?;
    page.unlock(&records).map_err(|why| match why {
        Locked::NotMade => End::NoKey,
        Locked::WrongKey => End::WrongKey,
    })
}

/// Makes the volume, with a key that it leaves in the key's field of the
/// page, and gives the numbers that the mount goes on with.
fn first<'l, E: Random + Watch, P: Process + Clone, L: Locks>(
    device: &mut impl BlockDevice,
    room: &mut Room<'_>,
    page: &mut Page<'_, L>,
    mut random: E,
    process: &mut P,
    mut patience: Patience<'l>,
) -> Result<Numbers<Prefixes<'l, E, P>>, End> {
    // A volume that couldn't be mounted isn't made.
    if !room.holds(device.blocks()) {
        return Err(End::TooLarge);
    }
    // Into the page, and nowhere else.
    let key =
        page.draw(|key| patience.draw(process, key, |out, ms| physical(&mut random, out, ms)));
    key.ok_or(End::NoKey)??;
    let mut uuid = [0; Uuid::LEN];
    patience.draw(process, &mut uuid, |out, ms| random.generate(out, ms))?;
    let uuid = random_uuid(uuid);
    let nonce = patience.nonce(&mut random, process)?;
    let mut numbers = patience.numbers(random, process)?;
    let lock = page.wrap(&uuid, nonce).ok_or(End::NotWrapped)?;
    let key = page.drawn().ok_or(End::NotWrapped)?;
    let made = volume::format(device, room, uuid, key, &lock, &mut numbers);
    made.map_err(End::Format)?;
    Ok(numbers)
}

/// Octets for a long-lived key, none of them older than a restore that was
/// signaled before the answer came. Without a count to go by there is no key.
fn physical(
    entropy: &mut (impl Random + Watch),
    out: &mut [u8],
    within_ms: u64,
) -> Result<(), Unanswered> {
    let restored = Unanswered::NotYet(Waits::Reseed);
    let restores = entropy.restores().ok_or(restored)?;
    entropy.generate_pr(out, within_ms)?;
    if entropy.restores() != Some(restores) {
        out.zeroize();
        return Err(restored);
    }
    Ok(())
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
fn say<D, E, P, L>(begun: &Begun<'_, '_, D, E, P, L>, process: &mut P)
where
    D: BlockDevice,
    E: Random + Watch,
    P: Process,
    L: Locks,
{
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
    if begun.resumed {
        process.log(format_args!(
            "the volume is no older than the last run of the server left it"
        ));
    }
    let mut why = |what, e: Option<Error>| {
        if let Some(e) = e {
            process.log(format_args!("{what}: {e}"));
        }
    };
    why("the newer root record's tree wasn't taken", r.fell_back);
    why("a root record was passed over", r.passed_over);
    why("the log ended within a transaction", r.cut);
    if begun.relock.is_withheld() {
        process.log(format_args!(
            "the disk's lock stays as it is: this isn't the newest state of the volume"
        ));
    }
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
/// The log says what became of the last run's: from the disk alone nobody could
/// tell whether it was handed in.
///
/// Both halves share [`SEED_MS`]. An exchange that is late does no harm: the
/// volume keeps its seed, which is used once more.
///
/// A crash after the first step uses a seed twice, which does no harm
/// either.
pub fn exchange_seed<D: BlockDevice, S: Source>(
    store: &mut Store<'_, D, S>,
    sink: &mut impl SeedSink,
    random: &mut impl Random,
    process: &mut impl Process,
) -> Result<Seed, Error> {
    let until = process.now_ms().saturating_add(SEED_MS);
    if let Some(seed) = store.seed() {
        // The store's own copy. No other is made.
        match sink.submit(seed, SEED_MS) {
            Ok(Heard::Mixed) => {
                process.log(format_args!("the seed of the last run was mixed in"));
            }
            Ok(Heard::Dropped) => {
                process.log(format_args!("the seed of the last run was dropped"));
            }
            Err(why) => return Ok(kept(why, process)),
        }
    }
    match until.saturating_sub(process.now_ms()) {
        0 => Ok(kept(Unanswered::Gone, process)),
        left => replace_seed(store, random, process, left),
    }
}

/// Logs that the volume keeps the seed that it has.
fn kept(why: Unanswered, process: &mut impl Process) -> Seed {
    process.log(format_args!("the seed wasn't exchanged: {why}"));
    Seed::Kept(why)
}

/// Keeps a new seed for the next start. An orderly shutdown does this once
/// more.
pub fn rewrite_seed<D: BlockDevice, S: Source>(
    store: &mut Store<'_, D, S>,
    random: &mut impl Random,
    process: &mut impl Process,
) -> Result<Seed, Error> {
    replace_seed(store, random, process, START_ENTROPY_MS)
}

fn replace_seed<D: BlockDevice, S: Source>(
    store: &mut Store<'_, D, S>,
    random: &mut impl Random,
    process: &mut impl Process,
    within_ms: u64,
) -> Result<Seed, Error> {
    let mut seed = Secret::<SEED_LEN>::zeros();
    let drawn = random.generate(seed.octets_mut(), within_ms);
    // Zeros are no seed, whoever says so.
    let real = *seed.octets() != [0; SEED_LEN];
    if let Err(why) = drawn.and_then(|()| real.then_some(()).ok_or(Unanswered::Gone)) {
        return Ok(kept(why, process));
    }
    match store.replace_seed(seed.octets()) {
        Ok(()) => Ok(Seed::New),
        Err(e) => {
            process.log(format_args!("the new seed couldn't be written: {e}"));
            Err(e)
        }
    }
}
