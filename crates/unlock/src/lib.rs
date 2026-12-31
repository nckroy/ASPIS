// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the boot stub does about the disk's passphrase: which disk has the
//! store, whether somebody is asked, for what, and what goes into the page
//! for the storage server and into the one for the key service.
//!
//! The stub calls [`unlock`], if the initial image has a storage server
//! ([`asks`]).
//! It gives the firmware's disks, console and random numbers as a
//! [`Machine`], so all of this runs on the host too, over model disks.
//!
//! | What is found | What happens |
//! |---|---|
//! | No store partition on any disk | [`Note::NoPartition`]: no prompt, no page |
//! | One, on a disk that the storage server doesn't get | It is named. [`Note::Elsewhere`]: no prompt, no page |
//! | Two or more | [`Halt::Two`], or [`Halt::TwoOnOne`] if one disk has them all. Each disk is named, with what its partition holds |
//! | One that is empty by the store's own `probe` | A new passphrase, twice. The page gets what the next lock is made with. **The storage server makes the key and formats** |
//! | A volume whose lock this version knows | The passphrase. The page gets the volume's key alone |
//! | A lock of a format, method or cost that isn't known, or a second lock | [`Halt::Lock`], [`Halt::Cost`], [`Halt::SecondLock`] |
//! | A volume of another version | [`Note::OtherVersion`]: no prompt, no page |
//! | Something else, or a volume that is damaged | [`Note::Foreign`]: no prompt, no page |
//! | A place in the store's partition that three tries can't read | [`Halt::Unreadable`] |
//! | A disk whose partition table can't be read | It is named and isn't used, if one other disk has the partition. Otherwise [`Halt::Unreadable`] |
//!
//! - **Nothing here can write to a disk.** [`Disks`] has no write, and the
//!   store's own code gets a device that refuses each one.
//! - **A note goes on with the boot.** The storage server then finds the same
//!   thing, says it in the log, and ends the boot without writing. It has the
//!   last word on what is formatted, and formats only what is empty.
//! - **A halt doesn't enter the kernel.** Each says what a person does next,
//!   and the text stays until somebody presses Enter ([`stay`]).
//! - **Both root records count.** If their locks differ, a passphrase is
//!   tried on the newer one first and then on the older one, with one
//!   derivation if salt and cost are the same.
//!
//! # The key service's page
//!
//! The stub gives [`unlock`] a second page if the image has a key service
//! ([`has_key_service`]), and none otherwise. It gets the key of the genesis
//! slot, which the same passphrase gives: for the lock that opened, or at a
//! first start for the lock to come. **The two pages go together:** both are
//! filled, or neither is of any use. Nothing here looks at what is in the
//! slot, so it changes neither a page nor a text.
//!
//! # What is left in memory
//!
//! The phrase, the keys and Argon2's memory are on the heap, and are cleared
//! when they go, on every way out. The keys go straight into the pages. What
//! the work leaves on the stack is the caller's to overwrite
//! (`aspis_crypto::stack::wiped`), since only he knows how deep it goes on his
//! target.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use aspis_crypto::argon2::Memory;
use aspis_gpt::{Guid, Partition, ReadError, SECTOR_SIZE, Scratch, Sector, SectorReader};
use aspis_seal::disk::DiskPage;
use aspis_seal::lock::{self, Lock};
use aspis_seal::prompt::{self, ConsoleError, Key, Tried};
use aspis_seal::slot::{self, SlotPage};
use aspis_seal::{Error as Seal, Salt, SealCost, Step, UnlockKey, page};
use aspis_store::format::MIN_BLOCKS;
use aspis_store::mount::{Probe, Shown, has_second_lock, probe, records};
use aspis_store::{BLOCK_SIZE, Block, BlockDevice, Error as Store, IoError, Work};
use zeroize::Zeroize;

/// The most disks that are looked at.
pub const MOST_DISKS: usize = 16;
/// How often a place is read before it counts as one that can't be read.
pub const TRIES: usize = 3;
const BLOCK_SECTORS: u64 = (BLOCK_SIZE / SECTOR_SIZE) as u64;

/// The disks. **There is no call that writes.**
pub trait Disks {
    /// How many there are, those that can't have a store left out.
    fn count(&self) -> usize;
    /// How many sectors of 512 octets a disk has.
    fn sectors(&self, disk: usize) -> u64;
    /// Whether the storage server gets this disk. **A passphrase typed for
    /// another one would be for nothing,** and the server would find a page
    /// and no volume for it. `true` if the machine can't tell.
    fn is_for_storage(&self, disk: usize) -> bool;
    /// Reads whole sectors, from `sector` on. After an error `into` holds
    /// anything.
    fn read(&mut self, disk: usize, sector: u64, into: &mut [u8]) -> Result<(), ReadError>;
}

/// The vendor and the device of the PCI function that the storage server gets:
/// **the first one of this kind,** by its place on the bus. It is a virtio
/// disk. The device manager's table has the same (`aspis_devices::roles`), and
/// a test of `tools/boot-manifest` compares them.
pub const STORAGE_DISK: (u16, u16) = (0x1af4, 0x1042);

/// The console.
pub trait Console {
    /// Whether anybody can type: whether there is a keyboard or a serial
    /// line.
    fn can_type(&self) -> bool;
    /// Forgets the keys that were pressed so far.
    fn drop_keys(&mut self) -> Result<(), ConsoleError>;
    /// Waits for a key, for as long as it takes.
    fn key(&mut self) -> Result<Key, ConsoleError>;
    /// Shows `text`. A new line is `\r\n`.
    fn show(&mut self, text: &str) -> Result<(), ConsoleError>;
}

/// Random numbers.
pub trait Random {
    /// 16 random octets, or `None` if the machine has none to give.
    fn random(&mut self) -> Option<[u8; 16]>;
}

/// Which costs of a derivation are accepted, and what a new one is.
///
/// [`RealCosts`] is the only one a product has. A test build's stub has one
/// that takes the weak cost of tests too.
pub trait Costs {
    /// Reads a lock and judges its cost, before anything is reserved for it.
    fn judge(&self, lock: &[u8; lock::LEN]) -> Result<(Lock, SealCost), Seal>;
    /// The cost of a new passphrase, and its memory.
    fn for_new(&self) -> Result<(SealCost, Memory), Seal>;
}

/// The costs of a product: `aspis_seal::cost`.
#[derive(Clone, Copy, Debug)]
pub struct RealCosts;

impl Costs for RealCosts {
    fn judge(&self, lock: &[u8; lock::LEN]) -> Result<(Lock, SealCost), Seal> {
        Lock::judge(lock)
    }

    fn for_new(&self) -> Result<(SealCost, Memory), Seal> {
        aspis_seal::cost::reserve_for_new()
    }
}

/// What the stub runs on.
#[derive(Debug)]
pub struct Machine<D, C, R, P> {
    /// The disks.
    pub disks: D,
    /// The console.
    pub console: C,
    /// The random numbers.
    pub random: R,
    /// The costs.
    pub costs: P,
}

/// Why nobody is asked, and the boot goes on without a page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Note {
    /// No disk has a partition for the store.
    NoPartition,
    /// The only one is on a disk that the storage server doesn't get. It was
    /// named.
    Elsewhere,
    /// The partition can't hold a volume, by its size or its place.
    Unfit,
    /// The volume is of another version of the format, or of the one before
    /// volumes were encrypted.
    OtherVersion,
    /// Something else is there, or both root records are damaged.
    Foreign,
}

/// Why the boot stops.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Halt {
    /// Two or more disks have a partition for the store. Each was named.
    Two,
    /// One disk has two or more of them, and no other disk has one. It was
    /// named.
    TwoOnOne,
    /// A place of the store's partition can't be read, or no disk has one and
    /// not every disk can be read. It was named.
    Unreadable,
    /// The lock has a format or a method that this version doesn't know, or
    /// a field that no lock has.
    Lock,
    /// The lock asks for a cost that is out of bounds.
    Cost,
    /// The disk has a second lock.
    SecondLock,
    /// Nobody can type.
    NoKeyboard,
    /// The prompt ended without a passphrase, and has said why.
    Prompt(prompt::Stop),
    /// A key that was derived is of no use. It can't happen with a hash.
    NoKey,
}

/// **All texts are in these two functions,** apart from the prompt's own and
/// the lines that name a disk. Each says what happens next, or what to do.
impl Note {
    /// Every note, for tests.
    pub const ALL: [Self; 5] = [
        Self::NoPartition,
        Self::Elsewhere,
        Self::Unfit,
        Self::OtherVersion,
        Self::Foreign,
    ];

    /// The one line that is shown.
    pub const fn text(self) -> &'static str {
        match self {
            Self::NoPartition => {
                "No disk has a partition for what this node stores. Storage will say so and stop.\r\n"
            }
            Self::Elsewhere => {
                "Storage will not use it. To store there, make that disk the first virtio disk.\r\n"
            }
            Self::Unfit => {
                "The store's partition is too small or not at a 4 KiB boundary. Make it again.\r\n"
            }
            Self::OtherVersion => {
                "This disk was written by another version. Start it with that version of ASPIS.\r\n"
            }
            Self::Foreign => {
                "The store's partition holds something else, or is damaged. It stays as it is.\r\n"
            }
        }
    }
}

impl Halt {
    /// Every halt whose text is here, for tests.
    pub const ALL: [Self; 8] = [
        Self::Two,
        Self::TwoOnOne,
        Self::Unreadable,
        Self::Lock,
        Self::Cost,
        Self::SecondLock,
        Self::NoKeyboard,
        Self::NoKey,
    ];

    /// What is shown. Nothing for [`Halt::Prompt`], which has said it.
    pub const fn text(self) -> &'static str {
        match self {
            Self::Two => {
                "More than one partition is for what a node stores. Take all but one of these disks\r\n\
                 out, and start the node again. Nothing was changed.\r\n"
            }
            Self::TwoOnOne => {
                "One disk has more than one partition for what a node stores. ASPIS makes no such\r\n\
                 disk. Leave one of them on it, with a partition tool on another computer, or start\r\n\
                 the node with another disk. Nothing was changed.\r\n"
            }
            Self::Unreadable => {
                "What this node stores may be there. Check the disk and its cable, and start again.\r\n"
            }
            Self::Lock => {
                "This version doesn't know the way this disk is locked. Start the node with the\r\n\
                 version of ASPIS that locked it. Nothing was changed.\r\n"
            }
            Self::Cost => {
                "The lock of this disk asks for more or less work than this version accepts. Start\r\n\
                 the node with the version of ASPIS that locked it. Nothing was changed.\r\n"
            }
            Self::SecondLock => {
                "This disk has a second lock, which this version doesn't know. Start the node with\r\n\
                 the version of ASPIS that made it. Nothing was changed.\r\n"
            }
            Self::NoKeyboard => {
                "This node needs a passphrase, and there is no keyboard and no serial line to type\r\n\
                 it on. Attach one, and start the node again.\r\n"
            }
            Self::NoKey => "The key can't be made. Start the node again.\r\n",
            Self::Prompt(_) => "",
        }
    }
}

/// Whether the boot asks anybody at all: only if the initial image has a storage
/// server, whatever is on the disks, and nobody who asks later ([`asks_later`]).
/// The build refuses an image that has the program and no entry of it, and the
/// other way round.
pub fn asks(image: &initfs::Image<'_>) -> bool {
    image.has_executable(initfs::STORAGE_SERVER_NAME) && !asks_later(image)
}

/// Whether the image has the unlock service (ADR 0110), which asks once the node
/// runs. **The boot then hands over the storage server's page all the same,** of
/// zeros.
pub fn asks_later(image: &initfs::Image<'_>) -> bool {
    image.has_executable(initfs::UNLOCK_NAME)
}

/// Whether the key service's page is made: only if the initial image has that
/// program. The build refuses an image that has it and no entry of it, as with
/// the storage server.
pub fn has_key_service(image: &initfs::Image<'_>) -> bool {
    image.has_executable(initfs::KEY_SERVICE_NAME)
}

/// How it ended, if the boot goes on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ready {
    /// The page has the volume's key, or what a new volume's lock is made
    /// with, and the second one, if there is one, the slot's key. Hand them
    /// on.
    Page,
    /// There is nothing to hand on. The pages are as they were.
    Nothing(Note),
}

/// What the store's partition asks for.
enum Ask {
    /// A new passphrase.
    New,
    /// The passphrase of one of these, the first one first.
    Old(Vec<Locked>),
}

/// A root record's lock, which was judged.
struct Locked {
    shown: Shown,
    lock: Lock,
    cost: SealCost,
}

/// Finds the store's disk, asks for its passphrase and fills `page`, and for
/// a key service `slot` too. Both are zeros before. All texts are shown before
/// this returns.
///
/// After an error both pages are zeros.
pub fn unlock<D: Disks, C: Console, R: Random, P: Costs>(
    on: &mut Machine<D, C, R, P>,
    page: &mut [u8; page::LEN],
    mut slot: Option<&mut [u8; slot::PAGE_LEN]>,
) -> Result<Ready, Halt> {
    let done = find(on).and_then(|ask| match ask {
        Ok(ask) => fill(on, page, slot.as_deref_mut(), ask).map(|()| Ready::Page),
        Err(note) => Ok(Ready::Nothing(note)),
    });
    let text = match done {
        Ok(Ready::Page) => return done,
        Ok(Ready::Nothing(note)) => note.text(),
        Err(halt) => {
            wipe(page);
            if let Some(slot) = slot {
                slot.zeroize();
            }
            halt.text()
        }
    };
    // Nothing is left to do if this fails.
    let _ = on.console.show(text);
    done
}

/// Keeps what a halt has said on the console until somebody presses Enter. The
/// caller has given up all that is secret by then. Without this, the boot
/// loader would put its menu over the text after some seconds, and whoever
/// comes later would see no reason.
///
/// After an error nobody can press a key, and the text shall stay for good.
pub fn stay(console: &mut impl Console) -> Result<(), ConsoleError> {
    if !console.can_type() {
        return Err(ConsoleError);
    }
    console.drop_keys()?;
    console.show("Press Enter to go back to the boot menu.\r\n")?;
    while !matches!(console.key()?, Key::Char('\r' | '\n')) {}
    Ok(())
}

/// What is asked for, or why nobody is.
fn find<D: Disks, C: Console, R, P: Costs>(
    on: &mut Machine<D, C, R, P>,
) -> Result<Result<Ask, Note>, Halt> {
    let (disk, partition) = match partition(&mut on.disks, &mut on.console)? {
        Ok(found) => found,
        Err(note) => return Ok(Err(note)),
    };
    let Some(mut part) = Part::new(&mut on.disks, disk, &partition) else {
        return Ok(Err(Note::Unfit));
    };
    let mut work = Box::new(Work::NEW);
    let seen = look(&mut part, &mut work);
    let failed = part.at.failed;
    let shown = match seen {
        Ok(None) => return Ok(Ok(Ask::New)),
        Ok(Some(shown)) => shown,
        Err(Seen::Note(note)) => return Ok(Err(note)),
        Err(Seen::SecondLock) => return Err(Halt::SecondLock),
        Err(Seen::Unreadable) => {
            let line = unreadable(&on.disks, disk, failed);
            say(&mut on.console, &line)?;
            return Err(Halt::Unreadable);
        }
    };
    let mut locks = Vec::new();
    // One that isn't known stops the start, even beside one that is: a newer
    // version may have written it.
    for shown in shown.into_iter().flatten() {
        let (lock, cost) = on.costs.judge(&shown.lock).map_err(|e| match e {
            Seal::Cost => Halt::Cost,
            _ => Halt::Lock,
        })?;
        locks.push(Locked { shown, lock, cost });
    }
    Ok(Ok(Ask::Old(locks)))
}

/// Why there is no lock to open.
enum Seen {
    Note(Note),
    SecondLock,
    Unreadable,
}

/// The root records of the volume, or `None` for a partition that is empty.
fn look(part: &mut impl BlockDevice, work: &mut Work) -> Result<Option<[Option<Shown>; 2]>, Seen> {
    let failed = |_| Seen::Unreadable;
    match probe(part, work).map_err(failed)? {
        Probe::Empty => return Ok(None),
        Probe::Foreign => return Err(Seen::Note(Note::Foreign)),
        Probe::Formatted => {}
    }
    match records(part, work) {
        // A disk that says something else than a moment ago.
        Ok([None, None]) => Err(Seen::Note(Note::Foreign)),
        Ok(shown) => Ok(Some(shown)),
        Err(Store::Unsupported) => Err(match has_second_lock(part, work).map_err(failed)? {
            true => Seen::SecondLock,
            false => Seen::Note(Note::OtherVersion),
        }),
        Err(_) => Err(Seen::Unreadable),
    }
}

/// The one partition for the store on all disks, and which disk it is on.
fn partition(
    disks: &mut impl Disks,
    console: &mut impl Console,
) -> Result<Result<(usize, Partition), Note>, Halt> {
    let mut scratch = Box::new(Scratch::new());
    let mut found = Vec::new();
    // A disk that has two of them itself.
    let mut two = Vec::new();
    // One that can't be read, in words.
    let mut unread = Vec::new();
    let count = disks.count();
    if count > MOST_DISKS {
        say(
            console,
            &format!("This machine has {count} disks. Only the first {MOST_DISKS} are looked at."),
        )?;
    }
    for disk in 0..count.min(MOST_DISKS) {
        let mut place = Place {
            disks,
            disk,
            failed: 0,
        };
        let looked = aspis_gpt::find(&mut place, &mut scratch, Guid::ASPIS_STORE);
        let failed = place.failed;
        match looked {
            Ok(there) => found.push((disk, there.partition)),
            Err(aspis_gpt::Error::Ambiguous) => two.push(disk),
            Err(aspis_gpt::Error::Read) => unread.push(unreadable(disks, disk, failed)),
            // No partition table at all, or one without the partition.
            Err(
                aspis_gpt::Error::NotFound
                | aspis_gpt::Error::ProtectiveMbr
                | aspis_gpt::Error::TooSmall,
            ) => {}
            Err(why) => {
                let name = name(disks, disk);
                say(
                    console,
                    &format!("The partition table of {name} is damaged ({why}). It isn't used."),
                )?;
            }
        }
    }
    // A dead disk that has nothing to do with the store doesn't keep the node
    // from starting.
    let one = match (&found[..], two.is_empty()) {
        ([(disk, _)], true) => disks.is_for_storage(*disk),
        _ => false,
    };
    let end = if one { " It isn't used." } else { "" };
    for line in &unread {
        say(console, &format!("{line}{end}"))?;
    }
    if two.is_empty() && found.len() < 2 {
        let note = match found.pop() {
            Some(found) if one => return Ok(Ok(found)),
            Some((disk, _)) => {
                let name = name(disks, disk);
                let line =
                    format!("The store's partition is on {name}, which this version can't use.");
                say(console, &line)?;
                Note::Elsewhere
            }
            None => Note::NoPartition,
        };
        // What the storage server gets may be the one that can't be read.
        return match unread.is_empty() {
            true => Ok(Err(note)),
            false => Err(Halt::Unreadable),
        };
    }
    // What each holds, since the partitions' own IDs are the same on every
    // disk that `cargo xtask image` writes.
    let mut work = Box::new(Work::NEW);
    for (disk, partition) in &found {
        let what = holds(disks, *disk, partition, &mut work);
        let line = format!("{}: {what}.", name(disks, *disk));
        say(console, &line)?;
    }
    for disk in &two {
        let line = format!("{}: more than one partition.", name(disks, *disk));
        say(console, &line)?;
    }
    Err(match (found.is_empty(), two.len()) {
        (true, 1) => Halt::TwoOnOne,
        _ => Halt::Two,
    })
}

/// What a store's partition holds, for a person who has to choose a disk.
fn holds(disks: &mut impl Disks, disk: usize, at: &Partition, work: &mut Work) -> String {
    let Some(mut part) = Part::new(disks, disk, at) else {
        return "too small or not at a 4 KiB boundary".into();
    };
    match look(&mut part, work) {
        Ok(None) => "empty".into(),
        Ok(Some(shown)) => match shown.into_iter().flatten().next() {
            Some(shown) => format!("the volume {}", shown.uuid),
            None => "something else, or damaged".into(),
        },
        Err(Seen::Note(Note::OtherVersion) | Seen::SecondLock) => {
            "a volume of another version".into()
        }
        Err(Seen::Note(_)) => "something else, or damaged".into(),
        Err(Seen::Unreadable) => "it can't be read".into(),
    }
}

/// A disk, as a person may tell it from another one.
fn name(disks: &impl Disks, disk: usize) -> String {
    let mib = disks.sectors(disk) / 2048;
    format!("disk {} of {mib} MiB", disk + 1)
}

fn say(console: &mut impl Console, line: &str) -> Result<(), Halt> {
    let shown = console.show(line).and_then(|()| console.show("\r\n"));
    shown.map_err(|_| Halt::Prompt(prompt::Stop::Console))
}

/// Names a sector that can't be read.
fn unreadable(disks: &impl Disks, disk: usize, sector: u64) -> String {
    let name = name(disks, disk);
    format!("Sector {sector} of {name} can't be read, after {TRIES} tries.")
}

/// A disk whose reads are tried again.
struct Place<'d, D> {
    disks: &'d mut D,
    disk: usize,
    /// The first sector of the last read that failed.
    failed: u64,
}

impl<D: Disks> Place<'_, D> {
    fn sectors(&mut self, sector: u64, into: &mut [u8]) -> Result<(), ReadError> {
        for _ in 0..TRIES {
            if self.disks.read(self.disk, sector, into).is_ok() {
                return Ok(());
            }
        }
        self.failed = sector;
        Err(ReadError)
    }
}

impl<D: Disks> SectorReader for Place<'_, D> {
    fn sectors(&self) -> u64 {
        self.disks.sectors(self.disk)
    }

    fn read(&mut self, lba: u64, into: &mut Sector) -> Result<(), ReadError> {
        Place::sectors(self, lba, into)
    }
}

/// The store's partition, for the store's own code. It refuses every write.
struct Part<'d, D> {
    at: Place<'d, D>,
    first: u64,
    blocks: u64,
}

impl<'d, D: Disks> Part<'d, D> {
    /// `None` if it can't have a volume, as the storage server judges it
    /// (`aspis_storage::disk::Disk::volume`).
    fn new(disks: &'d mut D, disk: usize, partition: &Partition) -> Option<Self> {
        let blocks = partition.sectors() / BLOCK_SECTORS;
        let fits = partition.first.is_multiple_of(BLOCK_SECTORS)
            && blocks >= MIN_BLOCKS
            && partition.last < disks.sectors(disk);
        fits.then_some(Self {
            at: Place {
                disks,
                disk,
                failed: 0,
            },
            first: partition.first,
            blocks,
        })
    }
}

impl<D: Disks> BlockDevice for Part<'_, D> {
    fn blocks(&self) -> u64 {
        self.blocks
    }

    fn read(&mut self, block: u64, into: &mut Block) -> Result<(), IoError> {
        if block >= self.blocks {
            return Err(IoError::OutOfRange);
        }
        let sector = self.first + block * BLOCK_SECTORS;
        let read = Place::sectors(&mut self.at, sector, &mut into.0);
        read.map_err(|_| IoError::Device)
    }

    fn write(&mut self, _: u64, _: &Block) -> Result<(), IoError> {
        Err(IoError::Device)
    }

    fn flush(&mut self) -> Result<(), IoError> {
        Err(IoError::Device)
    }
}

/// Asks, and fills the pages.
fn fill<D, C: Console, R: Random, P: Costs>(
    on: &mut Machine<D, C, R, P>,
    page: &mut [u8; page::LEN],
    mut slot: Option<&mut [u8; slot::PAGE_LEN]>,
    ask: Ask,
) -> Result<(), Halt> {
    if !on.console.can_type() {
        return Err(Halt::NoKeyboard);
    }
    let mut talk = Talk {
        console: &mut on.console,
        random: &mut on.random,
        costs: &on.costs,
        page: DiskPage::make(page),
        slot: slot.as_deref_mut(),
        locks: Vec::new(),
    };
    match ask {
        Ask::Old(locks) => {
            talk.locks = locks;
            prompt::unlock(&mut talk).map_err(Halt::Prompt)?;
        }
        Ask::New => {
            let new = prompt::first_start(&mut talk).map_err(Halt::Prompt)?;
            let (key, cost) = new.made;
            talk.put_slot_key(&key, &new.step);
            let key = key.disk_wrapping_key(&new.step);
            talk.page.put_next(&key.next(cost, new.salt));
            // What the storage server will read, zeros counting as nothing.
            if !matches!(talk.page.next(), Ok(Some(_))) {
                return Err(Halt::NoKey);
            }
        }
    }
    // The same for the key service.
    match slot.map(|page| SlotPage::read(page).map(|p| p.present.is_some())) {
        None | Some(Ok(true)) => Ok(()),
        Some(_) => Err(Halt::NoKey),
    }
}

/// What the conversation runs on.
struct Talk<'a, C, R, P> {
    console: &'a mut C,
    random: &'a mut R,
    costs: &'a P,
    page: DiskPage<'a>,
    slot: Option<&'a mut [u8; slot::PAGE_LEN]>,
    locks: Vec<Locked>,
}

impl<C, R, P> Talk<'_, C, R, P> {
    /// Fills the key service's page, if there is one, for the lock with this
    /// step.
    fn put_slot_key(&mut self, key: &UnlockKey, step: &Step) {
        if let Some(page) = &mut self.slot {
            SlotPage::write(page, key.slot_key(step).key(), None);
        }
    }
}

impl<C: Console, R: Random, P: Costs> prompt::Machine for Talk<'_, C, R, P> {
    /// The keys are in the pages.
    type Opened = ();
    type Made = (UnlockKey, SealCost);

    fn drop_keys(&mut self) -> Result<(), ConsoleError> {
        self.console.drop_keys()
    }

    fn key(&mut self) -> Result<Key, ConsoleError> {
        self.console.key()
    }

    fn show(&mut self, text: &str) -> Result<(), ConsoleError> {
        self.console.show(text)
    }

    fn random(&mut self) -> Option<[u8; 16]> {
        self.random.random()
    }

    fn open(&mut self, passphrase: &[u8]) -> Tried<()> {
        let mut last: Option<(Salt, SealCost, UnlockKey)> = None;
        for at in 0..self.locks.len() {
            let of = &self.locks[at];
            let salt = *of.lock.salt();
            let known = last.take().filter(|(s, c, _)| (*s, *c) == (salt, of.cost));
            let key = match known {
                Some((.., key)) => key,
                None => match derive(passphrase, &salt, of.cost) {
                    Ok(key) => key,
                    Err(Seal::OutOfMemory) => return Tried::OutOfMemory,
                    Err(_) => return Tried::Wrong,
                },
            };
            let wrapping = key.disk_wrapping_key(of.lock.step());
            let uuid = of.shown.uuid.as_octets();
            let is_right = |key: lock::VolumeKey<'_>| of.shown.is_of(key.octets());
            let opened = self.page.unlock(&of.lock, wrapping.key(), uuid, is_right);
            if opened.is_ok() {
                let step = *of.lock.step();
                self.put_slot_key(&key, &step);
                return Tried::Right(());
            }
            last = Some((salt, of.cost, key));
        }
        Tried::Wrong
    }

    fn make(&mut self, passphrase: &[u8], salt: &Salt) -> Option<Self::Made> {
        let (cost, mut memory) = self.costs.for_new().ok()?;
        let key = UnlockKey::derive(passphrase, salt, cost, &mut memory).ok()?;
        Some((key, cost))
    }
}

/// Derives, with memory that is cleared and given back right after.
fn derive(passphrase: &[u8], salt: &Salt, cost: SealCost) -> Result<UnlockKey, Seal> {
    UnlockKey::derive(passphrase, salt, cost, &mut cost.reserve()?)
}

/// Zeros over the whole page, its header too.
fn wipe(octets: &mut [u8; page::LEN]) {
    page::clear(octets);
    octets.fill(0);
}
