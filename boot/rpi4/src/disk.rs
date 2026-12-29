// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

//! The loader's side of the disk's passphrase (ADR 0097): the SD card, the serial port to ask on, random
//! numbers, and the pages that go to the storage server and the key service. `aspis-unlock` decides what
//! happens, as for the UEFI stub, whose `disk.rs` this stands in for.
//!
//! **What is left in memory.** The library clears its keys. This module overwrites what the work left on
//! the stack, and the registers that it may have used, on every way out. Then it writes heap and stack out
//! of the caches, so that the zeros are in memory too. [`KeyPage`] clears its page if the boot stops later.
//! A crash of the loader's runs none of this: `crash` in `main.rs` overwrites the stack, and [`clear`] the
//! rest.

use core::sync::atomic::{AtomicBool, Ordering};

use aspis_crypto::stack::wiped;
use aspis_driver::{Registers, rng200};
use aspis_gpt::ReadError;
use aspis_rpi4::{DISK_KEY_AT, HEAP_AT, HEAP_LEN, SLOT_KEY_AT};
use aspis_sdcard::{Card, Facts, Failed, SECTOR, Unusable};
use aspis_seal::prompt::{ConsoleError, Key};
use aspis_unlock::{Console as _, Machine, Ready, RealCosts, unlock};
use bootinfo::{BootKeys, MemoryType, PAGE_SIZE};
use core::fmt::Write as _;
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

use crate::{Slot, Uart, handoff, heap, pause_ms, take};

/// How much of the stack is overwritten after the prompt, and after a crash. A new passphrase took 32,976 octets on a
/// Raspberry Pi 400 (2026-12-28), of the 256 KiB that `link.ld` gives.
pub const STACK: usize = 64 << 10;
/// How many keys that were typed before the prompt are thrown away at the most, so that a line that
/// floods can't hold it up for good.
const MOST_DROPPED: usize = 1024;

/// The card in the slot.
pub struct Disk {
    card: Card<Slot>,
    facts: Facts,
}

impl Disk {
    /// Starts the card. `None` if there is none, or one of a size that ASPIS's driver doesn't take, which
    /// can't have a store.
    ///
    /// Any other failure ends the boot: a store may be on the card, and a node that went on without it
    /// would hide that.
    pub fn start() -> Result<Option<Self>, &'static str> {
        let mut card = Card::new(Slot);
        match card.start() {
            Ok(facts) => {
                say!("aspis loader: an SD card of {} sectors", facts.sectors);
                Ok(Some(Self { card, facts }))
            }
            Err(why @ (Failed::NoCard | Failed::Unusable(Unusable::Size))) => {
                say!("aspis loader: no SD card is used: {why}");
                Ok(None)
            }
            Err(why) => {
                say!("aspis loader: the SD card: {why}");
                Err("what this node stores may be on the card, which can't be used")
            }
        }
    }
}

/// The one disk there can be.
struct Disks<'a>(Option<&'a mut Disk>);

impl aspis_unlock::Disks for Disks<'_> {
    fn count(&self) -> usize {
        self.0.iter().len()
    }

    fn sectors(&self, _: usize) -> u64 {
        self.0.as_ref().map_or(0, |d| d.facts.sectors)
    }

    /// The manifest gives storage the card's driver (`cargo xtask build --rpi4`).
    fn is_for_storage(&self, _: usize) -> bool {
        true
    }

    fn read(&mut self, _: usize, sector: u64, into: &mut [u8]) -> Result<(), ReadError> {
        let Disk { card, facts } = self.0.as_mut().ok_or(ReadError)?;
        let (sectors, rest) = into.as_chunks_mut::<SECTOR>();
        let count = u32::try_from(sectors.len()).map_err(|_| ReadError)?;
        if !rest.is_empty() {
            return Err(ReadError);
        }
        let read = card.read(sector, count, |n, from| {
            if let Some(to) = sectors.get_mut(n) {
                *to = *from;
            }
        });
        let Err(why) = read else {
            return Ok(());
        };
        say!("aspis loader: sector {sector} of the SD card: {why}");
        // Only a start helps after a failure, and one that fails is tried again with the next read. But
        // another card isn't read in this one's place.
        if card.start().is_ok_and(|f| f.identity != facts.identity) {
            say!("aspis loader: it is another card now");
            self.0 = None;
        }
        Err(ReadError)
    }
}

/// The serial port. Somebody may be there: it can't tell.
struct Console;

impl aspis_unlock::Console for Console {
    fn can_type(&self) -> bool {
        true
    }

    /// The prompt begins with this, so it is where the watchdog is turned off, for good (ADR 0097, rule 1).
    fn drop_keys(&mut self) -> Result<(), ConsoleError> {
        Power::watchdog_off();
        for _ in 0..MOST_DROPPED {
            if Uart::typed().is_none() {
                break;
            }
        }
        Ok(())
    }

    fn key(&mut self) -> Result<Key, ConsoleError> {
        loop {
            match Uart::typed() {
                None => {}
                // A break, or an octet that came damaged, and what the UEFI firmware gives for no
                // character.
                Some(None | Some(0)) => return Ok(Key::Other),
                Some(Some(octet)) => return Ok(Key::Char(octet.into())),
            }
        }
    }

    fn show(&mut self, text: &str) -> Result<(), ConsoleError> {
        text.bytes().for_each(Uart::put);
        Ok(())
    }
}

/// The BCM2711's part for resets and the watchdog.
struct Power;

impl Power {
    /// Its register RSTC, as Trusted Firmware-A has it (`plat/rpi/common/rpi3_pm.c`): what a run-out
    /// watchdog does is in bits 4 and 5, and a write needs a password.
    const RSTC: *mut u32 = 0xfe10_001c as *mut u32;
    const RESETS: u32 = 3 << 4;
    const PASSWORD: u32 = 0x5a << 24;

    fn watchdog_off() {
        // SAFETY: a register of the board's, which nothing else uses before the kernel runs; the tables
        // map its block.
        unsafe {
            let now = Self::RSTC.read_volatile() & 0xff_ffff & !Self::RESETS;
            Self::RSTC.write_volatile(Self::PASSWORD | now);
        }
    }
}

/// The random number generator, which ASPIS's driver starts anew.
struct Generator;

impl Generator {
    const AT: u64 = 0xfe10_4000;
}

impl Registers for Generator {
    fn read(&self, at: u64) -> u32 {
        // SAFETY: a register of the generator's, whose block the tables map.
        unsafe { ((Self::AT + at) as *const u32).read_volatile() }
    }

    fn write(&self, at: u64, value: u32) {
        // SAFETY: as above.
        unsafe { ((Self::AT + at) as *mut u32).write_volatile(value) };
    }
}

/// Random octets for a new lock's salt and step, which must be unique and aren't secret. Each call starts
/// the generator anew.
struct Random;

impl aspis_unlock::Random for Random {
    fn random(&mut self) -> Option<[u8; 16]> {
        let mut raw = [0; rng200::OCTETS];
        let mut generator = rng200::Rng200::new(Generator);
        generator.start();
        if let Err(why) = generator.read(&mut raw, || pause_ms(1)) {
            say!("aspis loader: the random number generator: {why}");
            return None;
        }
        // Its bits aren't all random, so all of them go in.
        Sha512::digest(raw).first_chunk().copied()
    }
}

/// A page for a key, which is cleared when it goes. It never goes if the kernel is entered.
pub struct KeyPage(&'static mut [u8]);

impl KeyPage {
    /// # Safety
    ///
    /// As [`take`].
    unsafe fn new(at: u64) -> Self {
        // SAFETY: the caller's contract.
        Self(unsafe { take(at, PAGE_SIZE) })
    }

    fn used<const N: usize>(&mut self) -> Result<&mut [u8; N], &'static str> {
        let used = self.0.first_chunk_mut();
        used.ok_or("a page is shorter than what is used of it")
    }
}

impl Drop for KeyPage {
    fn drop(&mut self) {
        self.0.zeroize();
        handoff::clean_invalidate(self.0.as_ptr() as usize, self.0.len());
    }
}

/// The pages with keys. Both are filled, or there is none of them.
pub struct KeyPages {
    _disk: KeyPage,
    slot: Option<KeyPage>,
}

/// What the kernel is told of the pages.
pub fn record(pages: &Option<KeyPages>) -> BootKeys {
    BootKeys {
        disk: pages.as_ref().map(|_| DISK_KEY_AT),
        slot: pages
            .as_ref()
            .and_then(|p| p.slot.as_ref().map(|_| SLOT_KEY_AT)),
    }
}

/// The places of the pages in the memory map: free RAM, if there is no key.
pub fn places(keys: &BootKeys) -> [(u64, u64, MemoryType); 2] {
    let kind = |page: Option<u64>| match page {
        Some(_) => MemoryType::BootKeys,
        None => MemoryType::Usable,
    };
    [
        (DISK_KEY_AT, PAGE_SIZE, kind(keys.disk)),
        (SLOT_KEY_AT, PAGE_SIZE, kind(keys.slot)),
    ]
}

/// Looks for the store on the card, and asks for its passphrase. It gives the pages for the storage server
/// and for the key service, if the `image` has that, or none if they have nothing to get.
///
/// # Safety
///
/// Call it once, with the caches on. The heap and both pages must be free RAM.
pub unsafe fn keys(
    image: &[u8],
    disk: Option<&mut Disk>,
) -> Result<Option<KeyPages>, &'static str> {
    let image = initfs::Image::parse(image).map_err(|_| "the initial image is malformed")?;
    if !aspis_unlock::asks(&image) {
        return Ok(None);
    }
    USED.store(true, Ordering::Relaxed);
    // SAFETY: the caller's contract, for all three.
    let (mut page, mut slot) = unsafe {
        heap::open(core::slice::from_raw_parts_mut(
            HEAP_AT as *mut u8,
            HEAP_LEN as usize,
        ));
        (
            KeyPage::new(DISK_KEY_AT),
            aspis_unlock::has_key_service(&image).then(|| KeyPage::new(SLOT_KEY_AT)),
        )
    };
    let used = page.used()?;
    let slot_used = slot.as_mut().map(KeyPage::used).transpose()?;
    let mut on = Machine {
        disks: Disks(disk),
        console: Console,
        random: Random,
        costs: RealCosts,
    };
    let done = wiped::<STACK, _>(|| unlock(&mut on, used, slot_used));
    handoff::forget_registers();
    // 11 ms on a Raspberry Pi 400.
    handoff::clean_invalidate(HEAP_AT as usize, HEAP_LEN as usize);
    crate::clean_own_memory();
    match done {
        Ok(Ready::Page) => Ok(Some(KeyPages { _disk: page, slot })),
        Ok(Ready::Nothing(_)) => Ok(None),
        Err(_) => Err("the disk isn't unlocked"),
    }
}

/// Whether [`keys`] took the heap and the pages. Before that they hold nothing, and may not be RAM.
static USED: AtomicBool = AtomicBool::new(false);

/// Clears the heap, the pages for keys and the registers after a crash, when whatever would have cleared its
/// own no longer runs, and writes them and the stack out of the caches.
///
/// # Safety
///
/// Nothing that was in the heap or in the pages may be used again.
pub unsafe fn clear() {
    if USED.load(Ordering::Relaxed) {
        for (at, len) in [
            (HEAP_AT, HEAP_LEN),
            (DISK_KEY_AT, PAGE_SIZE),
            (SLOT_KEY_AT, PAGE_SIZE),
        ] {
            // SAFETY: RAM, as `keys` needs it, and by the caller's contract nobody else's any more.
            unsafe { take(at, len) };
            handoff::clean_invalidate(at as usize, len as usize);
        }
    }
    handoff::forget_registers();
    crate::clean_own_memory();
}

/// Keeps what was said on the console until somebody presses Enter. The board can't reset by itself
/// meanwhile.
pub fn stay() {
    let mut console = Console;
    let _ = console.drop_keys();
    let _ = console.show("Press Enter to start this board again.\r\n");
    while !matches!(console.key(), Ok(Key::Char('\r' | '\n'))) {}
}
