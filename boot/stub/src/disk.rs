// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The firmware's side of the disk's passphrase: its disks, its random
//! numbers and the pages that go to the storage server and the key service.
//! `aspis-unlock` decides what happens, and is tested on the host.
//!
//! **What is left in memory.** The library clears its keys. This module
//! overwrites what the work left on the stack, and the registers that it
//! may have used, on every way out. [`KeyPage`] clears its page if the boot
//! stops later. The firmware keeps the last typed keys in buffers of its own,
//! which nobody can clear from here: they are in boot services' memory, which
//! the kernel overwrites with zeros before anybody gets it.

use alloc::vec::Vec;

use aspis_crypto::stack::wiped;
use aspis_gpt::ReadError;
use aspis_seal::prompt::Stop;
use aspis_unlock::{Halt, Machine, Ready, stay as stay_on, unlock};
use core::{arch::asm, fmt::Write as _, time::Duration};
use uefi::boot::{self, MemoryType, OpenProtocolAttributes, OpenProtocolParams, ScopedProtocol};
use uefi::proto::ProtocolPointer;
use uefi::proto::device_path::{DevicePath, PoolDevicePath};
use uefi::proto::media::block::BlockIO;
use uefi::proto::pci::PciIoAddress;
use uefi::proto::pci::root_bridge::PciRootBridgeIo;
use uefi::proto::rng::Rng;
use zeroize::Zeroize;

use crate::Stopped;
use crate::console::Console;

/// How much of the stack is overwritten after the prompt. The deepest that it
/// went in QEMU, the firmware's own calls included, was 34,320 octets, in a
/// test build and in a production build (2026-12-23). The firmware's stack
/// has at least 128 KiB (UEFI 2.11, section 2.3.6), of which its own loader
/// and this stub use a few KiB above.
const STACK: usize = 64 << 10;

/// The most that is read at once.
const PIECE: usize = 4096;
const SECTOR: usize = aspis_gpt::SECTOR_SIZE;

/// A protocol that the firmware goes on using itself.
fn shared<P: ProtocolPointer + ?Sized>(handle: uefi::Handle) -> Option<ScopedProtocol<P>> {
    let params = OpenProtocolParams {
        handle,
        agent: boot::image_handle(),
        controller: None,
    };
    // SAFETY: this only reads disks, device paths, the configuration of PCI
    // functions and random numbers, one call at a time, and no driver is
    // unloaded meanwhile. Opened exclusively, a disk would
    // lose its partitions' drivers, and GRUB's files with them.
    unsafe { boot::open_protocol::<P>(params, OpenProtocolAttributes::GetProtocol) }.ok()
}

struct Disk {
    io: ScopedProtocol<BlockIO>,
    media: u32,
    sectors: u64,
    is_for_storage: bool,
}

/// The whole disks that have sectors of 512 octets, in the firmware's order.
struct Disks {
    disks: Vec<Disk>,
    /// Where the firmware reads to: it may want an aligned buffer.
    buffer: &'static mut [u8],
}

/// Has the firmware start its drivers for every device. Until then it has
/// started them for what it booted from and little else, so another disk
/// would be missing without a word, a second store on it too.
fn connect_all() {
    let Ok(handles) = boot::locate_handle_buffer(boot::SearchType::AllHandles) else {
        return;
    };
    for handle in handles.iter() {
        // Most handles are no device, or have their driver.
        let _ = boot::connect_controller(*handle, &[], None, true);
    }
}

/// Which disk the storage server gets.
enum Storage {
    /// The firmware can't say. ASPIS may still find one.
    Unknown,
    /// None: there is no virtio disk.
    None,
    /// The one with this path.
    At(PoolDevicePath),
}

impl Storage {
    /// Looks for the first PCI function that is an
    /// [`aspis_unlock::STORAGE_DISK`], as the PCIe driver will.
    fn find() -> Self {
        let bridges = boot::find_handles::<PciRootBridgeIo>().unwrap_or_default();
        if bridges.is_empty() {
            return Self::Unknown;
        }
        let mut first: Option<((u32, PciIoAddress), PoolDevicePath)> = None;
        for handle in bridges {
            let Some(on_bridge) = Self::on(handle) else {
                return Self::Unknown;
            };
            if let Some(found) = on_bridge
                && first.as_ref().is_none_or(|f| found.0 < f.0)
            {
                first = Some(found);
            }
        }
        first.map_or(Self::None, |(_, path)| Self::At(path))
    }

    /// The first one behind a root bridge, and where: its segment and its
    /// address. `None` if the bridge can't be asked.
    #[allow(clippy::type_complexity)]
    fn on(bridge: uefi::Handle) -> Option<Option<((u32, PciIoAddress), PoolDevicePath)>> {
        let mut io = shared::<PciRootBridgeIo>(bridge)?;
        let functions = io.enumerate().ok()?;
        let (vendor, device) = aspis_unlock::STORAGE_DISK;
        let wanted = u32::from(device) << 16 | u32::from(vendor);
        // By rising address, as the requester IDs rise.
        for at in &functions {
            if io.pci().read_one::<u32>(at.with_register(0)).ok()? == wanted {
                let root = shared::<DevicePath>(bridge)?;
                let path = functions.device_path(&root, *at).ok()?;
                return Some(Some(((functions.segment_nr(), *at), path)));
            }
        }
        Some(None)
    }

    /// Whether it is the disk `handle`: the driver of a virtio disk puts the
    /// disk on the function itself.
    fn is(&self, handle: uefi::Handle) -> bool {
        match self {
            Self::Unknown => true,
            Self::None => false,
            Self::At(path) => shared::<DevicePath>(handle).is_some_and(|p| *p == **path),
        }
    }
}

impl Disks {
    fn new() -> Result<Self, &'static str> {
        connect_all();
        let storage = Storage::find();
        let buffer = crate::pages(MemoryType::LOADER_DATA.0, PIECE, PIECE)?;
        let handles = boot::find_handles::<BlockIO>().unwrap_or_default();
        let mut disks = Vec::new();
        for handle in handles {
            let Some(io) = shared::<BlockIO>(handle) else {
                continue;
            };
            let media = io.media();
            // Each partition is a device of its own too, and a drive may be
            // empty.
            if media.is_logical_partition() || !media.is_media_present() {
                continue;
            }
            if media.block_size() as usize != SECTOR || media.io_align() as usize > PIECE {
                say!(
                    "A disk with sectors of {} octets isn't used.",
                    media.block_size()
                );
                continue;
            }
            disks.push(Disk {
                media: media.media_id(),
                sectors: media.last_block().saturating_add(1),
                is_for_storage: storage.is(handle),
                io,
            });
        }
        Ok(Self { disks, buffer })
    }
}

impl aspis_unlock::Disks for Disks {
    fn count(&self) -> usize {
        self.disks.len()
    }

    fn sectors(&self, disk: usize) -> u64 {
        self.disks[disk].sectors
    }

    fn is_for_storage(&self, disk: usize) -> bool {
        self.disks[disk].is_for_storage
    }

    fn read(&mut self, disk: usize, sector: u64, into: &mut [u8]) -> Result<(), ReadError> {
        let disk = &mut self.disks[disk];
        for (n, part) in into.chunks_mut(PIECE).enumerate() {
            let from = &mut self.buffer[..part.len()];
            let at = sector + (n * PIECE / SECTOR) as u64;
            let read = disk.io.read_blocks(disk.media, at, from);
            read.map_err(|_| ReadError)?;
            part.copy_from_slice(from);
        }
        Ok(())
    }
}

impl Drop for Disks {
    fn drop(&mut self) {
        give_back(self.buffer);
    }
}

/// Gives pages from [`crate::pages`] back, which nothing uses any more.
fn give_back(pages: &mut [u8]) {
    let Some(at) = core::ptr::NonNull::new(pages.as_mut_ptr()) else {
        return;
    };
    // SAFETY: they came from `allocate_pages`, one page each, and whoever
    // calls this is about to forget them.
    let _ = unsafe { boot::free_pages(at, pages.len().div_ceil(4096)) };
}

/// `EFI_RNG_PROTOCOL`, if the firmware has one.
struct Random(Option<ScopedProtocol<Rng>>);

impl aspis_unlock::Random for Random {
    fn random(&mut self) -> Option<[u8; 16]> {
        let mut octets = [0; 16];
        self.0.as_mut()?.get_rng(None, &mut octets).ok()?;
        Some(octets)
    }
}

/// A test build takes the weak cost too, so that its boots don't wait for
/// Argon2id in an emulator. It never makes or takes another one that a
/// product wouldn't.
#[cfg(aspis_test_build)]
struct Costs;

#[cfg(aspis_test_build)]
impl aspis_unlock::Costs for Costs {
    fn judge(
        &self,
        lock: &[u8; aspis_seal::lock::LEN],
    ) -> Result<(aspis_seal::lock::Lock, aspis_seal::SealCost), aspis_seal::Error> {
        aspis_seal::lock::Lock::judge_allowing_the_weak_cost_for_tests(lock)
    }

    fn for_new(
        &self,
    ) -> Result<(aspis_seal::SealCost, aspis_crypto::argon2::Memory), aspis_seal::Error> {
        let weak = aspis_seal::SealCost::weak_for_tests();
        Ok((weak, weak.reserve()?))
    }
}

#[cfg(not(aspis_test_build))]
use aspis_unlock::RealCosts as Costs;

/// A page for a key, which is cleared when it goes. It never goes if the
/// kernel is entered.
pub struct KeyPage(&'static mut [u8]);

impl KeyPage {
    /// A page of zeros, of the memory type that the kernel passes on unread.
    fn new() -> Result<Self, Stopped> {
        Ok(Self(crate::pages(crate::MT_BOOT_KEYS, 4096, 4096)?))
    }

    /// The octets at its start that are used of it.
    fn used<const N: usize>(&mut self) -> Result<&mut [u8; N], Stopped> {
        let used = self.0.first_chunk_mut();
        used.ok_or_else(|| "a page is shorter than what is used of it".into())
    }

    /// Where it is.
    pub fn address(&self) -> u64 {
        self.0.as_ptr() as u64
    }

    /// How long it is.
    pub fn size(&self) -> usize {
        self.0.len()
    }
}

impl Drop for KeyPage {
    fn drop(&mut self) {
        self.0.zeroize();
        give_back(self.0);
    }
}

/// The pages with keys. Both are filled, or there is none of them.
pub struct KeyPages {
    /// The storage server's, with the disk's key or what a new lock is made
    /// with (C22).
    pub disk: KeyPage,
    /// The key service's, with the key of the genesis slot (C25), if the
    /// initial image has that program.
    pub slot: Option<KeyPage>,
}

impl KeyPages {
    /// Each page that there is.
    pub fn each(&self) -> impl Iterator<Item = &KeyPage> {
        [&self.disk].into_iter().chain(&self.slot)
    }
}

/// Looks for the store's disk, and asks for its passphrase. It gives the page
/// for the storage server, and with a `key_service` that one's too, or none if
/// they have nothing to get.
///
/// A halt's text [`stay`]s, once all that is secret is cleared.
pub fn keys(key_service: bool) -> Result<Option<KeyPages>, Stopped> {
    // The firmware resets a computer whose loader takes longer than five
    // minutes. A person may.
    let _ = boot::set_watchdog_timer(0, 0x1_0000, None);
    // Before anybody types: later there may be a key, and no page for it.
    let mut pages = KeyPages {
        disk: KeyPage::new()?,
        slot: key_service.then(KeyPage::new).transpose()?,
    };
    let disk = pages.disk.used()?;
    let slot = pages.slot.as_mut().map(KeyPage::used).transpose()?;
    let mut on = Machine {
        disks: Disks::new()?,
        console: Console::new(),
        random: Random(boot::get_handle_for_protocol::<Rng>().ok().and_then(shared)),
        costs: Costs,
    };
    let done = wiped::<STACK, _>(|| unlock(&mut on, disk, slot));
    forget_registers();
    match done {
        Ok(Ready::Page) => Ok(Some(pages)),
        Ok(Ready::Nothing(_)) => Ok(None),
        Err(halt) => Err(Stopped {
            why: match halt {
                Halt::Prompt(Stop::Console) => "the console failed, and the disk is locked",
                _ => "the disk isn't unlocked",
            },
            stays: true,
        }),
    }
}

/// Waits until somebody presses Enter, or for good if nobody can.
pub fn stay() {
    while stay_on(&mut Console::new()).is_err() {
        // A key that can't be read now may be read later.
        boot::stall(Duration::from_secs(60));
    }
}

/// Clears the registers that a function may use without putting back what was
/// there: the others have what they had before the prompt.
fn forget_registers() {
    // SAFETY: it writes only registers that it says it writes.
    unsafe {
        asm!(
            "mov x0, xzr",
            "mov x1, xzr",
            "mov x2, xzr",
            "mov x3, xzr",
            "mov x4, xzr",
            "mov x5, xzr",
            "mov x6, xzr",
            "mov x7, xzr",
            "mov x8, xzr",
            "mov x9, xzr",
            "mov x10, xzr",
            "mov x11, xzr",
            "mov x12, xzr",
            "mov x13, xzr",
            "mov x14, xzr",
            "mov x15, xzr",
            "mov x16, xzr",
            "mov x17, xzr",
            "movi v0.2d, #0",
            "movi v1.2d, #0",
            "movi v2.2d, #0",
            "movi v3.2d, #0",
            "movi v4.2d, #0",
            "movi v5.2d, #0",
            "movi v6.2d, #0",
            "movi v7.2d, #0",
            "movi v16.2d, #0",
            "movi v17.2d, #0",
            "movi v18.2d, #0",
            "movi v19.2d, #0",
            "movi v20.2d, #0",
            "movi v21.2d, #0",
            "movi v22.2d, #0",
            "movi v23.2d, #0",
            "movi v24.2d, #0",
            "movi v25.2d, #0",
            "movi v26.2d, #0",
            "movi v27.2d, #0",
            "movi v28.2d, #0",
            "movi v29.2d, #0",
            "movi v30.2d, #0",
            "movi v31.2d, #0",
            clobber_abi("C"),
            options(nomem, nostack),
        );
    }
}
