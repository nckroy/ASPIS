// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A driver's windows (ADR 0075; C20b): [`Mmio`] onto a device's registers,
//! and [`Dma`] onto memory that the device reads and writes too.
//!
//! **An access is one instruction of its size,** which the compiler neither
//! repeats, splits, merges nor drops, and whose address is a register
//! alone. A form that also moves that register, which the compiler may pick
//! for a volatile access, can't be emulated by a hypervisor. So they are
//! written in assembly for the target. A host has volatile accesses.
//!
//! **An access out of place panics:** one that isn't at a multiple of its
//! size, or not inside the window. It is a driver's mistake, never
//! something that a device can cause.

use aspis_interfaces::aspis::kernel::device_memory::v1 as device_memory;
use idl_rt::error::CallError;

use super::{Area, PAGE, Rw, SpaceError};
use crate::kernel::DeviceMemory;

/// A device memory call's error.
pub type DeviceError = CallError<'static, device_memory::errors::Error<'static>>;

/// One access of a size, as a load and a store.
macro_rules! access {
    ($load:ident, $store:ident, $t:ty, $ldr:literal, $str:literal, $of:literal) => {
        /// Loads once from `p`.
        ///
        /// # Safety
        ///
        /// `p` is mapped readable, and a multiple of the access's size.
        unsafe fn $load(p: *mut u8) -> $t {
            let p = p.cast::<$t>();
            #[cfg(all(target_arch = "aarch64", target_os = "none"))]
            {
                let v;
                // SAFETY: the caller's promise. It reads memory that `p`
                // names alone, and changes no flags.
                unsafe {
                    core::arch::asm!(
                        concat!($ldr, " {v", $of, "}, [{p}]"),
                        v = out(reg) v,
                        p = in(reg) p,
                        options(nostack, preserves_flags),
                    );
                }
                <$t>::from_le(v)
            }
            #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
            // SAFETY: the caller's promise.
            <$t>::from_le(unsafe { p.read_volatile() })
        }

        /// Stores once to `p`.
        ///
        /// # Safety
        ///
        /// `p` is mapped writable, and a multiple of the access's size.
        unsafe fn $store(p: *mut u8, v: $t) {
            let (p, v) = (p.cast::<$t>(), v.to_le());
            #[cfg(all(target_arch = "aarch64", target_os = "none"))]
            // SAFETY: the caller's promise. It writes memory that `p` names
            // alone, and changes no flags.
            unsafe {
                core::arch::asm!(
                    concat!($str, " {v", $of, "}, [{p}]"),
                    v = in(reg) v,
                    p = in(reg) p,
                    options(nostack, preserves_flags),
                );
            }
            #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
            // SAFETY: the caller's promise.
            unsafe {
                p.write_volatile(v)
            }
        }
    };
}

access!(load8, store8, u8, "ldrb", "strb", ":w");
access!(load16, store16, u16, "ldrh", "strh", ":w");
access!(load32, store32, u32, "ldr", "str", ":w");
access!(load64, store64, u64, "ldr", "str", ":x");

/// The pointer to the octet `at` of the window at `base` of `len` octets,
/// for an access of `size`. It panics if that is out of place.
fn place(base: u64, len: u64, at: u64, size: u64) -> *mut u8 {
    let inside = at.checked_add(size).is_some_and(|end| end <= len);
    assert!(
        inside && at.is_multiple_of(size),
        "an access of {size} octets at {at:#x} of a window of {len:#x}"
    );
    core::ptr::with_exposed_provenance_mut::<u8>(base as usize).wrapping_add(at as usize)
}

/// Both windows' accesses of one size, by the window's address and length.
macro_rules! accesses {
    ($at:ty, $read:ident, $write:ident, $load:ident, $store:ident, $t:ty) => {
        /// Loads the little-endian value at `at`.
        pub fn $read(&self, at: $at) -> $t {
            let p = place(
                self.address(),
                self.len(),
                at as u64,
                size_of::<$t>() as u64,
            );
            // SAFETY: the area's promise, and the map's rights: the window
            // is mapped readable while `self` lives, and `place` keeps the
            // access inside it and aligned, since a window starts at a
            // page.
            unsafe { $load(p) }
        }

        /// Stores the little-endian `value` at `at`.
        pub fn $write(&self, at: $at, value: $t) {
            let p = place(
                self.address(),
                self.len(),
                at as u64,
                size_of::<$t>() as u64,
            );
            // SAFETY: as for the load, for a window that is mapped
            // writable.
            unsafe { $store(p, value) }
        }
    };
}

/// A window onto a device's registers (module docs). They are mapped as
/// device memory, so the accesses to one device reach it in the order of
/// the program.
#[derive(Debug)]
pub struct Mmio {
    area: Area,
}

impl Mmio {
    /// Maps `area.pages()` pages of `memory`, from page `offset`, read-write
    /// over the whole area. The kernel refuses a range that isn't inside the
    /// object. On an error, nothing is mapped and the area comes back.
    pub fn map_in(
        area: Area,
        memory: DeviceMemory,
        offset: u64,
    ) -> Result<Mmio, (Area, DeviceError)> {
        use device_memory::types::MapRights;
        let mapped = device_memory::Calls::map(
            &memory,
            area.space.slot(),
            area.base,
            offset,
            area.pages,
            MapRights(MapRights::READ.0 | MapRights::WRITE.0),
            // A device mapping never waits for a page, but names a timeout.
            0,
        );
        match mapped {
            Ok(()) => Ok(Mmio { area }),
            Err(e) => Err((area, e)),
        }
    }

    /// The window's address.
    pub fn address(&self) -> u64 {
        self.area.base
    }

    /// Its length in octets.
    #[allow(clippy::len_without_is_empty)] // It has a page at least.
    pub fn len(&self) -> u64 {
        self.area.pages * PAGE
    }

    accesses!(u64, read8, write8, load8, store8, u8);
    accesses!(u64, read16, write16, load16, store16, u16);
    accesses!(u64, read32, write32, load32, store32, u32);

    /// Waits until every access before it is done, and lets nothing after it
    /// begin sooner. Between a register's read and the node's count
    /// ([`crate::time::now`]) it takes this, or the count may be read while
    /// the register still is, and the other way round.
    pub fn settle(&self) {
        // SAFETY: barriers touch no memory, register or flag. The compiler
        // moves no access of memory across them, since it isn't told that.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("dsb sy", "isb", options(nostack, preserves_flags));
        }
        #[cfg(not(target_arch = "aarch64"))]
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// Unmaps the window, and gives its area back (see [`Area`]'s `unmap`:
    /// on an error the area is dropped).
    pub fn unmap(self) -> Result<Area, SpaceError> {
        self.area.unmap()
    }
}

/// A window onto memory that a device reads and writes too (module docs):
/// an [`Rw`] with accesses of one instruction, and the barriers that order
/// them as the device sees them. No reference into it is ever made. The
/// window doesn't know where the device sees the memory: that is
/// `aspis.kernel.device`'s.
#[derive(Debug)]
pub struct Dma {
    window: Rw,
}

impl From<Rw> for Dma {
    fn from(window: Rw) -> Dma {
        Dma { window }
    }
}

/// A barrier of the outer shareable domain, which holds the devices.
macro_rules! barrier {
    ($(#[$doc:meta])* $name:ident, $which:literal) => {
        $(#[$doc])*
        pub fn $name(&self) {
            // SAFETY: a barrier touches no memory, register or flag. The
            // compiler moves no access of memory across it, since it isn't
            // told that.
            #[cfg(target_arch = "aarch64")]
            unsafe {
                core::arch::asm!(concat!("dmb ", $which), options(nostack, preserves_flags));
            }
            #[cfg(not(target_arch = "aarch64"))]
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        }
    };
}

impl Dma {
    fn address(&self) -> u64 {
        self.window.address()
    }

    /// Its length in octets.
    #[allow(clippy::len_without_is_empty)] // It has a page at least.
    pub fn len(&self) -> u64 {
        self.window.len()
    }

    accesses!(usize, read8, write8, load8, store8, u8);
    accesses!(usize, read16, write16, load16, store16, u16);
    accesses!(usize, read32, write32, load32, store32, u32);
    accesses!(usize, read64, write64, load64, store64, u64);

    /// Copies `from` into the memory at `at`, in any number of accesses.
    pub fn copy_in(&self, at: usize, from: &[u8]) {
        let inside = self.window.write(at as u64, from);
        assert!(inside, "a copy to {at:#x} leaves the window");
    }

    /// Copies the memory at `at` out to `to`, in any number of accesses.
    /// The device may write meanwhile, so what comes out may be torn.
    pub fn copy_out(&self, at: usize, to: &mut [u8]) {
        let inside = self.window.read(at as u64, to);
        assert!(inside, "a copy from {at:#x} leaves the window");
    }

    /// Writes zeros over the whole of it.
    pub fn zero(&self) {
        self.window.zero(0, self.window.len());
    }

    barrier! {
        /// Every load before it comes before every access after it.
        acquire, "oshld"
    }
    barrier! {
        /// Every store before it comes before every store after it, those to
        /// registers too.
        publish, "oshst"
    }
    barrier! {
        /// Every access before it comes before every access after it, those
        /// to registers too.
        full, "osh"
    }

    /// The window that it was.
    pub fn into_window(self) -> Rw {
        self.window
    }
}
