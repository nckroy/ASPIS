// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Windows: the process's own mappings of memory objects, through which it
//! reads an executable or writes another process's pages (ADR 0057; the
//! spawn engine's loading steps, kernel specification "Native spawn and
//! program loading").
//!
//! - [`Ro`] maps pages of an **immutable** object read-only and lends them
//!   as a `&[u8]`. Immutability is what makes the slice sound: the pages
//!   can't change while it is borrowed. The object's `info` must show the
//!   immutable flag (bit 8), its kind must not be pager-backed, and the
//!   range must lie inside the object, before anything is mapped; so an
//!   executable given to spawn is checked once, here (ADR 0060, rule 2).
//!   A pager-backed object may be immutable, but its pager may evict its
//!   pages and supply them again, and the kernel can't check that the
//!   octets are the same (ADR 0057, rule 1); a fault on one would also
//!   wait on that pager. So neither the slice nor the window's bounded
//!   wait would hold, and an `Ro` refuses such an object. Reading
//!   executables a file server pages is open, owned by C49 (kernel
//!   specification, K82).
//!
//! Either window also relies on its capability staying: revoking the
//! object's capability, or one it derives from, unmaps the window (ADR
//! 0057, rule 3), and the next access faults in the holder's thread. A
//! holder whose capability came from someone it doesn't trust, as a
//! spawner's from its caller, must keep that caller from revoking it
//! while the window lives (kernel specification, K83).
//! - [`Rw`] maps pages read-write and copies octets in and out with
//!   volatile accesses: another process, or the kernel, may use the same
//!   pages, so no reference into them is ever made.
//! - [`Shared`] maps pages that somebody else writes, read-only, and copies
//!   octets out in the same way: such as the entropy service's generation
//!   word (ADR 0076). Its holder needs no right to write them.
//! - [`Paged`] maps pages of an object that a pager backs, to read or to
//!   read and write, with the time that an access may wait for the pager.
//!   The pager itself names 0 (below).
//!
//! - [`Only`] maps the one page of a boot object that no other process maps
//!   meanwhile, and lends it as a `&mut`: the page in which the boot stub
//!   hands over the disk's key. A secret is so used where it lies, and never
//!   copied.
//!
//! A driver has two more ([`Mmio`] and [`Dma`]), for a device's registers
//! and for the memory it shares with the device.
//!
//! **Areas.** A window lies in an [`Area`]: a range of the process's own
//! address space that its holder alone maps and unmaps. Making one is the
//! single promise ([`Area::new`] is `unsafe`); windows are then made inside
//! it safely ([`Ro::map_in`], [`Rw::map_in`]), each owning its pages, and
//! split and joined areas share one range among several windows. So a
//! crate that maps many windows, such as the spawn engine, needs no
//! `unsafe` of its own. A program gets its first one from
//! [`crate::start::Start::area`]. [`Ro::map`] and [`Rw::map`] make the area and the
//! window in one step.
//!
//! **Somebody else's memory.** [`Theirs`] maps pages of an object that
//! somebody else controls, such as a client's picture (ADR 0080, rule 2).
//! Its owner may write the pages, drop them or take the object back at any
//! time, and an access through a mapping would then fault. So nothing here
//! reads the mapping: the kernel does (`address_space/read_memory`), which
//! answers with an error instead. That takes a call for each 512 octets. For
//! more, such as a picture, a [`RowCopier`](crate::row_copier::RowCopier) has
//! a thread that loads from the mapping, and may fault. A [`Copier`] is made of the same, for
//! octets that are read once, such as the body of a long message (ADR 0064,
//! rule 11): it maps what it needs for each copy, and unmaps it after.
//!
//! **A pager's own window.** The access to a page that isn't resident waits
//! for the object's pager. A pager that waits so waits for itself, and all
//! who wait for its pages wait with it. So a pager gives its windows a time
//! of 0. Then the access never waits and never asks: where the page isn't
//! resident, the thread takes a page-deadline fault at once (ADR 0056, rule
//! 4), and whoever looks after the process sees it end. That is for a pager
//! alone, and only for pages that it knows to be resident, from
//! `pager_object/query`, and that nobody but itself evicts. Whoever doesn't
//! know it names a time that it can wait.
//!
//! A window stays mapped until [`Ro::unmap`], [`Rw::unmap`] or
//! [`Paged::unmap`], which give its area back; dropping one leaves the mapping in place, which is sound
//! (nothing reads it again) but keeps its area busy.
//!
//! **On a host** the calls go to the thread's backend, which maps
//! nothing: the caller passes memory of its own at the window's address,
//! and the backend sees the calls.

mod device;

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aspis_interfaces::aspis::kernel::{address_space::v1 as space, memory::v1 as memory};
use idl_rt::error::{CallError, ErrorKind, Outcome};

use crate::kernel::{AddressSpace, Memory};

pub use device::{DeviceError, Dma, Mmio};

/// A page.
const PAGE: u64 = 4096;
/// The pages whose addresses one page table of the kernel's holds.
const TABLE: u64 = 512;

/// `memory/info`'s immutable flag (`aspis.kernel.memory`).
pub const IMMUTABLE: u64 = 1 << 8;

/// `memory/info`'s flag of a boot object (`aspis.kernel.memory`): memory that
/// the boot stub or the firmware left, which the kernel never clears, moves
/// or pages.
pub const BOOT_OBJECT: u64 = 1 << 13;

/// `memory/info`'s kind field, bits 0 and 1 (`aspis.kernel.memory`).
pub const KIND_MASK: u64 = 0b11;

/// `memory/info`'s kind for a pager-backed object.
pub const KIND_PAGER_BACKED: u64 = 2;

/// Whether `memory/info`'s flags word `flags` is a pager-backed object's.
pub const fn pager_backed(flags: u64) -> bool {
    flags & KIND_MASK == KIND_PAGER_BACKED
}

/// A memory call's error.
pub type MemoryError = CallError<'static, memory::errors::Error<'static>>;
/// An address-space call's error.
pub type SpaceError = CallError<'static, space::errors::Error<'static>>;

/// Why a window wasn't made. Nothing was mapped.
#[derive(Clone, Debug, PartialEq)]
pub enum WindowError {
    /// `memory/info` failed.
    Info(MemoryError),
    /// The object isn't immutable (an [`Ro`] only).
    NotImmutable,
    /// The object is pager-backed, whose pages its pager may supply again
    /// with other octets (an [`Ro`] only; module docs).
    PagerBacked,
    /// The range is empty, overflows, or passes the object's end.
    BadRange,
    /// The object isn't a page that one process alone can have (an [`Only`]
    /// alone).
    NotOnly,
    /// The process has an [`Only`] already.
    Taken,
    /// The map failed.
    Map(MemoryError),
    /// A page that was mapped for a moment can't be unmapped again
    /// ([`Area::with_tables`] alone). Its area is lost.
    Unmap(SpaceError),
}

/// Checks that `[offset, offset + pages)` lies inside the object, and for
/// an [`Ro`] that it is immutable and not pager-backed. Returns the
/// object's pages.
fn check(memory: Memory, offset: u64, pages: u64, immutable: bool) -> Result<u64, WindowError> {
    let info = memory::Calls::info(&memory).map_err(WindowError::Info)?;
    if immutable && info.flags & IMMUTABLE == 0 {
        return Err(WindowError::NotImmutable);
    }
    if immutable && pager_backed(info.flags) {
        return Err(WindowError::PagerBacked);
    }
    let end = offset.checked_add(pages).ok_or(WindowError::BadRange)?;
    if pages == 0 || end > info.pages || pages.checked_mul(PAGE).is_none() {
        return Err(WindowError::BadRange);
    }
    Ok(info.pages)
}

/// A range of the process's own address space set aside for windows:
/// whoever holds an `Area` is the only one who maps or unmaps there
/// (module docs). [`Area::new`] is the one promise, made once; windows are
/// then made safely inside it ([`Ro::map_in`], [`Rw::map_in`]), each
/// owning the pages it maps and giving them back when unmapped.
/// [`Area::split`] and [`Area::join`] share an area out, so a spawner can
/// hold several windows at once.
#[derive(Debug, PartialEq, Eq)]
pub struct Area {
    space: AddressSpace,
    base: u64,
    pages: u64,
}

impl Area {
    /// The `pages` pages from `base`, page-aligned, of `space`. None if
    /// `base` isn't page-aligned, `pages` is 0, or the range overflows.
    ///
    /// # Safety
    ///
    /// `space` is the calling process's own address space, and nothing
    /// else maps or unmaps `[base, base + pages × 4096)` while the area,
    /// or any area or window made from it, lives. On a host, that range is
    /// memory the caller owns, valid for reads and writes for as long.
    pub unsafe fn new(space: AddressSpace, base: u64, pages: u64) -> Option<Area> {
        let len = pages.checked_mul(PAGE)?;
        base.checked_add(len)?;
        (base.is_multiple_of(PAGE) && pages > 0).then_some(Area { space, base, pages })
    }

    /// The address space it lies in.
    pub fn space(&self) -> AddressSpace {
        self.space
    }

    /// Its first page's address.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Its length in pages, never 0.
    pub fn pages(&self) -> u64 {
        self.pages
    }

    /// Splits off its first `pages` pages, and the rest, if any. Refused,
    /// with the area back, for 0 pages or more than it has.
    pub fn split(self, pages: u64) -> Result<(Area, Option<Area>), Area> {
        if pages == 0 || pages > self.pages {
            return Err(self);
        }
        let rest = (pages < self.pages).then(|| Area {
            space: self.space,
            base: self.base + pages * PAGE,
            pages: self.pages - pages,
        });
        Ok((
            Area {
                space: self.space,
                base: self.base,
                pages,
            },
            rest,
        ))
    }

    /// Joins `next`, which starts where this area ends, in the same space.
    /// Refused, with both back, otherwise.
    pub fn join(self, next: Area) -> Result<Area, (Area, Area)> {
        if self.space != next.space || self.base + self.pages * PAGE != next.base {
            return Err((self, next));
        }
        Ok(Area {
            space: self.space,
            base: self.base,
            pages: self.pages + next.pages,
        })
    }

    /// Has the kernel make every page table that a window in this area can
    /// need. It takes one from the process's job at the first access to each
    /// 2 MiB of addresses, and keeps it when a window is unmapped, until the
    /// process ends. So whoever maps somebody else's memory
    /// ([`Theirs::map_to_load`]) does this first: then no window there takes
    /// anything more of the job, and none of its loads can miss a table.
    ///
    /// `page` is the process's own, of one page or more. It is mapped, read
    /// and unmapped again in each 2 MiB. A load that finds the job without a
    /// free page waits until the job is lent one, as at any first access.
    pub fn with_tables(self, page: Memory) -> Result<Area, WindowError> {
        let end = self.base + self.pages * PAGE;
        let mut at = self.base;
        while at < end {
            let one = Area {
                space: self.space,
                base: at,
                pages: 1,
            };
            one.map(page, 0, memory::types::MapRights::READ, NO_PAGER_TIMEOUT)?;
            let p = core::ptr::with_exposed_provenance::<u8>(at as usize);
            // SAFETY: the area's promise: the page is the process's own, and
            // nobody else maps or unmaps it. It was just mapped to read, and
            // any octet is a good value.
            unsafe { p.read_volatile() };
            one.unmap().map_err(WindowError::Unmap)?;
            at = (at / (TABLE * PAGE) + 1) * (TABLE * PAGE);
        }
        Ok(self)
    }

    /// Maps `self.pages` pages of `memory` from page `offset` over the
    /// whole area, with `rights`. An access waits for a page's pager for at
    /// most `fetch` counts. Nothing is mapped on an error.
    fn map(
        &self,
        memory: Memory,
        offset: u64,
        rights: memory::types::MapRights,
        fetch: u64,
    ) -> Result<(), WindowError> {
        memory::Calls::map(
            &memory,
            self.space.slot(),
            self.base,
            offset,
            self.pages,
            rights,
            fetch,
        )
        .map_err(WindowError::Map)
    }

    /// Unmaps the area, and gives it back. On an error it is dropped: its
    /// pages may still be mapped, so nothing may map there again.
    fn unmap(self) -> Result<Area, SpaceError> {
        space::Calls::unmap(&self.space, self.base, self.pages)?;
        Ok(self)
    }
}

/// The fetch timeout every map of the runtime and the spawn engine names:
/// a mapping whose pages come from no pager must name one, and the kernel
/// refuses the default there ("invalid argument"; kernel specification,
/// "Mapping"). The longest it takes, 2^62 counts, as the kernel's root
/// build names for the root server's mappings. It is meant for pages that
/// come from no pager, which never wait on one, so there the value is
/// never used: an [`Ro`] refuses a pager-backed object, and the spawn
/// engine maps nothing else that a pager backs. A mapping of a
/// pager-backed object, or of a clone that reads through one, would wait
/// up to this long, so such a caller names a timeout of its own ([`Paged`]).
pub const NO_PAGER_TIMEOUT: u64 = 1 << 62;

/// A read-only window onto an immutable object (module docs).
#[derive(Debug)]
pub struct Ro {
    area: Area,
}

impl Ro {
    /// Maps `pages` pages of `memory`, from page `offset`, read-only at
    /// `address` in `space`, after checking that the object is immutable,
    /// not pager-backed, and the range inside it.
    ///
    /// # Safety
    ///
    /// As for [`Area::new`], over `[address, address + pages × 4096)`:
    /// `space` is the calling process's own, and nothing else maps or
    /// unmaps the range while the window lives. On a host, memory the
    /// caller owns, readable and unchanged while the window lives.
    pub unsafe fn map(
        memory: Memory,
        space: AddressSpace,
        address: u64,
        offset: u64,
        pages: u64,
    ) -> Result<Ro, WindowError> {
        // SAFETY: the caller's promise, which is `Area::new`'s.
        let area = unsafe { Area::new(space, address, pages) }.ok_or(WindowError::BadRange)?;
        Ro::map_in(area, memory, offset).map_err(|(_, e)| e)
    }

    /// Maps `area.pages()` pages of `memory`, from page `offset`, read-only
    /// over the whole area, after checking that the object is immutable,
    /// not pager-backed, and the range inside it. On an error, nothing is
    /// mapped and the area comes back.
    pub fn map_in(area: Area, memory: Memory, offset: u64) -> Result<Ro, (Area, WindowError)> {
        if let Err(e) = check(memory, offset, area.pages, true) {
            return Err((area, e));
        }
        match area.map(
            memory,
            offset,
            memory::types::MapRights::READ,
            NO_PAGER_TIMEOUT,
        ) {
            Ok(()) => Ok(Ro { area }),
            Err(e) => Err((area, e)),
        }
    }

    /// The window's address.
    pub fn address(&self) -> u64 {
        self.area.base
    }

    /// The mapped octets.
    pub fn bytes(&self) -> &[u8] {
        let p = core::ptr::with_exposed_provenance::<u8>(self.area.base as usize);
        // SAFETY: the area's promise: the range is the process's own and
        // nobody else maps or unmaps it; it was mapped read-only from an
        // immutable object that no pager backs (`check`), so no pager can
        // supply its pages again, and it stays mapped and unchanged while
        // `self` lives. The slice borrows `self`, so it can't outlive the window,
        // and `unmap` takes `self`. Its length is `pages × 4096`, which
        // `Area::new` kept from overflowing.
        unsafe { core::slice::from_raw_parts(p, (self.area.pages * PAGE) as usize) }
    }

    /// Keeps the window for the process's life, for octets that every
    /// thread reads, and gives them.
    pub fn keep(self) -> &'static [u8] {
        let p = core::ptr::with_exposed_provenance::<u8>(self.area.base as usize);
        // SAFETY: as for `bytes`. The window is consumed here, so nothing
        // can unmap it any more, and its area is never given back: the
        // area's promise then holds for the process's life.
        unsafe { core::slice::from_raw_parts(p, (self.area.pages * PAGE) as usize) }
    }

    /// Unmaps the window, and gives its area back (see [`Area`]'s
    /// `unmap`: on an error the area is dropped).
    pub fn unmap(self) -> Result<Area, SpaceError> {
        self.area.unmap()
    }
}

/// A read-write window (module docs).
#[derive(Debug)]
pub struct Rw {
    area: Area,
}

/// Rows of octets that lie in one window and go to another, such as a part of
/// a picture. All of it is in octets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rows {
    /// Where the first row begins, in the window that it is read from, and
    /// how far it is from one row's beginning to the next's there.
    pub from: u64,
    pub from_stride: u64,
    /// The same in the window that it is written to.
    pub to: u64,
    pub to_stride: u64,
    /// A row's length.
    pub octets: u64,
    /// How many there are.
    pub count: u64,
}

impl Rows {
    /// Whether every row lies in the first `from` octets of the one window,
    /// and in the first `to` of the other.
    fn inside(&self, from: u64, to: u64) -> bool {
        let Some(steps) = self.count.checked_sub(1) else {
            return true;
        };
        let within = |first: u64, stride: u64, len: u64| {
            let last = steps.checked_mul(stride).and_then(|n| n.checked_add(first));
            let end = last.and_then(|n| n.checked_add(self.octets));
            end.is_some_and(|end| end <= len)
        };
        within(self.from, self.from_stride, from) && within(self.to, self.to_stride, to)
    }

    /// The same rows by their addresses, in windows at `from` and `to`. They
    /// are [`Rows::inside`] them.
    fn at(&self, from: u64, to: u64) -> Rows {
        Rows {
            from: self.from.wrapping_add(from),
            to: self.to.wrapping_add(to),
            ..*self
        }
    }
}

/// Copies rows, whose places are addresses here, with plain volatile loads
/// and stores, in words of 64 bits where both sides are aligned alike.
///
/// # Safety
///
/// Every row lies inside two windows, each of which is a mapping of the
/// calling process's own, for as long as this runs. The one that is written
/// may be, nothing else in this process uses it meanwhile, and no reference
/// into either is alive. A load may fault, where somebody else took the page
/// away, only on a thread that then never runs on from there.
pub(crate) unsafe fn copy_rows(rows: &Rows) {
    if rows.octets == 0 {
        return;
    }
    for row in 0..rows.count {
        let from = rows.from + row * rows.from_stride;
        let to = rows.to + row * rows.to_stride;
        // SAFETY: the caller's promise, for this row.
        unsafe { copy_row(from as usize, to as usize, rows.octets as usize) };
    }
}

/// One row of [`copy_rows`].
///
/// # Safety
///
/// As for [`copy_rows`], for `n` octets from the addresses `from` and `to`.
unsafe fn copy_row(from: usize, to: usize, n: usize) {
    // The longest word at whose multiples both sides are at once.
    let word = match (from ^ to) % 8 {
        0 => 8,
        4 => 4,
        _ => 1,
    };
    // Single octets up to the first whole word, and after the last.
    let head = (from.wrapping_neg() % word).min(n);
    let words = (n - head) / word;
    let tail = head + words * word;
    // SAFETY: the three parts are the caller's `n` octets, each once. The
    // middle one begins at a multiple of `word` on both sides.
    unsafe {
        copy_words::<u8>(from, to, head);
        match word {
            8 => copy_words::<u64>(from + head, to + head, words),
            4 => copy_words::<u32>(from + head, to + head, words),
            _ => copy_words::<u8>(from + head, to + head, words),
        }
        copy_words::<u8>(from + tail, to + tail, n - tail);
    }
}

/// So many words from the address `from` to the address `to`. They are
/// volatile accesses, since another process may write the one side, and reads
/// the other.
///
/// # Safety
///
/// As for [`copy_rows`], for these words. Both addresses are aligned for `T`,
/// for which any octets are good.
unsafe fn copy_words<T>(from: usize, to: usize, count: usize) {
    let from = core::ptr::with_exposed_provenance::<T>(from);
    let to = core::ptr::with_exposed_provenance_mut::<T>(to);
    for i in 0..count {
        // SAFETY: the caller's promise, for word `i` of `count`.
        unsafe { to.add(i).write_volatile(from.add(i).read_volatile()) };
    }
}

/// Read and write, as a mapping's rights.
const READ_WRITE: memory::types::MapRights =
    memory::types::MapRights(memory::types::MapRights::READ.0 | memory::types::MapRights::WRITE.0);

impl Rw {
    /// Maps `pages` pages of `memory`, from page `offset`, read-write at
    /// `address` in `space`, after checking that the range is inside the
    /// object.
    ///
    /// # Safety
    ///
    /// As for [`Area::new`], over `[address, address + pages × 4096)`:
    /// `space` is the calling process's own, and nothing else maps or
    /// unmaps the range while the window lives. On a host, memory the
    /// caller owns, valid for reads and writes while the window lives.
    pub unsafe fn map(
        memory: Memory,
        space: AddressSpace,
        address: u64,
        offset: u64,
        pages: u64,
    ) -> Result<Rw, WindowError> {
        // SAFETY: the caller's promise, which is `Area::new`'s.
        let area = unsafe { Area::new(space, address, pages) }.ok_or(WindowError::BadRange)?;
        Rw::map_in(area, memory, offset).map_err(|(_, e)| e)
    }

    /// Maps `area.pages()` pages of `memory`, from page `offset`,
    /// read-write over the whole area, after checking that the range is
    /// inside the object. On an error, nothing is mapped and the area
    /// comes back.
    pub fn map_in(area: Area, memory: Memory, offset: u64) -> Result<Rw, (Area, WindowError)> {
        if let Err(e) = check(memory, offset, area.pages, false) {
            return Err((area, e));
        }
        match area.map(memory, offset, READ_WRITE, NO_PAGER_TIMEOUT) {
            Ok(()) => Ok(Rw { area }),
            Err(e) => Err((area, e)),
        }
    }

    /// The window's address.
    pub fn address(&self) -> u64 {
        self.area.base
    }

    /// Its length in octets.
    pub fn len(&self) -> u64 {
        self.area.pages * PAGE
    }

    /// Whether it is empty: never, since a window has a page at least.
    pub fn is_empty(&self) -> bool {
        self.area.pages == 0
    }

    /// The pointer to octet `offset`, if `n` octets from there lie inside.
    fn at(&self, offset: u64, n: usize) -> Option<*mut u8> {
        let end = offset.checked_add(n as u64)?;
        (end <= self.len()).then(|| {
            core::ptr::with_exposed_provenance_mut::<u8>(self.area.base as usize)
                .wrapping_add(offset as usize)
        })
    }

    /// Copies octets from `offset` into `out`. Whether they lay inside the
    /// window; nothing is read otherwise.
    pub fn read(&self, offset: u64, out: &mut [u8]) -> bool {
        let Some(p) = self.at(offset, out.len()) else {
            return false;
        };
        let p = p.cast_const();
        // Whole words first, eight times as fast, where they are aligned.
        let words = if p.cast::<u64>().is_aligned() {
            out.len() / 8
        } else {
            0
        };
        let (whole, rest) = out.split_at_mut(8 * words);
        for (i, w) in whole.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            // SAFETY: the area's promise: the range is mapped readable
            // while `self` lives, and `at` kept these octets inside it.
            // The first word is aligned, and so are those after it.
            // Volatile, since another process may write the pages.
            let word = unsafe { p.cast::<u64>().add(i).read_volatile() };
            *w = word.to_ne_bytes();
        }
        for (i, b) in rest.iter_mut().enumerate() {
            // SAFETY: as above, for one octet.
            *b = unsafe { p.add(8 * words + i).read_volatile() };
        }
        true
    }

    /// Copies `data` into the window from `offset`. Whether it lay inside;
    /// nothing is written otherwise.
    pub fn write(&self, offset: u64, data: &[u8]) -> bool {
        let Some(p) = self.at(offset, data.len()) else {
            return false;
        };
        let aligned = p.cast::<u64>().is_aligned();
        let words = if aligned { data.len() / 8 } else { 0 };
        let (whole, rest) = data.split_at(8 * words);
        for (i, w) in whole.as_chunks().0.iter().enumerate() {
            let word = u64::from_ne_bytes(*w);
            // SAFETY: as for `read`, for writes.
            unsafe { p.cast::<u64>().add(i).write_volatile(word) };
        }
        for (i, b) in rest.iter().enumerate() {
            // SAFETY: as for `read`, for writes.
            unsafe { p.add(8 * words + i).write_volatile(*b) };
        }
        true
    }

    /// Copies rows into the window from another one, which is another range
    /// of the process's own. Whether they lay inside both; nothing is written
    /// otherwise.
    pub fn write_rows(&self, from: &Rw, rows: &Rows) -> bool {
        let inside = rows.inside(from.len(), self.len());
        if inside {
            // SAFETY: `inside`, and both areas' promise: each is mapped while
            // its window lives, and they don't overlap. No reference into a
            // window is ever made.
            unsafe { copy_rows(&rows.at(from.address(), self.address())) };
        }
        inside
    }

    /// Writes zeros over `n` octets from `offset`. Whether they lay
    /// inside.
    pub fn zero(&self, offset: u64, n: u64) -> bool {
        let Ok(n) = usize::try_from(n) else {
            return false;
        };
        let Some(p) = self.at(offset, n) else {
            return false;
        };
        let words = if p.cast::<u64>().is_aligned() {
            n / 8
        } else {
            0
        };
        for i in 0..words {
            // SAFETY: as for `write`.
            unsafe { p.cast::<u64>().add(i).write_volatile(0) };
        }
        for i in 8 * words..n {
            // SAFETY: as for `write`.
            unsafe { p.add(i).write_volatile(0) };
        }
        true
    }

    /// The little-endian word at `offset`.
    pub fn read_word(&self, offset: u64) -> Option<u64> {
        let mut w = [0u8; 8];
        self.read(offset, &mut w).then(|| u64::from_le_bytes(w))
    }

    /// Every write into the window so far is done before any that comes
    /// later. On pages that are mapped non-cacheable, such as the panic
    /// region's (ADR 0082, rule 8), it is then in the RAM, and a reset
    /// after it finds it there.
    pub fn order(&self) {
        #[cfg(target_os = "none")]
        // SAFETY: a barrier: it changes no memory and no register. It isn't
        // `nomem`, so the compiler keeps the writes on their sides of it.
        unsafe {
            core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        }
        // A host has no such pages: only the compiler's order counts.
        #[cfg(not(target_os = "none"))]
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }

    /// Writes the little-endian word `v` at `offset`. Whether it lay
    /// inside.
    pub fn write_word(&self, offset: u64, v: u64) -> bool {
        self.write(offset, &v.to_le_bytes())
    }

    /// Stores the little-endian word `v` at `offset`, a multiple of 8, as
    /// one single-copy-atomic store-release (`STLR` on AArch64): a reader
    /// that loads the word and then has an acquire barrier sees every
    /// write made before it, as K67's present word needs. Whether it lay
    /// inside and was aligned; nothing is written otherwise.
    pub fn store_word_release(&self, offset: u64, v: u64) -> bool {
        if !offset.is_multiple_of(8) {
            return false;
        }
        let Some(p) = self.at(offset, 8) else {
            return false;
        };
        // SAFETY: as for `write`, for the 8 octets from `offset`; and `p`
        // is 8-aligned, since the area's base is a page's and `offset` a
        // multiple of 8, so it is a valid `AtomicU64`. The word's other
        // accesses are atomic: the reader's loads, in another process.
        let w = unsafe { AtomicU64::from_ptr(p.cast::<u64>()) };
        w.store(v.to_le(), Ordering::Release);
        true
    }

    /// Unmaps the window, and gives its area back (see [`Area`]'s
    /// `unmap`: on an error the area is dropped).
    pub fn unmap(self) -> Result<Area, SpaceError> {
        self.area.unmap()
    }
}

/// A read-only window on pages that another process writes (module docs).
#[derive(Debug)]
pub struct Shared(Rw);

impl Shared {
    /// Maps `area.pages()` pages of `memory`, from page `offset`, read-only
    /// over the whole area, after checking that the range is inside the
    /// object. On an error, nothing is mapped and the area comes back.
    pub fn map_in(area: Area, memory: Memory, offset: u64) -> Result<Shared, (Area, WindowError)> {
        if let Err(e) = check(memory, offset, area.pages, false) {
            return Err((area, e));
        }
        match area.map(
            memory,
            offset,
            memory::types::MapRights::READ,
            NO_PAGER_TIMEOUT,
        ) {
            Ok(()) => Ok(Shared(Rw { area })),
            Err(e) => Err((area, e)),
        }
    }

    /// Copies octets from `offset` into `out`, as [`Rw::read`] does. Eight
    /// octets at a multiple of eight, into eight, are read at once: they
    /// are never half of what the writer stored in one go.
    pub fn read(&self, offset: u64, out: &mut [u8]) -> bool {
        self.0.read(offset, out)
    }

    /// Unmaps the window, and gives its area back, as [`Rw::unmap`] does.
    pub fn unmap(self) -> Result<Area, SpaceError> {
        self.0.unmap()
    }
}

/// A page that nobody else maps, to read and to write in place (module docs).
///
/// **What the kernel says of the object, this checks:** it is a boot object
/// of one page, neither immutable nor a pager's. So the kernel never touches
/// the page, and nobody supplies it again.
///
/// **What it can't check is who else has a capability to it.** There is one
/// such object that goes to an entry with the right to write, the page with
/// the disk's key, and two rules of others keep it from everybody else: the
/// boot manifest gives it to one entry (its check 37), whose runs follow each
/// other, and the root server maps its own only in a shutdown, once that
/// entry's job has ended. The same holds of the page with the genesis slot's
/// key (check 40), which its entry can only read.
/// Within the process, one [`Only`] at a time is mapped.
#[derive(Debug)]
pub struct Only {
    area: Area,
}

/// Whether the process has an [`Only`].
static ONLY: AtomicBool = AtomicBool::new(false);

impl Only {
    /// Maps the one page of `memory` over `area`, which is one page too,
    /// after checking what [`Only`] says. On an error, nothing is mapped and
    /// the area comes back.
    pub fn map_in(area: Area, memory: Memory) -> Result<Only, (Area, WindowError)> {
        let info = match memory::Calls::info(&memory) {
            Ok(info) => info,
            Err(e) => return Err((area, WindowError::Info(e))),
        };
        let boots = info.flags & BOOT_OBJECT != 0 && info.flags & IMMUTABLE == 0;
        if !boots || pager_backed(info.flags) || info.pages != 1 {
            return Err((area, WindowError::NotOnly));
        }
        if area.pages != 1 {
            return Err((area, WindowError::BadRange));
        }
        if ONLY.swap(true, Ordering::Acquire) {
            return Err((area, WindowError::Taken));
        }
        match area.map(memory, 0, READ_WRITE, NO_PAGER_TIMEOUT) {
            Ok(()) => Ok(Only { area }),
            Err(e) => {
                ONLY.store(false, Ordering::Release);
                Err((area, e))
            }
        }
    }

    /// The page's octets.
    pub fn octets(&mut self) -> &mut [u8; PAGE as usize] {
        let p = core::ptr::with_exposed_provenance_mut(self.area.base as usize);
        // SAFETY: the area's promise: the page is the process's own and
        // nobody else maps or unmaps it. It is mapped read-write while `self`
        // lives, and holds one array of octets, for which any value is good.
        // No other reference to the memory exists: the reference borrows
        // `self`, `map_in` lets the process have one such window, and no
        // other process, nor the kernel, maps the page (the type's docs).
        unsafe { &mut *p }
    }

    /// Keeps the window for the process's life, and gives the page. The
    /// process has no other [`Only`] after it.
    pub fn keep(self) -> &'static mut [u8; PAGE as usize] {
        let p = core::ptr::with_exposed_provenance_mut(self.area.base as usize);
        // SAFETY: as for `octets`. The window is consumed here, so nothing
        // unmaps it any more or makes another reference, and `ONLY` stays
        // set: the promise then holds for the process's life.
        unsafe { &mut *p }
    }

    /// Unmaps the window, and gives its area back (see [`Area`]'s `unmap`:
    /// on an error the area is dropped, and the process gets no other
    /// [`Only`]).
    pub fn unmap(self) -> Result<Area, SpaceError> {
        let area = self.area.unmap()?;
        ONLY.store(false, Ordering::Release);
        Ok(area)
    }
}

/// What a [`Paged`] window is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Reads alone, for which the capability needs no write right.
    Read,
    /// Reads and writes.
    ReadWrite,
}

/// A window onto an object that a pager backs, with a time of its own for
/// the pager's answer (module docs, "A pager's own window"). Its octets are
/// copied, as an [`Rw`]'s are, since others may write the pages.
#[derive(Debug)]
pub struct Paged {
    pages: Rw,
    access: Access,
}

impl Paged {
    /// Maps `area.pages()` pages of `memory`, from page `offset`, over the
    /// whole area, after checking that the range is inside the object. An
    /// access to a page that isn't resident waits for the pager for at most
    /// `fetch` counts of the virtual count, and with 0 not at all: the thread
    /// faults. On an error, nothing is mapped and the area comes back.
    pub fn map_in(
        area: Area,
        memory: Memory,
        offset: u64,
        access: Access,
        fetch: u64,
    ) -> Result<Paged, (Area, WindowError)> {
        if let Err(e) = check(memory, offset, area.pages, false) {
            return Err((area, e));
        }
        let rights = match access {
            Access::Read => memory::types::MapRights::READ,
            Access::ReadWrite => READ_WRITE,
        };
        match area.map(memory, offset, rights, fetch) {
            Ok(()) => Ok(Paged {
                pages: Rw { area },
                access,
            }),
            Err(e) => Err((area, e)),
        }
    }

    /// The window's address.
    pub fn address(&self) -> u64 {
        self.pages.address()
    }

    /// Its length in pages, never 0.
    pub fn pages(&self) -> u64 {
        self.pages.area.pages
    }

    /// Copies octets from `offset` into `out`, in words of 64 bits where they
    /// are aligned. Whether they lay inside the window; nothing is read
    /// otherwise.
    pub fn read(&self, offset: u64, out: &mut [u8]) -> bool {
        self.pages.read(offset, out)
    }

    /// Copies the window's page `page` into `out`, in words of 64 bits.
    /// Whether the window has it.
    pub fn read_page(&self, page: u64, out: &mut [u8; PAGE as usize]) -> bool {
        page.checked_mul(PAGE)
            .is_some_and(|offset| self.pages.read(offset, out))
    }

    /// Copies `data` into the window from `offset`, which makes its pages
    /// dirty. Whether it lay inside, in a window to write; nothing is written
    /// otherwise.
    pub fn write(&self, offset: u64, data: &[u8]) -> bool {
        self.access == Access::ReadWrite && self.pages.write(offset, data)
    }

    /// Writes zeros over `n` octets from `offset`, which makes their pages
    /// dirty. Whether they lay inside, in a window to write; nothing is
    /// written otherwise.
    pub fn zero(&self, offset: u64, n: u64) -> bool {
        self.access == Access::ReadWrite && self.pages.zero(offset, n)
    }

    /// Unmaps the window, and gives its area back (see [`Area`]'s
    /// `unmap`: on an error the area is dropped).
    pub fn unmap(self) -> Result<Area, SpaceError> {
        self.pages.unmap()
    }
}

/// The most octets that one `address_space/read_memory` reads.
const PIECE: usize = 512;

/// Why octets of somebody else's memory didn't come ([`Theirs`],
/// [`Copier`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyError {
    /// The object can't be read there, which is the doing of whoever sent
    /// it: it isn't memory, lacks the read right or the range, has a page
    /// that isn't resident, or went away.
    Theirs,
    /// This process's own trouble: no memory for the mapping, an area that
    /// is lost, or more octets than were mapped or than the copier takes.
    Ours,
    /// The caller said to stop.
    Stopped,
}

/// Pages of a memory object that somebody else controls, mapped read-only for
/// as long as this lives, and read by the kernel, or by the thread of a
/// [`RowCopier`](crate::row_copier::RowCopier) (module docs, "Somebody else's
/// memory").
///
/// The area's address space capability needs the read right, for
/// `read_memory`, besides the write right that every window's needs.
#[derive(Debug)]
pub struct Theirs {
    /// Where the pages are.
    part: Area,
    /// What the area has beyond them.
    rest: Option<Area>,
    /// Whether a load from them never waits ([`Theirs::map_to_load`]).
    loads: bool,
}

impl Theirs {
    /// Maps `pages` pages of `memory`, from page `offset`, at the start of
    /// `area`, which may be longer. Whether the object has them, and may be
    /// read, is the kernel's to say.
    ///
    /// On an error the area comes back, but not when the kernel's answer
    /// leaves open whether it mapped something: nothing may map there again.
    pub fn map_in(
        area: Area,
        memory: Memory,
        offset: u64,
        pages: u64,
    ) -> Result<Theirs, (Option<Area>, CopyError)> {
        Theirs::map_for(area, memory, offset, pages, false)
    }

    /// The same for pages that a [`RowCopier`](crate::row_copier::RowCopier)
    /// is to load from, too. The mapping's fetch timeout is 0. So a load
    /// never waits, neither for a pager, which whoever sent the object may
    /// have behind it, nor for memory: the thread takes a fault at once (ADR
    /// 0056, rule 4). That holds for a page table that is missing, too, whose
    /// memory would be this process's: see [`Area::with_tables`].
    pub fn map_to_load(
        area: Area,
        memory: Memory,
        offset: u64,
        pages: u64,
    ) -> Result<Theirs, (Option<Area>, CopyError)> {
        Theirs::map_for(area, memory, offset, pages, true)
    }

    fn map_for(
        area: Area,
        memory: Memory,
        offset: u64,
        pages: u64,
        loads: bool,
    ) -> Result<Theirs, (Option<Area>, CopyError)> {
        let (part, rest) = area
            .split(pages)
            .map_err(|area| (Some(area), CopyError::Ours))?;
        let fetch = if loads { 0 } else { NO_PAGER_TIMEOUT };
        let e = match part.map(memory, offset, memory::types::MapRights::READ, fetch) {
            Ok(()) => return Ok(Theirs { part, rest, loads }),
            Err(WindowError::Map(e)) => e,
            // A map has no other error.
            Err(_) => return Err((None, CopyError::Ours)),
        };
        // Of a status that the library doesn't know, nothing says that it
        // mapped nothing.
        let area = (e.outcome == Outcome::Refused).then(|| whole(part, rest));
        Err((area, unmapped(&e)))
    }

    /// The mapping's length in octets.
    pub fn octets(&self) -> u64 {
        self.part.pages * PAGE
    }

    /// Whether an address is in the mapping: a fault there is the doing of
    /// whoever sent the object.
    pub fn holds(&self, address: u64) -> bool {
        address
            .checked_sub(self.part.base)
            .is_some_and(|at| at < self.octets())
    }

    /// The rows by their addresses, for the thread that loads them. None if
    /// one isn't inside this mapping and `to`, or this isn't one to load from.
    pub(crate) fn to_load(&self, rows: &Rows, to: &Rw) -> Option<Rows> {
        let may = self.loads && rows.inside(self.octets(), to.len());
        may.then(|| rows.at(self.part.base, to.address()))
    }

    /// Whether page `page` of the mapping is there: the kernel reads an octet
    /// of it. A plain load would make a page that was never written, of the
    /// memory of whoever sent the object, and read zeros. The page may go
    /// right after this.
    pub fn is_there(&self, page: u64) -> bool {
        page.checked_mul(PAGE)
            .is_some_and(|at| self.read(at, &mut [0]).is_ok())
    }

    /// Fills `out` with the octets from octet `offset` of the mapping, at
    /// most 512 a call. It never faults, and never waits for a page.
    ///
    /// The octets are a private copy, and nothing says when each was read:
    /// the object's owner may have written them meanwhile. After an error,
    /// `out` may hold some of them.
    pub fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), CopyError> {
        self.read_while(offset, out, || true)
    }

    /// The same, which asks `go_on` before each call, and ends once that says
    /// no.
    pub fn read_while(
        &self,
        offset: u64,
        out: &mut [u8],
        mut go_on: impl FnMut() -> bool,
    ) -> Result<(), CopyError> {
        let end = offset.checked_add(out.len() as u64);
        if end.is_none_or(|end| end > self.octets()) {
            return Err(CopyError::Ours);
        }
        let mut address = self.part.base + offset;
        for piece in out.chunks_mut(PIECE) {
            if !go_on() {
                return Err(CopyError::Stopped);
            }
            let n = piece.len();
            let got = space::Calls::read_memory(&self.part.space, address, n as u16)
                .map_err(|e| unread(&e))?;
            let data = got.data.as_slice();
            if data.len() != n {
                return Err(CopyError::Theirs);
            }
            piece.copy_from_slice(data);
            address += n as u64;
        }
        Ok(())
    }

    /// Unmaps the pages, and gives the whole area back. On an error the area
    /// is lost, as with a window's.
    pub fn unmap(self) -> Result<Area, SpaceError> {
        Ok(whole(self.part.unmap()?, self.rest))
    }
}

/// An area again, from its two parts.
fn whole(part: Area, rest: Option<Area>) -> Area {
    match rest {
        None => part,
        Some(rest) => match part.join(rest) {
            Ok(area) => area,
            // They were one, so they join. If not, the first is still good.
            Err((part, _)) => part,
        },
    }
}

/// Copies octets out of memory objects that somebody else controls (module
/// docs, "Somebody else's memory"). It holds an [`Area`] to map them in, one
/// at a time, which needs what [`Theirs`]'s does.
#[derive(Debug)]
pub struct Copier {
    /// None once an unmap has failed: what it left there may still be
    /// mapped, so nothing maps there again.
    area: Option<Area>,
}

impl Copier {
    pub fn new(area: Area) -> Copier {
        Copier { area: Some(area) }
    }

    /// The most octets it copies at once, wherever in the object they
    /// start: a range that long reaches at most one page more than it
    /// fills. 0 once its area is lost.
    pub fn longest(&self) -> u64 {
        self.area.as_ref().map_or(0, |a| (a.pages - 1) * PAGE + 1)
    }

    /// Fills `out` with the octets of `memory` from octet `offset`. It maps
    /// the pages that hold them, read-only, reads them at most 512 octets a
    /// call, and unmaps them, whatever came of the reads.
    ///
    /// `go_on` is asked before each read, and ends the copy by returning
    /// false. After any error, `out` is all zeros. An empty `out` needs no
    /// call, whatever `memory` is.
    ///
    /// The octets are a private copy, and nothing says when each was read:
    /// the object's owner may have written them meanwhile.
    pub fn copy(
        &mut self,
        memory: Memory,
        offset: u64,
        out: &mut [u8],
        go_on: impl FnMut() -> bool,
    ) -> Result<(), CopyError> {
        let r = self.fill(memory, offset, out, go_on);
        if r.is_err() {
            out.fill(0);
        }
        r
    }

    fn fill(
        &mut self,
        memory: Memory,
        offset: u64,
        out: &mut [u8],
        go_on: impl FnMut() -> bool,
    ) -> Result<(), CopyError> {
        if out.is_empty() {
            return Ok(());
        }
        let len = out.len() as u64;
        // A lost area takes nothing.
        if len > self.longest() {
            return Err(CopyError::Ours);
        }
        offset.checked_add(len).ok_or(CopyError::Theirs)?;
        let within = offset % PAGE;
        let pages = (within + len).div_ceil(PAGE);

        // The area is out of its place while anything may be mapped in it.
        let area = self.area.take().ok_or(CopyError::Ours)?;
        let there = match Theirs::map_in(area, memory, offset / PAGE, pages) {
            Ok(there) => there,
            Err((area, e)) => {
                self.area = area;
                return Err(e);
            }
        };
        let r = there.read_while(within, out, go_on);
        // Where the unmap fails, the rest of the area goes too.
        self.area = there.unmap().ok();
        r
    }
}

/// Whose doing a failed map is. `busy` can only be the object's: nothing but
/// the area's holder maps there, and one that couldn't be unmapped is lost.
fn unmapped(e: &MemoryError) -> CopyError {
    use memory::errors::Error;
    match e.kind {
        ErrorKind::App(
            Error::ObjectDestroyed(_)
            | Error::InvalidCapability(_)
            | Error::WrongKind(_)
            | Error::MissingRight(_)
            | Error::InvalidArgument(_)
            | Error::Busy(_),
        ) => CopyError::Theirs,
        _ => CopyError::Ours,
    }
}

/// Whose doing a failed read is.
fn unread(e: &SpaceError) -> CopyError {
    use space::errors::Error;
    match e.kind {
        ErrorKind::App(
            Error::NotMapped(_)
            | Error::NotResident(_)
            | Error::NotRam(_)
            | Error::ObjectDestroyed(_)
            | Error::Busy(_),
        ) => CopyError::Theirs,
        _ => CopyError::Ours,
    }
}
