// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The calling thread's IPC buffer (kernel specification K28, and
//! "Names, errors and the runtime").
//!
//! **Where its address is.** AArch64's thread pointer, `TPIDR_EL0`, points
//! at the thread's 16-octet thread control block (TLS variant 1). Its
//! first word is kept for relibc; its second, at `TPIDR_EL0 + 8`, holds the
//! thread's IPC buffer address, or 0 for none. No process-wide variable
//! holds it, since each thread has its own buffer. The runtime's start
//! (C17b) sets `TPIDR_EL0` and writes the word for each thread
//! ([`install_buffer`]); the same thread registers the page with the
//! kernel (`thread/set_ipc_buffer`). On a host, the word is a per-thread
//! variable.
//!
//! **Copies.** The page is shared with the kernel and, in principle, with
//! the process's other threads, which may write it at any time. So the
//! runtime never holds a reference into it: [`Page`] copies octets and
//! words in and out, with volatile accesses, and every value is decoded
//! from a local copy.
//!
//! **The served request's deadline.** While a thread serves a request, the
//! buffer's user-data word holds that request's deadline ([`Serving`]), so a
//! call that the thread makes meanwhile can take it over (ADR 0071, rule 6).
//! Neither the kernel nor the library touches the word. `sleep_until` waits
//! on it too ([`crate::time`]), at whatever value it holds, and never writes
//! it.

use core::ptr::NonNull;
use idl_rt::kernel::buffer::{MSG, MSG_LEN, SIZE, USER_DATA};

/// The calling thread's IPC buffer page: a page-aligned address the
/// thread installed ([`install_buffer`]). A `Page` is `Copy`, and stays
/// usable after the buffer is uninstalled or replaced: `install_buffer`'s
/// contract keeps the page valid for every `Page` taken from it, so its
/// safe accesses are sound. It isn't `Send`: it belongs to one thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page(NonNull<u8>);

impl Page {
    /// The calling thread's buffer, if it installed one.
    pub fn current() -> Option<Page> {
        NonNull::new(word_get()).map(Page)
    }

    /// Its address, as the library's functions take it.
    pub fn ptr(self) -> *mut u8 {
        self.0.as_ptr()
    }

    /// Its virtual address, as a word wait names it.
    pub fn address(self) -> u64 {
        self.0.as_ptr().addr() as u64
    }

    /// Copies the page's octets from `offset` into `out`, as many as fit
    /// before the page's end; the rest of `out` is left as it was.
    pub fn read(self, offset: usize, out: &mut [u8]) {
        let n = SIZE.saturating_sub(offset).min(out.len());
        for (i, b) in out.iter_mut().take(n).enumerate() {
            // SAFETY: `offset + i` is below the page's size, and the page
            // stays valid for reads while any `Page` taken from it is used
            // (`install_buffer`). A volatile read, since the kernel or
            // another thread may write it.
            *b = unsafe { self.0.as_ptr().add(offset + i).read_volatile() };
        }
    }

    /// Copies `data` into the page from `offset`, as much as fits before
    /// the page's end.
    pub fn write(self, offset: usize, data: &[u8]) {
        let n = SIZE.saturating_sub(offset).min(data.len());
        for (i, b) in data.iter().take(n).enumerate() {
            // SAFETY: `offset + i` is below the page's size, and the page
            // stays valid for writes while any `Page` taken from it is
            // used (`install_buffer`).
            unsafe { self.0.as_ptr().add(offset + i).write_volatile(*b) };
        }
    }

    /// Clears the area that a message's octets go through. For a thread that
    /// sent or received a secret: the last message stays there otherwise.
    /// **Not while a message in it is still to be read or sent.**
    pub fn clear_message(self) {
        self.write(MSG, &[0; MSG_LEN]);
    }

    /// The little-endian word at `offset`, which must be word-aligned and
    /// inside the page; 0 otherwise.
    pub fn read_word(self, offset: usize) -> u64 {
        if !offset.is_multiple_of(8) || offset >= SIZE {
            return 0;
        }
        // SAFETY: the word lies inside the page, which is page-aligned,
        // so it is aligned; the page stays valid for reads while any
        // `Page` taken from it is used (`install_buffer`).
        unsafe { u64::from_le(self.0.as_ptr().add(offset).cast::<u64>().read_volatile()) }
    }

    /// Writes the little-endian word `v` at `offset`, which must be
    /// word-aligned and inside the page; otherwise nothing is written.
    pub fn write_word(self, offset: usize, v: u64) {
        if !offset.is_multiple_of(8) || offset >= SIZE {
            return;
        }
        // SAFETY: as for `read_word`, for writes.
        unsafe {
            self.0
                .as_ptr()
                .add(offset)
                .cast::<u64>()
                .write_volatile(v.to_le())
        }
    }
}

/// Marks the calling thread as serving a request, until it is dropped: then
/// the thread serves what it served before (module docs). Guards nest, and
/// each is dropped before the one made before it.
///
/// It holds a [`Page`], so it isn't `Send`: it can't mark another thread.
#[derive(Debug)]
#[must_use = "the thread stops serving the request when this is dropped"]
pub struct Serving {
    page: Page,
    before: u64,
}

impl Serving {
    /// Serves a request with this deadline, or with none. None on a thread
    /// that has no IPC buffer.
    pub fn new(deadline: Option<u64>) -> Option<Serving> {
        let page = Page::current()?;
        let before = page.read_word(USER_DATA);
        page.write_word(USER_DATA, idl_rt::kernel::deadline(deadline));
        Some(Serving { page, before })
    }

    /// The deadline of the request that the calling thread serves. None when
    /// it serves none, when that request has no deadline, and on a thread
    /// with no IPC buffer: none of them limits a call.
    pub fn deadline() -> Option<u64> {
        match Page::current()?.read_word(USER_DATA) {
            0 => None,
            d => Some(d),
        }
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.page.write_word(USER_DATA, self.before);
    }
}

/// Installs `buffer` as the calling thread's IPC buffer for the runtime,
/// or none, for a null `buffer`. It doesn't register the page with the
/// kernel: that is `thread/set_ipc_buffer`.
///
/// # Safety
///
/// - A non-null `buffer` is page-aligned, and valid for reads and writes
///   of a page, by this thread's calls only, for as long as it stays
///   installed and after: until no [`Page`] that [`Page::current`]
///   returned while it was installed is used again. Uninstalling or
///   replacing it doesn't end that: [`Page`] is `Copy`, and its accesses
///   are safe, so a copy kept past the change still reads and writes the
///   page. The simplest way to keep the promise is never to free or unmap
///   an installed buffer before the thread ends.
/// - On the target, `TPIDR_EL0` points at the thread's thread control
///   block, whose second word the runtime owns (kernel
///   specification, "Names, errors and the runtime").
pub unsafe fn install_buffer(buffer: *mut u8) {
    // SAFETY: the caller's promise, passed on.
    unsafe { word_set(buffer) }
}

/// The thread control block's word. [`Page::current`] is safe because of
/// a process-wide invariant the runtime's start keeps (C17b): a nonzero
/// `TPIDR_EL0` always points at a runtime thread control block, whose
/// second word holds 0 or an installed buffer's address. Code that sets
/// `TPIDR_EL0` to anything else breaks every safe access here.
#[cfg(target_os = "none")]
mod tcb {
    /// The thread control block's word that holds the buffer's address.
    fn word() -> *mut usize {
        let tp: usize;
        // SAFETY: reads TPIDR_EL0, which EL0 may read; it touches no
        // memory.
        unsafe {
            core::arch::asm!("mrs {tp}, tpidr_el0", tp = out(reg) tp,
                options(nomem, nostack, preserves_flags))
        };
        if tp == 0 {
            return core::ptr::null_mut();
        }
        core::ptr::with_exposed_provenance_mut::<usize>(tp).wrapping_add(1)
    }

    pub fn get() -> *mut u8 {
        let w = word();
        if w.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: a nonzero TPIDR_EL0 points at the thread's control
        // block, whose second word the runtime owns (kernel
        // specification, "Names, errors and the runtime"; the
        // runtime's start sets it before any call).
        let a = unsafe { w.read_volatile() };
        core::ptr::with_exposed_provenance_mut(a)
    }

    /// # Safety
    ///
    /// As for `super::install_buffer`.
    pub unsafe fn set(buffer: *mut u8) {
        let w = word();
        if w.is_null() {
            return;
        }
        // SAFETY: the caller's promise: TPIDR_EL0 points at the thread's
        // control block.
        unsafe { w.write_volatile(buffer.expose_provenance()) }
    }
}

#[cfg(target_os = "none")]
fn word_get() -> *mut u8 {
    tcb::get()
}

#[cfg(target_os = "none")]
unsafe fn word_set(buffer: *mut u8) {
    // SAFETY: the caller's promise, passed on.
    unsafe { tcb::set(buffer) }
}

#[cfg(not(target_os = "none"))]
std::thread_local! {
    /// The host's stand-in for the thread control block's word.
    static WORD: core::cell::Cell<*mut u8> = const { core::cell::Cell::new(core::ptr::null_mut()) };
}

#[cfg(not(target_os = "none"))]
fn word_get() -> *mut u8 {
    WORD.with(|w| w.get())
}

#[cfg(not(target_os = "none"))]
unsafe fn word_set(buffer: *mut u8) {
    WORD.with(|w| w.set(buffer));
}
