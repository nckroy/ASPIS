// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The default address-space layout, until randomized bases (C78): where
//! the kernel's root build and the spawn engine put a program, the
//! library, the environment and the start area. The startup block tells
//! the runtime every address, so no program depends on these.
//!
//! The start area lies down from [`START_TOP`], nothing in it executable:
//!
//! | From the top | Holds | In the process |
//! |---|---|---|
//! | 1 page | a guard | unmapped |
//! | 1 page, at `START_TOP − 0x2000` | the startup block ([`BLOCK`]) | read-only |
//! | 1 page | a guard | unmapped |
//! | 1 page, at `START_TOP − 0x4000` | the IPC buffer ([`IPC_BUFFER`]) | read-write |
//! | 1 page | a guard | unmapped |
//! | `t` pages, ending at [`TP_END`] | the thread-pointer area: the thread control block, then the TLS block | read-write |
//! | 1 page | a guard | unmapped |
//! | `PT_GNU_STACK`'s size, or [`DEFAULT_STACK`] | the stack | read-write |
//! | [`STACK_GUARD`] | the stack's guard | unmapped |
//!
//! The thread pointer is the thread-pointer area's base, page-aligned, so
//! aligned for any template alignment up to a page. Its first word is
//! kept for relibc and is 0; its second is the IPC buffer's address
//! (kernel specification, "Names, errors and the runtime").

/// A page.
pub const PAGE: u64 = 4096;
/// Where a program's image is loaded: 4 MiB, 2 MiB-aligned. Nothing below
/// it is mapped. The root server's base, `bootinfo::ROOT_SERVER_BASE`, is
/// the same (C17b).
pub const PROGRAM_BASE: u64 = 0x0000_0000_0040_0000;
/// The most a program's image spans from address 0 (aspis-elf's bound),
/// so it stays below [`LIBRARY_BASE`].
pub const MAX_PROGRAM_SPAN: u64 = 1 << 36;
/// Where the kernel interface library is mapped (K60's default).
pub const LIBRARY_BASE: u64 = 0x0000_7ff0_0000_0000;
/// Where the environment block is mapped, read-only, when there is one.
pub const ENVIRONMENT_BASE: u64 = 0x0000_7ffe_0000_0000;
/// The top of the start area.
pub const START_TOP: u64 = 0x0000_7fff_0000_0000;
/// The startup block's page.
pub const BLOCK: u64 = START_TOP - 0x2000;
/// The main thread's IPC buffer.
pub const IPC_BUFFER: u64 = START_TOP - 0x4000;
/// Where the thread-pointer area ends.
pub const TP_END: u64 = START_TOP - 0x5000;
/// The main stack when `PT_GNU_STACK` asks for none (K65).
pub const DEFAULT_STACK: u64 = 256 << 10;
/// The largest main stack (aspis-elf's bound).
pub const MAX_STACK: u64 = 1 << 30;
/// The guard below the main stack (K65).
pub const STACK_GUARD: u64 = 64 << 10;
/// The thread control block's length: two words (TLS variant 1).
pub const TCB_LEN: u64 = 16;
/// The thread control block's word that holds the IPC buffer's address.
pub const TCB_IPC_BUFFER: u64 = 8;

const _: () = assert!(PROGRAM_BASE + MAX_PROGRAM_SPAN <= LIBRARY_BASE);
const _: () = assert!(LIBRARY_BASE < ENVIRONMENT_BASE && ENVIRONMENT_BASE < START_TOP);
const _: () = assert!(START_TOP < 1 << 48);

/// A start area's addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartArea {
    /// The startup block's page.
    pub block: u64,
    /// The IPC buffer's page.
    pub ipc_buffer: u64,
    /// The thread-pointer area's base, which is the thread pointer.
    pub tp_base: u64,
    /// Its pages.
    pub tp_pages: u64,
    /// The stack's lowest address.
    pub stack_base: u64,
    /// Its size.
    pub stack_size: u64,
    /// The guard below the stack.
    pub guard_size: u64,
}

impl StartArea {
    /// The area for a thread-pointer area of `tp_pages` pages, 1 or more,
    /// and a stack of `stack_size` octets, a nonzero multiple of a page of
    /// at most [`MAX_STACK`]. None otherwise.
    pub const fn new(tp_pages: u64, stack_size: u64) -> Option<StartArea> {
        if tp_pages == 0
            || stack_size == 0
            || stack_size > MAX_STACK
            || !stack_size.is_multiple_of(PAGE)
        {
            return None;
        }
        // tp_pages is bounded by the address space below TP_END.
        let Some(tp_len) = tp_pages.checked_mul(PAGE) else {
            return None;
        };
        let Some(tp_base) = TP_END.checked_sub(tp_len) else {
            return None;
        };
        let Some(stack_top) = tp_base.checked_sub(PAGE) else {
            return None;
        };
        let Some(stack_base) = stack_top.checked_sub(stack_size) else {
            return None;
        };
        if stack_base < STACK_GUARD + PROGRAM_BASE {
            return None;
        }
        Some(StartArea {
            block: BLOCK,
            ipc_buffer: IPC_BUFFER,
            tp_base,
            tp_pages,
            stack_base,
            stack_size,
            guard_size: STACK_GUARD,
        })
    }

    /// The stack's top: the main thread's first stack pointer.
    pub const fn stack_top(&self) -> u64 {
        self.stack_base + self.stack_size
    }

    /// The lowest address the area reserves, its stack guard included.
    pub const fn low(&self) -> u64 {
        self.stack_base - self.guard_size
    }
}

/// The thread-pointer area's pages for a TLS block that ends `tls_end`
/// octets above the thread pointer: its offset, from aspis-elf's
/// `tls_offset`, plus its memory size. At least 1, for the thread control
/// block; None if it overflows.
pub const fn tp_pages(tls_end: u64) -> Option<u64> {
    let end = if tls_end < TCB_LEN { TCB_LEN } else { tls_end };
    match end.checked_add(PAGE - 1) {
        Some(e) => Some(e / PAGE),
        None => None,
    }
}
