// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The ASPIS user runtime, `no_std` (ADR 0059, rule 1; ADR 0035, rule 4;
//! kernel specification, "The kernel interface library"; C17a).
//!
//! A program reaches the kernel only through the kernel interface library,
//! the read-only code the kernel maps into its address space (ADR 0059,
//! rule 3). This crate is how a Rust program calls it: each `[kernel]`
//! interface's generated `Calls` trait (`aspis_interfaces::aspis::kernel`)
//! is implemented for [`kernel::Object`], a capability address typed by
//! its interface, over the library's entry table (K59).
//!
//! - [`library`]: installs the library at its base, checks its entry
//!   table, and finds each call's function in it. A missing interface or
//!   major is `aspis.rpc`'s `version_unsupported`, a missing method
//!   `no_such_method`, and no call is made (ADR 0065, rule 6).
//! - [`kernel`]: the typed handles, and the return word and result words
//!   turned into a value or a `CallError` (K30; ADR 0065, rules 5 and 8);
//!   the kernel stream of the log ring.
//! - [`buffer`]: the calling thread's IPC buffer, whose address is the
//!   word at `TPIDR_EL0 + 8` (the thread control block's second word;
//!   kernel specification, "Names, errors and the runtime").
//! - [`ipc`]: K28's regions, the message, the receive slots and the
//!   delivery, in the buffer.
//! - [`time`]: the clock (`aspis.kernel.clock`, K19), deadlines, and
//!   `sleep_until`, built from a word wait (K19).
//! - [`cspace`]: the record of the process's CNodes that
//!   `cnode/copy_table` takes as its layout (K09).
//! - [`listing`]: the paged listings, followed to their end (K41).
//! - [`identify`]: what a capability is, for a capability type's check
//!   (K75).
//! - [`abi`]: the generated ABI modules: each method's `#[repr(C)]`
//!   request and result words, which the library includes too.
//!
//! A program's start and its own resources (C17b; kernel specification
//! K64, K65, K67 and K81):
//!
//! - [`start`]: [`entry!`], the program's entry point, which reads the
//!   startup block, sets the main thread's `TPIDR_EL0`, installs the
//!   library and the root CNode, and calls `main`;
//! - [`exit`]: ending the process, and a panic, with the exit `brk`;
//! - [`id`]: the process's ID, read from the mapped startup block;
//! - [`slots`] and [`untyped`]: the process's free slots and untyped
//!   memory, from the block's SELF and UNTYPED records;
//! - [`thread`]: making the process's own threads;
//! - [`handoff`]: what a thread is given when it starts;
//! - [`row_copier`]: a thread that loads from somebody else's pages and may
//!   fault, and its owner;
//! - [`window`]: the process's own mappings of memory objects, and copies
//!   out of objects that somebody else controls;
//! - [`word`]: waits on a word of 32 bits, for the locks of `std` (C26a);
//! - [`rndrrs`]: the processor's random number generator, for the entropy
//!   service alone;
//! - `heap`, behind the feature `heap`: a global allocator that clears
//!   each block before it frees it, for a process that holds private keys
//!   (ADR 0069, rule 5; C25);
//! - `testing`, in test builds only: the test trap's REPORT and END.
//!
//! **Unsafe code** is confined to two modules, `glue` (the one call
//! through a library function's address, and the record of the installed
//! library) and [`buffer`] (the thread control block's word, and copies to
//! and from the buffer page); to [`library::install`], whose caller
//! vouches for the library's address; to the start's copy of the startup
//! block and its write of `TPIDR_EL0` ([`start::run`]), the exit `brk`
//! ([`exit`]), the ID's reads from the mapped block ([`id`]), the
//! windows' accesses to their mappings ([`window`]), the thread
//! builder's writes to a new thread control block and stack ([`thread`]), the
//! copies by a thread that may fault ([`row_copier`]), the
//! place where one thread leaves another a value ([`handoff`]), the read of
//! the register RNDRRS ([`rndrrs`]), the allocator (`heap`: its blocks, its
//! arenas and its read of `TPIDR_EL0`), and the test trap with its marker
//! (`testing`); and to the generated [`abi`] glue,
//! whose every method body calls `glue::call` in an `unsafe` block, with
//! one obligation: it passes its own method's `In` and `Out`, and the
//! thread's buffer or null. Everything the kernel or the
//! library writes is decoded by `forbid(unsafe_code)` crates: the return
//! word and the entry table by `aspis-kil-format`, and the buffer-borne
//! values by the generated codecs in `aspis-interfaces` and
//! `idl_rt::kernel` (ADR 0068, rule 2).
//!
//! **On a host** (`not(target_os = "none")`) there is no library and no
//! kernel. A call goes to the backend the current thread installs with
//! [`host::set_backend`], which sees the call's words and writes its
//! results, and the buffer's address is a per-thread variable. Host tests
//! and C71's tools use this. It is not a Cargo feature (ADR 0036, rule 6).

#![no_std]
#![deny(unsafe_code)]
// A `CallError` is returned by value, as every generated `Calls` method
// returns it: the runtime has no allocator to box it in (idl-rt's
// channel does the same).
#![allow(clippy::result_large_err, clippy::large_enum_variant)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::undocumented_unsafe_blocks
)]

#[cfg(not(target_os = "none"))]
extern crate std;

/// The ABI modules of the `[kernel]` interfaces, generated by build.rs
/// (`idl::rust::abi`): for each interface major, its number, its major and
/// newest minor, and for each method its table index and its `In` and
/// `Out` words; and, under `aspis_rt_glue`, the interface's `Calls`
/// implemented for [`kernel::Object`].
#[allow(
    dead_code,
    missing_docs,
    clippy::all,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    unsafe_code
)]
pub mod abi {
    include!(concat!(env!("OUT_DIR"), "/abi.rs"));
}

/// The ABI modules and glue of the IDL compiler's `[kernel]` test
/// fixtures, generated by build.rs, compiled and called in tests only.
#[cfg(test)]
#[allow(
    unsafe_code,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]
mod fixture;

#[allow(unsafe_code)]
pub mod buffer;
pub mod cspace;
#[allow(unsafe_code)]
pub mod exit;
#[allow(unsafe_code)]
mod glue;
#[allow(unsafe_code)]
pub mod handoff;
#[cfg(feature = "heap")]
#[allow(unsafe_code)]
pub mod heap;
#[cfg(not(target_os = "none"))]
pub mod host;
#[allow(unsafe_code)]
pub mod id;
pub mod identify;
pub mod ipc;
pub mod kernel;
pub mod library;
pub mod listing;
#[cfg(any(not(target_os = "none"), aspis_test_build))]
#[allow(unsafe_code)]
pub mod raw;
#[allow(unsafe_code)]
pub mod rndrrs;
#[allow(unsafe_code)]
pub mod row_copier;
pub mod slots;
#[allow(unsafe_code)]
pub mod start;
#[cfg(all(target_os = "none", aspis_test_build))]
#[allow(unsafe_code)]
pub mod testing;
#[allow(unsafe_code)]
pub mod thread;
pub mod time;
pub mod untyped;
#[allow(unsafe_code)]
pub mod window;
pub mod word;

/// The `[kernel]` interfaces' generated modules: their plain values, their
/// `Calls` traits and their errors.
pub use aspis_interfaces::aspis::kernel as interfaces;
