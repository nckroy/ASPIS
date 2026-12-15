// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's memory objects, mappings and faults (C15; ADR 0057, ADR
//! 0056, ADR 0048 rules 1 and 5): the logic of the `kvm` crate, run on real
//! memory.
//!
//! `kvm` holds the logic, tested on the host. This module gives it what it
//! needs from the kernel:
//!
//! - [`store::KStore`]: records through the direct map, the jobs' free
//!   pages in the node's store ([`pool`], [`crate::job`]), the capability
//!   slots and deletion hooks of [`crate::cap`],
//!   the translation tables, and the barriers and TLB maintenance of each
//!   change (kernel specification, "Cross-core signals and TLB
//!   maintenance");
//! - [`fault`]: the abort entry's call, for translation, access-flag and
//!   permission faults from EL0;
//! - [`pager`]: the pager protocol's effects: page waits, page requests on
//!   endpoints, the work list's units, and the faults owed after a page
//!   wait's timeout or cancel;
//! - [`syscall`]: C15's calls, decoded, which C17a's dispatch table
//!   (`crate::syscall`) and the test trap (`crate::testing::trap`) reach;
//! - [`word`]: word waits, in the table the kernel takes at boot (K34);
//! - [`debug`]: a debugger's reads and writes of an address space's
//!   memory (C70; K69, K71), over `kvm::debug`;
//! - [`boot`]: the boot memory objects in root slots 8 to 12, the root
//!   job's record, the word-wait table's pages, and the records page that
//!   also holds the library's and the root server's objects (C17a, C17b).
//!
//! # Seams for later chunks
//!
//! - **C16:** jobs replaced the root job's pool ([`pool`]) behind
//!   `kvm::job::JobMem`, with no call site changed, and a fault that finds
//!   no free page waits on its paying job's memory request (K51;
//!   [`crate::job`]).
//! - **C17a** calls [`syscall`]'s functions from its dispatch table
//!   (`crate::syscall`; K28, K30).
//! - **C17b:** the root server's address space, which the kernel builds at
//!   boot, belongs to no job, but its tables and mapping records come from
//!   the root job (ADR 0048, rule 1; kernel specification, "Mapping and
//!   unmapping"): `crate::root` sets it up with
//!   `kvm::space::init(.., pool::root_job())`, since a space whose job word
//!   is 0 would take no page ([`pool::take`]), and the store has one boot
//!   piece to pay with (`crate::mm::untyped`; K04).

pub mod boot;
#[cfg(aspis_test_build)]
mod clone_tests;
pub mod debug;
pub mod fault;
pub mod pager;
#[cfg(aspis_test_build)]
mod pager_tests;
pub mod pool;
pub mod store;
pub mod syscall;
#[cfg(aspis_test_build)]
pub mod testkit;
#[cfg(aspis_test_build)]
mod tests;
pub mod word;
#[cfg(aspis_test_build)]
mod word_tests;

pub use store::KStore;

/// Frees the mapping records whose copies a capability operation removed
/// (`kvm::mapping::reap`): the capability layer calls it after each delete
/// and revoke.
pub fn reap() {
    kvm::hooks::after_delete(&mut KStore);
}
