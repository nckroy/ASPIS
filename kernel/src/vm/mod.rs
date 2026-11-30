// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's memory objects, mappings and faults (C15; ADR 0057, ADR
//! 0056, ADR 0048 rules 1 and 5): the logic of the `kvm` crate, run on real
//! memory.
//!
//! `kvm` holds the logic, tested on the host. This module gives it what it
//! needs from the kernel:
//!
//! - [`store::KStore`]: records through the direct map, the root job's pool
//!   ([`pool`]), the capability slots and deletion hooks of [`crate::cap`],
//!   the translation tables, and the barriers and TLB maintenance of each
//!   change (kernel specification, "Cross-core signals and TLB
//!   maintenance");
//! - [`fault`]: the abort entry's call, for translation, access-flag and
//!   permission faults from EL0;
//! - [`pager`]: the pager protocol's effects: page waits, page requests on
//!   endpoints, the work list's units, and the faults owed after a page
//!   wait's timeout or cancel;
//! - [`syscall`]: C15's calls, decoded, which the test trap reaches now
//!   (`crate::testing::trap`) and C17's entry table later;
//! - [`word`]: word waits, in the table the kernel takes at boot (K34);
//! - [`boot`]: the boot memory objects in root slots 8 to 12, the root
//!   job's record, and the word-wait table's pages.
//!
//! # Seams for later chunks
//!
//! - **C16:** jobs replace the root job's pool ([`pool`]) behind
//!   `kvm::job::JobMem`, with no call site changed; memory requests replace
//!   the memory faults a fault takes at once (K51).
//! - **C17:** the entry table calls [`syscall`]'s functions, with the
//!   numbers of their results (K28, K30).

pub mod boot;
#[cfg(aspis_test_build)]
mod clone_tests;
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
