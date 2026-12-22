// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The log ring object: reading the kernel's log ring, and adding records
//! to it, through a capability (C17a and C19a; ADR 0042, rule 5; kernel specification, "The log ring").
//!
//! **The capability.** A log-ring capability (`kcap::cap::Cap::LogRing`)
//! names the kernel's one ring and carries rights and a badge: the read
//! right reads the ring, and the write right adds records, which the kernel
//! tags with the badge (C19a; `crate::syscall::log::write`). It names no
//! memory and is never destroyed. Its original is in the originals page,
//! slot 22, and root slot 14 holds a copy with the read and write rights
//! and no badge ([`place`]; `crate::cap::boot`): the root server passes on
//! read-only copies, and write-only copies with a badge each.
//!
//! **Reading by position.** The ring's records have different lengths, so
//! a read by sequence number would have to walk the ring from the oldest
//! record (`crate::log`). A read names a ring position instead, on the
//! scale of the ring's head and oldest record, and reads the one record
//! there in O(1) (`crate::syscall::log::read`). A record's end
//! position is the position to read next: the stream's resume token.
//!
//! **The event count.** The ring has an eventcount of its own, a kernel
//! record in a boot page that no capability names, so no process can
//! advance it. [`publish`] advances it by one whenever records have been
//! committed since it last ran, as an interrupt's advance does
//! (`kipc::eventcount::advance_irq`): it adds one at once and leaves every
//! wake to the core's work list (K31). So the count is an event count, not
//! a record count. `log_ring/wait` waits on it (ADR 0053).
//!
//! **Publishing.** [`publish`] runs under the kernel lock in the exit path
//! (`crate::sched::run::exit`): at the top of each pass, before its work
//! batch, so a wake it queues is done in the same pass; and again before
//! the core returns to EL0 or idles, so a record written late in the pass
//! is published before the core leaves the kernel or sleeps. A wake that
//! second publish queues leaves work pending, as a batch that ran out of
//! units does: the compare value is set again, at most 100 µs ahead, if a
//! thread returns to EL0, and an idle core runs the next batch after giving
//! the lock up. So no core idles with that work left, and the lock is held
//! for one batch at a time whatever the number of waiters (ADR 0052, rule
//! 2; K24). It never runs inside the log's own writes, so publishing never
//! recurses.

use core::sync::atomic::{AtomicU64, Ordering};
use kcap::cap::Cap;
use kcap::rights::Rights;
use kipc::Ec;

/// The physical address of the ring's eventcount record, once [`place`]
/// has run; 0 before.
static EVENTCOUNT: AtomicU64 = AtomicU64::new(0);
/// [`crate::log::committed`] when [`publish`] last advanced the count.
static PUBLISHED: AtomicU64 = AtomicU64::new(0);

/// Makes the ring's eventcount in `page`, a zeroed boot page that
/// `mm::seal` took before it sealed the allocator (a zeroed record is an
/// eventcount at 0 with no waiters), and places the ring's capabilities:
/// the original, with every right, in originals slot 22, and a copy with
/// the read and write rights in root slot 14 (module docs).
pub fn place(page: u64) {
    assert!(
        EVENTCOUNT.swap(page, Ordering::Relaxed) == 0,
        "the log ring is placed twice"
    );
    PUBLISHED.store(crate::log::committed(), Ordering::Relaxed);
    crate::cap::boot::place_log_ring(Cap::LogRing {
        rights: Rights::ALL,
        badge: 0,
    });
}

/// The ring's eventcount (module docs). The ring is placed at boot, before
/// any thread runs, so every call finds it.
pub fn eventcount() -> Ec {
    let pa = EVENTCOUNT.load(Ordering::Relaxed);
    assert_ne!(pa, 0, "the log ring isn't placed");
    Ec(pa)
}

/// Advances the ring's event count by one if records have been committed
/// since the last advance, under the kernel lock (module docs). Returns
/// whether the advance put the eventcount on this core's work list: a
/// waiter has its target reached, and no wake of the ring's was pending
/// yet. The exit path then leaves the wakes pending for the next batch
/// (module docs).
pub fn publish() -> bool {
    let pa = EVENTCOUNT.load(Ordering::Relaxed);
    if pa == 0 {
        return false;
    }
    let now = crate::log::committed();
    if now == PUBLISHED.load(Ordering::Relaxed) {
        return false;
    }
    PUBLISHED.store(now, Ordering::Relaxed);
    let listed = || kipc::store::IpcStore::ec(&crate::sched::donation::KStore, Ec(pa)).listed;
    let before = listed();
    // At 2^64 - 1 the count stays: a wait for more never ends but by its
    // deadline or a cancel (ADR 0053, rule 3).
    let _ = crate::ipc::eventcount::advance_for_interrupt(Ec(pa));
    !before && listed()
}
