// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A job's CPU share of each core, carved from its parent's (ADR 0058, rule
//! 8; ADR 0051, rule 1; kernel specification, "Scheduling contexts and
//! budgets", K13 and K14).
//!
//! Each job keeps, for each of the [`crate::CORES`] cores, its share, a
//! budget in every period ([`Share`]), and what its scheduling contexts and
//! its children's shares use of it ([`Used`]): a child's share counts in
//! its parent's sum exactly as a context does, so carving is
//! `ksched::share`'s exact check, unchanged. A context's job is fixed at
//! its retype, from its untyped memory's job (K14). The root job has the
//! whole of each core. A new job has no share until its manager sets one;
//! shrinking a share below what it uses is refused, so CPU time is never
//! overcommitted; ending the job releases its share from its parent's sum.
//!
//! Each core's 56 bytes: the share's budget and period, then the sum's
//! numerator and denominator, each 128 bits, low word first, and its count.

use kcap::slot::Mem;
use ksched::share::{Refused, Share, Used};

use crate::object::{self, SHARES};
use crate::{CORES, Error, Job};

fn at(job: Job, core: usize) -> u64 {
    job.0 + SHARES + core as u64 * 56
}

/// `job`'s share of `core`.
pub fn share<M: Mem>(m: &M, job: Job, core: usize) -> Share {
    let a = at(job, core);
    Share::new(m.read_word(a), m.read_word(a + 8))
}

/// What `job`'s contexts and children's shares use of `core`.
pub fn used<M: Mem>(m: &M, job: Job, core: usize) -> Result<Used, Error> {
    let a = at(job, core);
    let w = |o: u64| m.read_word(a + o) as u128;
    let num = w(16) | w(24) << 64;
    let den = w(32) | w(40) << 64;
    let count = m.read_word(a + 48);
    let den = if den == 0 && num == 0 && count == 0 {
        1
    } else {
        den
    };
    Used::from_parts(num, den, u32::try_from(count).map_err(|_| Error::Corrupt)?)
        .ok_or(Error::Corrupt)
}

fn set_share<M: Mem>(m: &mut M, job: Job, core: usize, s: Share) {
    let a = at(job, core);
    m.write_word(a, s.budget_us);
    m.write_word(a + 8, s.period_us);
}

fn set_used<M: Mem>(m: &mut M, job: Job, core: usize, u: Used) {
    let a = at(job, core);
    let (num, den) = u.fraction();
    m.write_word(a + 16, num as u64);
    m.write_word(a + 24, (num >> 64) as u64);
    m.write_word(a + 32, den as u64);
    m.write_word(a + 40, (den >> 64) as u64);
    m.write_word(a + 48, u.count() as u64);
}

/// The root job's shares: the whole of each core.
pub fn init_root<M: Mem>(m: &mut M, root: Job) {
    for c in 0..CORES {
        set_share(m, root, c, Share::WHOLE);
        set_used(m, root, c, Used::EMPTY);
    }
}

fn refused(r: Refused) -> Error {
    match r {
        Refused::PastShare => Error::AtLimit,
        Refused::TooFine => Error::Invalid,
    }
}

fn check_core(core: usize) -> Result<(), Error> {
    if core < CORES {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}

/// Admits a context of `budget_us` in `period_us` on `core` into `job`'s
/// sum: refused with [`Error::AtLimit`] past the job's share (ADR 0058,
/// rule 8).
pub fn admit<M: Mem>(
    m: &mut M,
    job: Job,
    core: usize,
    budget_us: u64,
    period_us: u64,
) -> Result<(), Error> {
    check_core(core)?;
    let u = used(m, job, core)?
        .admit(share(m, job, core), budget_us, period_us)
        .map_err(refused)?;
    set_used(m, job, core, u);
    Ok(())
}

/// Takes a context admitted earlier out of `job`'s sum.
pub fn release<M: Mem>(
    m: &mut M,
    job: Job,
    core: usize,
    budget_us: u64,
    period_us: u64,
) -> Result<(), Error> {
    check_core(core)?;
    let u = used(m, job, core)?.release(budget_us, period_us);
    set_used(m, job, core, u);
    Ok(())
}

/// Reconfigures a context of `job` on `core` from `old` to `new`, each a
/// (budget, period); on a refusal nothing changes.
pub fn reconfigure<M: Mem>(
    m: &mut M,
    job: Job,
    core: usize,
    old: (u64, u64),
    new: (u64, u64),
) -> Result<(), Error> {
    check_core(core)?;
    let u = used(m, job, core)?
        .reconfigure(share(m, job, core), old, new)
        .map_err(refused)?;
    set_used(m, job, core, u);
    Ok(())
}

/// Sets `job`'s share of `core` to `budget_us` in `period_us`, carved from
/// its parent's (K13): its old share leaves the parent's sum and the new
/// one is admitted there, and the new share must still cover what the
/// job's own contexts and children use. A period of 0 is no share. Refused
/// for the root job, or a core past the last, with [`Error::Invalid`]; with
/// [`Error::Dying`] while the job or an ancestor is dying, or once it has
/// ended; with [`Error::AtLimit`] past the parent's share or below the
/// job's use; and with [`Error::Invalid`] when the parent's new sum would
/// need too fine a fraction (`ksched::share::Refused::TooFine`). Nothing
/// changes then.
pub fn set<M: Mem>(
    m: &mut M,
    job: Job,
    core: usize,
    budget_us: u64,
    period_us: u64,
) -> Result<(), Error> {
    check_core(core)?;
    if object::is_root(m, job) {
        return Err(Error::Invalid);
    }
    if !object::is_live(m, job) || crate::tree::dying(m, job) {
        return Err(Error::Dying);
    }
    let new = Share::new(budget_us, period_us);
    if !used(m, job, core)?.within(new) {
        return Err(Error::AtLimit);
    }
    let p = object::parent(m, job);
    let old = share(m, job, core);
    let pu = used(m, p, core)?;
    let pu = if old.period_us == 0 {
        pu
    } else {
        pu.release(old.budget_us, old.period_us)
    };
    let pu = if period_us == 0 {
        pu
    } else {
        pu.admit(share(m, p, core), budget_us, period_us)
            .map_err(refused)?
    };
    set_used(m, p, core, pu);
    set_share(m, job, core, new);
    Ok(())
}

/// Releases each of `job`'s shares from its parent's sums, as its end does.
pub fn release_all<M: Mem>(m: &mut M, job: Job) -> Result<(), Error> {
    let p = object::parent(m, job);
    for c in 0..CORES {
        let s = share(m, job, c);
        if s.period_us != 0 {
            let pu = used(m, p, c)?.release(s.budget_us, s.period_us);
            set_used(m, p, c, pu);
            set_share(m, job, c, Share::new(0, 0));
        }
    }
    Ok(())
}
