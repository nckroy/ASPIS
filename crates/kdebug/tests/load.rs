// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A thread's debug state and the lazy load (`aspis_kdebug::state`;
//! kernel specification K70): the setters' checks against the counts, the
//! epoch rule, a load that writes every slot, and the invariant the test
//! build checks after each load, over a model of cores, threads and
//! changes.

use aspis_kdebug::compose::{BREAKPOINT_CONTROL, Kind, Pair, Refusal, watchpoint};
use aspis_kdebug::counts::Counts;
use aspis_kdebug::state::{
    CoreView, SIZE, ThreadDebug, Write, check_breakpoint, check_unset, check_watchpoint, flag,
    load_plan, loaded_matches, needs_load,
};

const ALL: Counts = Counts {
    breakpoints: 6,
    watchpoints: 4,
};

#[test]
fn the_state_fills_the_kept_bytes() {
    assert_eq!(SIZE, 192);
    assert_eq!(core::mem::size_of::<ThreadDebug>(), 192);
    assert_eq!(ThreadDebug::default(), ThreadDebug::NONE);
    let d = ThreadDebug::NONE;
    assert!(!d.has_enabled_slots());
    assert!(!d.stepping());
    assert_eq!(d.epoch, 0);
}

#[test]
fn setters_check_the_counts_and_change_nothing_on_refusal() {
    let few = Counts {
        breakpoints: 2,
        watchpoints: 1,
    };
    let mut d = ThreadDebug::NONE;
    // A number past the count, 0 before the counts are published.
    assert_eq!(
        d.set_breakpoint(Counts::NONE, 0, 0x1000),
        Err(Refusal::InvalidArgument)
    );
    assert_eq!(
        d.set_breakpoint(few, 2, 0x1000),
        Err(Refusal::InvalidArgument)
    );
    assert_eq!(
        d.set_watchpoint(few, 1, 0x1000, 8, 3),
        Err(Refusal::InvalidArgument)
    );
    assert_eq!(d.unset(few, 1, 2), Err(Refusal::InvalidArgument));
    assert_eq!(d.unset(few, 2, 1), Err(Refusal::InvalidArgument));
    assert_eq!(d.unset(few, 3, 0), Err(Refusal::InvalidArgument));
    // The composer's refusals.
    assert_eq!(d.set_breakpoint(few, 0, 0x1002), Err(Refusal::Misaligned));
    assert_eq!(
        d.set_breakpoint(few, 0, 1 << 48),
        Err(Refusal::InvalidArgument)
    );
    assert_eq!(
        d.set_watchpoint(few, 0, 0x1006, 4, 1),
        Err(Refusal::Misaligned)
    );
    assert_eq!(
        d.set_watchpoint(few, 0, 0x1000, 3, 1),
        Err(Refusal::InvalidArgument)
    );
    assert_eq!(
        d.set_watchpoint(few, 0, 0x1000, 0, 1),
        Err(Refusal::InvalidArgument)
    );
    assert_eq!(
        d.set_watchpoint(few, 0, 0x1000, 4, 0),
        Err(Refusal::InvalidArgument)
    );
    assert_eq!(d, ThreadDebug::NONE, "a refusal changed the state");
    // The checks alone agree with the setters.
    assert_eq!(
        check_breakpoint(few, 2, 0x1000),
        Err(Refusal::InvalidArgument)
    );
    assert_eq!(
        check_watchpoint(few, 0, 0x1000, 8, 3),
        watchpoint(0x1000, 8, 3)
    );
    assert_eq!(check_unset(few, 1, 1), Ok(Kind::Breakpoint));
    assert_eq!(check_unset(few, 2, 0), Ok(Kind::Watchpoint));
}

#[test]
fn set_replace_and_unset() {
    let mut d = ThreadDebug::NONE;
    d.set_breakpoint(ALL, 5, 0x4000).unwrap();
    assert_eq!(d.flags, 1 << 5);
    assert_eq!((d.bvr[5], d.bcr[5]), (0x4000, BREAKPOINT_CONTROL));
    assert!(d.has_breakpoint_at(0x4000));
    assert!(!d.has_breakpoint_at(0x4004));
    // Setting a slot again replaces it.
    d.set_breakpoint(ALL, 5, 0x5000).unwrap();
    assert!(d.has_breakpoint_at(0x5000) && !d.has_breakpoint_at(0x4000));
    d.set_watchpoint(ALL, 3, 0x6001, 2, 2).unwrap();
    assert_eq!(d.flags, 1 << 5 | 1 << (flag::WATCHPOINT_SHIFT + 3));
    assert!(d.has_watchpoint());
    assert_eq!(
        d.slot(Kind::Watchpoint, 3),
        Some(watchpoint(0x6001, 2, 2).unwrap())
    );
    // Unsetting zeroes the registers; unsetting again succeeds.
    d.unset(ALL, 1, 5).unwrap();
    d.unset(ALL, 1, 5).unwrap();
    assert_eq!((d.bvr[5], d.bcr[5]), (0, 0));
    assert!(!d.has_breakpoint_at(0x5000));
    d.unset(ALL, 2, 3).unwrap();
    assert!(!d.has_enabled_slots());
    assert_eq!(d, ThreadDebug::NONE);
}

#[test]
fn stepping_and_clear() {
    let mut d = ThreadDebug::NONE;
    d.configure_stepping(3);
    assert!(d.stepping());
    assert_eq!((d.step_interval, d.steps_left), (3, 3));
    assert!(!d.has_enabled_slots(), "stepping uses no slot");
    d.configure_stepping(0);
    assert!(!d.stepping());
    d.configure_stepping(1);
    d.set_breakpoint(ALL, 0, 0x1000).unwrap();
    d.set_watchpoint(ALL, 0, 0x2000, 8, 3).unwrap();
    d.epoch = 42;
    d.clear();
    assert_eq!(
        d,
        ThreadDebug {
            epoch: 42,
            ..ThreadDebug::NONE
        }
    );
}

#[test]
fn the_epoch_rule() {
    // Only a thread with an enabled slot loads, and only when the core's
    // epoch differs.
    assert!(needs_load(5, 0, true));
    assert!(needs_load(5, 4, true));
    assert!(!needs_load(5, 5, true));
    assert!(!needs_load(5, 0, false));
    assert!(!needs_load(5, 4, false));
}

#[test]
fn a_load_writes_every_slot_up_to_the_count() {
    let mut d = ThreadDebug::NONE;
    d.set_breakpoint(ALL, 2, 0x1000).unwrap();
    d.set_watchpoint(ALL, 1, 0x2000, 4, 1).unwrap();
    let plan: Vec<Write> = load_plan(&d, ALL).collect();
    assert_eq!(plan.len(), 10);
    for w in &plan {
        let on = (w.kind, w.n) == (Kind::Breakpoint, 2) || (w.kind, w.n) == (Kind::Watchpoint, 1);
        assert_eq!(w.pair.control != 0, on, "{w:?}");
        if !on {
            assert_eq!(
                w.pair,
                Pair {
                    value: 0,
                    control: 0
                }
            );
        }
    }
    // Bounded by the counts given: the smaller of the published and the
    // core's own.
    let fewer = Counts {
        breakpoints: 3,
        watchpoints: 2,
    };
    assert_eq!(load_plan(&d, fewer).count(), 5);
    assert_eq!(load_plan(&d, Counts::NONE).count(), 0);
    // Never past what the state holds.
    let many = Counts {
        breakpoints: 16,
        watchpoints: 16,
    };
    assert_eq!(load_plan(&d, many).count(), 10);
}

/// A core's slots and its debug registers, as the kernel keeps them.
struct Core {
    bvr: [u64; 16],
    bcr: [u32; 16],
    wvr: [u64; 16],
    wcr: [u32; 16],
    epoch: u64,
    mde: bool,
}

impl Core {
    fn new() -> Core {
        // The boot setup clears every control; the values are whatever the
        // firmware left.
        Core {
            bvr: [0xdead_0000; 16],
            bcr: [0; 16],
            wvr: [0xdead_0000; 16],
            wcr: [0; 16],
            epoch: 0,
            mde: false,
        }
    }

    /// The return to EL0's load, as `crate::debug::hw` runs it.
    fn exit(&mut self, d: &ThreadDebug, counts: Counts) {
        if d.has_enabled_slots() {
            if needs_load(d.epoch, self.epoch, true) {
                for w in load_plan(d, counts) {
                    let n = w.n as usize;
                    match w.kind {
                        Kind::Breakpoint => {
                            (self.bvr[n], self.bcr[n]) = (w.pair.value, w.pair.control)
                        }
                        Kind::Watchpoint => {
                            (self.wvr[n], self.wcr[n]) = (w.pair.value, w.pair.control)
                        }
                    }
                }
                self.epoch = d.epoch;
            }
            self.mde = true;
        } else {
            self.mde = false;
        }
    }

    fn view(&self) -> CoreView {
        let mut v = CoreView {
            epoch: self.epoch,
            mde: self.mde,
            ..CoreView::default()
        };
        v.bvr.copy_from_slice(&self.bvr[..6]);
        v.bcr.copy_from_slice(&self.bcr[..6]);
        v.wvr.copy_from_slice(&self.wvr[..4]);
        v.wcr.copy_from_slice(&self.wcr[..4]);
        v
    }

    /// The slots that would fire for an EL0 access: enabled in hardware,
    /// with `MDE` set.
    fn armed(&self) -> Vec<(Kind, usize, u64)> {
        if !self.mde {
            return Vec::new();
        }
        let b = (0..16)
            .filter(|&n| self.bcr[n] & 1 != 0)
            .map(|n| (Kind::Breakpoint, n, self.bvr[n]));
        let w = (0..16)
            .filter(|&n| self.wcr[n] & 1 != 0)
            .map(|n| (Kind::Watchpoint, n, self.wvr[n]));
        b.chain(w).collect()
    }
}

/// The slots `d` has enabled.
fn enabled(d: &ThreadDebug) -> Vec<(Kind, usize, u64)> {
    let b = (0..6)
        .filter(|&n| d.is_enabled(Kind::Breakpoint, n))
        .map(|n| (Kind::Breakpoint, n, d.bvr[n]));
    let w = (0..4)
        .filter(|&n| d.is_enabled(Kind::Watchpoint, n))
        .map(|n| (Kind::Watchpoint, n, d.wvr[n]));
    b.chain(w).collect()
}

#[test]
fn a_thread_with_fewer_slots_after_one_with_more_inherits_none() {
    // Thread B, slots 0 to 3, runs on a core; then thread A, with slot 0
    // only, runs there: slots 1 to 3 end with control 0 (in-QEMU test 9's
    // second half).
    let mut epoch = 0;
    let mut next = || {
        epoch += 1;
        epoch
    };
    let mut b = ThreadDebug::NONE;
    for n in 0..4 {
        b.set_breakpoint(ALL, n, 0x1000 * (u64::from(n) + 1))
            .unwrap();
    }
    b.epoch = next();
    let mut a = ThreadDebug::NONE;
    a.set_breakpoint(ALL, 0, 0x9000).unwrap();
    a.epoch = next();
    let mut core = Core::new();
    core.exit(&b, ALL);
    assert!(loaded_matches(&b, &core.view(), ALL));
    assert_eq!(core.armed().len(), 4);
    core.exit(&a, ALL);
    assert!(loaded_matches(&a, &core.view(), ALL));
    for (n, c) in core.bcr.iter().enumerate().take(4).skip(1) {
        assert_eq!(*c, 0, "slot {n} kept B's breakpoint");
    }
    assert_eq!(core.armed(), vec![(Kind::Breakpoint, 0, 0x9000)]);
}

#[test]
fn loaded_matches_catches_each_mismatch() {
    let mut d = ThreadDebug::NONE;
    d.set_breakpoint(ALL, 1, 0x1000).unwrap();
    d.epoch = 7;
    let mut core = Core::new();
    core.exit(&d, ALL);
    let good = core.view();
    assert!(loaded_matches(&d, &good, ALL));
    let mut v = good;
    v.mde = false;
    assert!(!loaded_matches(&d, &v, ALL), "MDE clear");
    let mut v = good;
    v.epoch = 6;
    assert!(!loaded_matches(&d, &v, ALL), "another epoch");
    let mut v = good;
    v.bcr[1] = 0;
    assert!(!loaded_matches(&d, &v, ALL), "the slot disabled");
    let mut v = good;
    v.bcr[0] = BREAKPOINT_CONTROL;
    assert!(!loaded_matches(&d, &v, ALL), "a stale slot armed");
    let mut v = good;
    v.wvr[3] = 0x40;
    assert!(!loaded_matches(&d, &v, ALL), "a disabled slot's value");
    // A thread without slots needs only MDE clear, whatever the slots hold.
    let none = ThreadDebug::NONE;
    let mut v = good;
    assert!(!loaded_matches(&none, &v, ALL));
    v.mde = false;
    assert!(loaded_matches(&none, &v, ALL));
}

/// A small deterministic generator, so the model is the same every run.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

#[test]
fn a_model_of_cores_threads_and_changes() {
    // Four threads, two cores, a global epoch. Each step changes a
    // thread's state (advancing the epoch, as the kernel does under its
    // lock) or returns a thread to EL0 on a core. After every return, the
    // invariant holds, and the armed slots are exactly the thread's own.
    let counts = Counts {
        breakpoints: 6,
        watchpoints: 4,
    };
    let mut rng = Lcg(0x5eed);
    let mut threads = [ThreadDebug::NONE; 4];
    let mut cores = [Core::new(), Core::new()];
    let mut epoch = 0u64;
    let mut loads = 0;
    for _ in 0..20_000 {
        let t = rng.next(4) as usize;
        match rng.next(6) {
            0 => {
                let n = rng.next(6) as u8;
                let _ = threads[t].set_breakpoint(counts, n, 0x1000 + rng.next(64) * 4);
            }
            1 => {
                let n = rng.next(4) as u8;
                let size = [1, 2, 4, 8][rng.next(4) as usize];
                let _ = threads[t].set_watchpoint(counts, n, 0x8000 + rng.next(64), size, 3);
            }
            2 => {
                let kind = 1 + rng.next(2) as u8;
                let _ = threads[t].unset(counts, kind, rng.next(6) as u8);
            }
            3 => threads[t].configure_stepping(rng.next(3)),
            _ => {
                let c = rng.next(2) as usize;
                let before = cores[c].epoch;
                cores[c].exit(&threads[t], counts);
                if cores[c].epoch != before {
                    loads += 1;
                }
                assert!(loaded_matches(&threads[t], &cores[c].view(), counts));
                assert_eq!(cores[c].armed(), enabled(&threads[t]));
                continue;
            }
        }
        epoch += 1;
        threads[t].epoch = epoch;
    }
    assert!(loads > 100, "the model loaded {loads} times");
}
