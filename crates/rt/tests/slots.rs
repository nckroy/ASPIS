// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The slot allocator for both shapes of root CNode, and over a CNode the
//! process made (kernel specification K65; the startup block's SELF).

use aspis_rt::slots::{CSlot, MOST, Slots};
use aspis_startup_block::SelfRecord;

fn root_server() -> SelfRecord {
    SelfRecord {
        root_cnode: (34 << 7) | 1,
        radix: 7,
        guard_size: 50,
        address_space: 3 << 7,
        main_thread: 2 << 7,
        main_sc: 5 << 7,
        first_free: 35 << 7,
        ..SelfRecord::default()
    }
}

fn child() -> SelfRecord {
    SelfRecord {
        root_cnode: 1,
        radix: 8,
        guard_size: 56,
        address_space: 2,
        main_thread: 3,
        first_free: 128,
        ..SelfRecord::default()
    }
}

#[test]
fn the_root_servers_root() {
    let s = root_server();
    let mut slots = Slots::from_self(&s).unwrap();
    let first = slots.alloc().unwrap();
    // Root slot 35: its address through the bridge in root slot 34,
    // which resolves all 64 bits, as a destination at depth 64 must; its
    // index at the root's 57 for a CNode operation.
    assert_eq!(
        first,
        CSlot {
            root: (34 << 7) | 1,
            address: (34 << 7) | 35,
            index: 35,
            depth: 57,
            node_index: 0,
            node_depth: 0,
            offset: 35,
        }
    );
    // Steps by one through the bridge, and stops after slot 127.
    let mut last = first;
    let mut n = 1;
    while let Some(s) = slots.alloc() {
        assert_eq!(s.address, last.address + 1);
        last = s;
        n += 1;
    }
    assert_eq!(n, 128 - 35);
    assert_eq!(last.address, (34 << 7) | 127);
    assert_eq!(last.name().index, 127);
    assert_eq!(last.name().depth, 57);
}

#[test]
fn a_childs_root() {
    let mut slots = Slots::from_self(&child()).unwrap();
    let first = slots.alloc().unwrap();
    assert_eq!((first.address, first.index, first.depth), (128, 128, 64));
    assert_eq!(
        (first.node_index, first.node_depth, first.offset),
        (0, 0, 128)
    );
    let mut n = 1;
    let mut last = first;
    while let Some(s) = slots.alloc() {
        assert_eq!(s.address, last.address + 1);
        last = s;
        n += 1;
    }
    assert_eq!(n, 128);
    assert_eq!(last.address, 255);
}

#[test]
fn over_a_cnode_in_a_root_slot() {
    // The root server's CNode in root slot 35, radix 7, guard 0: slot k is
    // (35 << 7) | k, retyped into at node 35, depth 57.
    let s = root_server();
    let mut slots = Slots::over(&s, 35 << 7, 7).unwrap();
    let a = slots.alloc().unwrap();
    assert_eq!(
        a,
        CSlot {
            root: (34 << 7) | 1,
            address: 35 << 7,
            index: 35 << 7,
            depth: 64,
            node_index: 35,
            node_depth: 57,
            offset: 0,
        }
    );
    let b = slots.alloc().unwrap();
    assert_eq!(b.address, (35 << 7) | 1);
    assert_eq!(slots.remaining(), 126);
    // A smaller CNode leaves bits over: slots 1 << 3 apart.
    let mut small = Slots::over(&s, 36 << 7, 4).unwrap();
    small.alloc().unwrap();
    assert_eq!(small.alloc().unwrap().address, (36 << 7) | (1 << 3));
    // The same root slot through the bridge, as `from_self` gives it.
    let mut bridged = Slots::over(&s, (34 << 7) | 35, 7).unwrap();
    assert_eq!(bridged.alloc().unwrap(), a);
    let given = Slots::from_self(&s).unwrap().alloc().unwrap();
    assert_eq!(Slots::over(&s, given.address, 7).unwrap().alloc(), Some(a));
    // Not a root slot itself, or too many bits.
    assert!(Slots::over(&s, (35 << 7) | 1, 7).is_err());
    assert!(Slots::over(&s, 35 << 7, 8).is_err());
    assert!(
        Slots::over(&child(), 200, 1).is_err(),
        "a child's root leaves no bits"
    );
}

#[test]
fn the_free_list_and_runs() {
    let mut slots = Slots::from_self(&child()).unwrap();
    let a = slots.alloc().unwrap();
    let b = slots.alloc().unwrap();
    let c = slots.alloc().unwrap();
    assert!(slots.free(&a));
    assert!(!slots.free(&a), "freed twice");
    assert_eq!(slots.alloc().unwrap(), a, "reused");
    // A slot never given, or of another CNode, isn't taken.
    let never = Slots::from_self(&child()).unwrap().slot(200).unwrap();
    assert!(!slots.free(&never));
    let other = Slots::from_self(&root_server()).unwrap().alloc().unwrap();
    assert!(!slots.free(&other));
    // Nor one below the first it gives: SELF's own and the named
    // capabilities' slots.
    let below = slots.slot(4).unwrap();
    assert!(!slots.free(&below));
    assert_eq!(slots.available(), 256 - 131);
    // A run is consecutive, from slots past every one given.
    assert!(slots.free(&b));
    let run = slots.alloc_run(4).unwrap();
    assert_eq!(run.address, 131);
    assert_eq!(slots.alloc().unwrap(), b, "the slots given back first");
    assert_eq!(slots.alloc().unwrap().address, 135);
    assert!(slots.alloc_run(0).is_none());
    assert!(slots.alloc_run(1000).is_none());
    // The last slot given, given back, steps the next down, over every
    // slot below it given back too.
    assert!(slots.free(&c));
    assert_eq!(slots.remaining(), 256 - 136);
    let last = slots.slot(135).unwrap();
    assert!(slots.free(&last));
    assert_eq!(slots.remaining(), 256 - 135);
    assert!(!slots.free(&last), "freed twice, past the next");
    for o in 131..135 {
        assert!(slots.free(&slots.slot(o).unwrap()));
    }
    assert_eq!(slots.remaining(), 256 - 130, "and c, below them");
    assert_eq!(slots.available(), 256 - 130);
    assert_eq!(slots.alloc().unwrap(), c);
}

/// Every slot given back is kept, however many at once: a spawn gives back
/// up to 48 (`aspis-spawn`), and processes end in any order.
#[test]
fn no_slot_given_back_is_lost() {
    let mut slots = Slots::from_self(&child()).unwrap();
    let all = slots.available();
    assert_eq!(all, 128);
    let given: Vec<_> = std::iter::from_fn(|| slots.alloc()).collect();
    assert_eq!(given.len(), 128);
    assert_eq!(slots.available(), 0);
    // Every other slot, then the rest: none dropped.
    for s in given.iter().step_by(2) {
        assert!(slots.free(s));
    }
    assert_eq!(slots.available(), 64);
    for s in given.iter().skip(1).step_by(2) {
        assert!(slots.free(s));
    }
    assert_eq!(slots.available(), all);
    assert_eq!(slots.remaining(), all, "stepped all the way down");
    assert_eq!(slots.alloc().unwrap().address, 128);
}

/// So with a larger table (`aspis_spawn::Session::set_table_bits`), up to the
/// largest, of 4,096 slots: it loses none in any order. Its slots split
/// between two threads as those of a small one do.
#[test]
fn a_larger_table_loses_no_slot_either() {
    for radix in [9, 10, 11, 12] {
        let shape = SelfRecord {
            radix,
            guard_size: 64 - radix,
            ..child()
        };
        let last = (1 << radix) - 1;
        let mut slots = Slots::from_self(&shape).unwrap();
        let all = slots.available();
        assert_eq!(all, last + 1 - 128);
        assert_eq!(slots.slot(last + 1), None);
        let mut given: Vec<_> = std::iter::from_fn(|| slots.alloc()).collect();
        // Each slot is its own address, in one level of 64 bits.
        assert!(given.iter().all(|s| s.address == s.index && s.depth == 64));
        assert_eq!(given.last().unwrap().address, last);
        assert_eq!((given.len() as u64, slots.available()), (all, 0));
        // An order with no pattern: most of them lie freed at once.
        let mut n = 0x9e37_79b9_u64;
        while !given.is_empty() {
            n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let i = (n >> 33) as usize % given.len();
            assert!(slots.free(&given.swap_remove(i)));
        }
        assert_eq!((slots.available(), slots.remaining()), (all, all));
        let mut part = slots.split_off(all / 2).unwrap();
        let theirs: Vec<_> = std::iter::from_fn(|| part.alloc()).collect();
        assert_eq!(theirs.last().unwrap().address, last);
        assert!(theirs.iter().all(|s| !slots.free(s)), "not the first's");
        assert!(theirs.iter().all(|s| part.free(s)));
        assert_eq!(slots.available() + part.available(), all);
    }
}

/// All slots of the largest table, taken and given back in random order, many
/// times over: as many are free as a plain list of the free ones says, a slot
/// is never given twice, and in the end none is missing. A server that runs
/// for long does just this.
#[test]
fn the_largest_table_loses_no_slot_over_many_rounds() {
    let shape = SelfRecord {
        radix: 12,
        guard_size: 52,
        ..child()
    };
    let mut slots = Slots::from_self(&shape).unwrap();
    let all = slots.available();
    assert_eq!(all, MOST - 128);
    let mut n = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = |below: usize| {
        n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (n >> 33) as usize % below
    };
    let mut held = vec![false; MOST as usize];
    let mut given: Vec<CSlot> = Vec::new();
    for round in 0..40 {
        // Down to a few or to none, and up to all of them, in turns, and
        // both mixed on the way.
        let least = if round % 4 == 0 { 0 } else { random(1_500) };
        for most in [all as usize, least] {
            let mut steps = 0;
            while given.len() != most {
                steps += 1;
                assert!(steps < 100_000, "{} given, not {most}", given.len());
                let up = (most > given.len()) != (random(4) == 0);
                if up && let Some(s) = slots.alloc() {
                    let was = std::mem::replace(&mut held[s.offset as usize], true);
                    assert!(!was && s.offset >= 128, "{} given twice", s.offset);
                    given.push(s);
                } else if !up && !given.is_empty() {
                    let s = given.swap_remove(random(given.len()));
                    assert!(slots.free(&s), "{} was lost", s.offset);
                    assert!(!slots.free(&s), "{} taken twice", s.offset);
                    held[s.offset as usize] = false;
                }
                assert_eq!(slots.available() + given.len() as u64, all);
            }
            if most == all as usize {
                assert_eq!(slots.alloc(), None, "all are given");
            }
        }
    }
    for s in given.drain(..) {
        assert!(slots.free(&s));
    }
    assert_eq!((slots.available(), slots.remaining()), (all, all));
    assert_eq!(slots.alloc_run(all).unwrap().offset, 128, "all in a row");
}

/// What it can't keep a bit for, it doesn't cover: no process has such a
/// table (ADR 0060; the kernel specification, "A spawned process's slots").
#[test]
fn a_table_past_the_most_is_refused() {
    let shape = SelfRecord {
        radix: 13,
        guard_size: 51,
        ..child()
    };
    assert!(Slots::from_self(&shape).is_none());
    assert!(Slots::over(&child_wide(), 5 << 60, 13).is_err());
    let mut wide = Slots::over(&child_wide(), 5 << 60, 12).unwrap();
    assert_eq!(wide.available(), MOST);
    assert_eq!(wide.alloc_run(MOST).unwrap().offset, 0);
}

/// A root of radix 4 and guard 0, which leaves 60 bits: room for a CNode
/// of radix 12 in a root slot.
fn child_wide() -> SelfRecord {
    SelfRecord {
        root_cnode: 1 << 60,
        radix: 4,
        guard_size: 0,
        address_space: 2 << 60,
        main_thread: 3 << 60,
        first_free: 4 << 60,
        ..SelfRecord::default()
    }
}

#[test]
fn taken_slots_have_one_owner() {
    let mut slots = Slots::from_self(&child()).unwrap();
    let given = [slots.alloc().unwrap(), slots.alloc().unwrap()];
    slots.free(&given[0]);
    let mut taken = slots.take();
    // The one that was given back, and all past the two.
    assert_eq!((taken.available(), slots.available()), (127, 0));
    assert_eq!(slots.alloc(), None);
    let mut all = Vec::new();
    while let Some(s) = taken.alloc() {
        all.push(s.address);
    }
    all.sort_unstable();
    assert_eq!(all, [&[128], &(130..256).collect::<Vec<_>>()[..]].concat());
    // The slot that was in use goes back to the new owner only.
    taken.free(&given[1]);
    assert_eq!(taken.alloc(), Some(given[1]));
    slots.free(&given[1]);
    assert_eq!(slots.alloc(), None);
}

/// A CNode's slots shared out among four owners, as the root server shares
/// one of its own: each slot has one owner, which alone takes it back.
#[test]
fn split_slots_have_one_owner() {
    let node = || Slots::over(&root_server(), 35 << 7, 7).unwrap();
    let mut first = node();
    let mut parts = Vec::new();
    for n in [48, 48, 16] {
        parts.push(first.split_off(n).unwrap());
    }
    assert_eq!((first.available(), first.remaining()), (16, 16));
    parts.push(first);
    let sizes: Vec<_> = parts.iter().map(Slots::available).collect();
    assert_eq!(sizes, [48, 48, 16, 16]);

    let mut given: Vec<Vec<CSlot>> = Vec::new();
    for p in &mut parts {
        given.push(std::iter::from_fn(|| p.alloc()).collect());
    }
    let mut all: Vec<_> = given.iter().flatten().map(|s| s.address).collect();
    all.sort_unstable();
    let base = 35 << 7;
    assert_eq!(all, (base..base + 128).collect::<Vec<_>>());
    // A part's slots are what the whole CNode's are.
    assert_eq!(Some(given[0][0]), node().slot(80));
    for (i, slots) in given.iter().enumerate() {
        for (j, p) in parts.iter_mut().enumerate() {
            let taken = slots.iter().filter(|s| p.free(s)).count();
            assert_eq!(taken, if i == j { slots.len() } else { 0 }, "{i} in {j}");
        }
    }
    let sizes: Vec<_> = parts.iter().map(Slots::remaining).collect();
    assert_eq!(sizes, [48, 48, 16, 16], "each stepped down to its first");
}

#[test]
fn only_slots_never_given_split_off() {
    let mut slots = Slots::over(&root_server(), 35 << 7, 7).unwrap();
    assert!(slots.split_off(0).is_none());
    assert!(slots.split_off(129).is_none());
    let run = slots.alloc_run(100).unwrap();
    // One that was given back isn't past every one given.
    assert!(slots.free(&run));
    assert!(slots.split_off(29).is_none());
    assert_eq!(slots.available(), 29, "a refusal takes nothing");
    let mut rest = slots.split_off(28).unwrap();
    assert_eq!((slots.available(), slots.remaining()), (1, 0));
    assert_eq!(slots.alloc(), Some(run));
    assert_eq!(slots.alloc(), None);
    assert_eq!(rest.alloc_run(28).unwrap().offset, 100);
    assert!(rest.split_off(1).is_none());
}
