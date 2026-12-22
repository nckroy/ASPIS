// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The sandbox holds: the priorities and shares that keep the executors
//! running fit together by the kernel's own share check, and every address
//! a program uses resolves in the pool by the kernel's own lookup.

use std::collections::BTreeMap;

use aspis_kfuzz::pool::{self, Seed};
use aspis_kfuzz::sandbox::*;
use aspis_kfuzz::table::METHODS;
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::lookup;
use kcap::rights::Rights;
use kcap::slot::{Mem, Slot};
use ksched::share::{Refused, Share, Used};

/// At most one executor and one victim a core, of a test machine's four,
/// beside the supervisor's.
const _: () = assert!(MAX_EXECUTORS == 3 && MAX_VICTIMS == 3);

/// No thread in the pool can reach an executor's priority, nor an executor
/// the supervisor's. The order is strict: a thread that computes yields to
/// its equals only when its budget ends.
#[test]
fn the_priorities_are_in_order() {
    let order = [
        VICTIM_PRIORITY,
        POOL_MCP,
        EXECUTOR_PRIORITY,
        SUPERVISOR_PRIORITY,
    ];
    assert!(order[0] > 0);
    assert!(order[0] <= order[1] && order[1] < order[2] && order[2] < order[3]);
}

/// The executors', the victims' and the arena's shares of a core fit in the
/// root job's, which is one whole core, and fill it. An executor that had
/// it all would leave the others nothing.
#[test]
fn the_shares_fit_a_core() {
    let mut used = Used::EMPTY;
    for budget in [EXECUTOR_BUDGET_US, VICTIMS_BUDGET_US, ARENA_BUDGET_US] {
        used = used.admit(Share::WHOLE, budget, PERIOD_US).unwrap();
    }
    assert_eq!(used.fraction(), (1, 1));
    assert_eq!(
        used.admit(Share::WHOLE, 1, PERIOD_US),
        Err(Refused::PastShare)
    );
    // The victims' own contexts: one a core, so each can have the job's
    // whole share there.
    let victims = Share::new(VICTIMS_BUDGET_US, PERIOD_US);
    assert!(
        Used::EMPTY
            .admit(victims, VICTIMS_BUDGET_US, PERIOD_US)
            .is_ok()
    );
}

/// The pool names no scheduling control of core 0, and no capability that
/// global calls need.
#[test]
fn the_pool_holds_nothing_global() {
    // `Seed::Device` is a device, never device control, which the kind
    // can't tell apart: `programs/fuzz-root/src/world.rs` makes it.
    use aspis_kfuzz::table::kind;
    for s in Seed::ALL {
        assert!(
            ![kind::INTERRUPT_CONTROL, kind::DEVICE_MEMORY, kind::POWER].contains(&s.kind()),
            "{}",
            s.name()
        );
        // The write right would let a program claim or retire the display.
        assert!(
            s.kind() != kind::BOOT_FRAMEBUFFER || s.rights() == kabi::rights::READ,
            "{}",
            s.name()
        );
    }
    let controls = Seed::ALL
        .iter()
        .filter(|s| s.kind() == kind::SCHED_CONTROL)
        .count();
    assert_eq!(controls, MAX_EXECUTORS as usize);
}

/// Every kind a call's operand takes has a seed, or is one only the
/// supervisor or the boot holds.
#[test]
fn the_pool_has_every_kind() {
    use aspis_kfuzz::rows::{Class, class};
    use aspis_kfuzz::table::Type;
    for m in METHODS
        .iter()
        .filter(|m| !matches!(class(m), Class::Global | Class::Unbuilt))
    {
        for (name, ty) in (0..8).filter_map(|i| m.operand(i)) {
            let Type::Slot {
                kind,
                rights,
                optional,
            } = ty
            else {
                continue;
            };
            let found = Seed::ALL
                .iter()
                .any(|s| s.kind() == kind && s.rights() & rights == rights);
            assert!(found || optional, "{}/{}: {name}", m.interface_name, m.name);
        }
    }
}

#[derive(Default)]
struct Slots(BTreeMap<u64, [u64; 4]>);

impl Mem for Slots {
    fn read(&self, s: SlotRef) -> [u64; 4] {
        self.0.get(&s.0).copied().unwrap_or_default()
    }
    fn write(&mut self, s: SlotRef, w: [u64; 4]) {
        self.0.insert(s.0, w);
    }
    fn clear(&mut self, _: u64, _: u64) {
        unreachable!()
    }
    fn corrupt(&self, s: SlotRef) -> ! {
        panic!("{s:?} holds no capability")
    }
    fn read_word(&self, _: u64) -> u64 {
        unreachable!()
    }
    fn write_word(&mut self, _: u64, _: u64) {
        unreachable!()
    }
}

/// Where each CNode is in this test's slot memory.
const ROOT: u64 = 0x10_0000;
const POOL: u64 = 0x20_0000;
const HANDLES: u64 = 0x30_0000;
const FULL: u64 = 0x40_0000;

fn cnode(ptr: u64, radix: u32, guard_size: u32) -> Cap {
    Cap::CNode {
        ptr,
        radix: radix as u8,
        guard_size: guard_size as u8,
        guard: 0,
    }
}

/// An executor's capability space, as the module docs of `pool` say: its
/// root, the pool with something in every slot but 0, and the handles.
fn space() -> (Slots, Cap) {
    let mut mem = Slots::default();
    let mut put = |at: u64, i: u64, cap: Cap| {
        let s = Slot { cap, ..Slot::EMPTY };
        mem.write(SlotRef(at).offset(i), s.encode());
    };
    let pool = cnode(POOL, pool::RADIX, 0);
    put(ROOT, pool::ROOT_POOL, pool);
    let handles = cnode(HANDLES, pool::HANDLES_RADIX, pool::HANDLES_GUARD_SIZE);
    put(ROOT, pool::ROOT_HANDLES, handles);
    put(HANDLES, pool::HANDLE_POOL, pool);
    for i in 1..pool::SLOTS {
        let leaf = Cap::Endpoint {
            ptr: 0x1000_0000 + (i << 6),
            rights: Rights::ALL,
            badge: 0,
            binding: Default::default(),
        };
        put(POOL, i, leaf);
    }
    put(
        POOL,
        Seed::CnodeFull.slot(),
        cnode(FULL, pool::CNODE_RADIX, 0),
    );
    (mem, cnode(ROOT, pool::ROOT_RADIX, pool::ROOT_GUARD_SIZE))
}

/// A pool slot's address names it, the pool CNode's address names the pool,
/// and the same number is the slot's index there.
#[test]
fn every_address_resolves() {
    let (mem, root) = space();
    let depth = pool::RADIX;
    let (at, pool_cap) = lookup::lookup_cap(&mem, root, pool::POOL_CNODE).unwrap();
    assert_eq!(at, SlotRef(HANDLES).offset(pool::HANDLE_POOL));
    for i in 1..pool::SLOTS {
        let s = SlotRef(POOL).offset(i);
        assert_eq!(lookup::lookup_slot(&mem, pool_cap, i, depth), Ok(s));
        if i != Seed::CnodeFull.slot() {
            assert_eq!(lookup::lookup_cap(&mem, root, i).map(|x| x.0), Ok(s));
        }
    }
    assert!(
        lookup::lookup_cap(&mem, root, 0).is_err(),
        "0 names nothing"
    );
}

/// No CNode call reaches the root or the handles CNode, whatever CNode the
/// program's operands name as its root, and whatever the index and depth:
/// so no program can take away its own way in.
#[test]
fn no_cnode_call_reaches_the_root() {
    let (mem, root) = space();
    let mut rng = aspis_kfuzz::rng::Rng::new(10);
    let mut found = 0;
    // Every address that names a CNode: the pool's, and those of CNodes in
    // the pool. A CNode there is walked through, so `i` never names it.
    let names = |a: u64| match lookup::lookup_cap(&mem, root, a) {
        Ok((_, c @ Cap::CNode { .. })) => Some(c),
        _ => None,
    };
    let addresses = (0..4096)
        .chain((0..64).map(|b| 1 << b))
        .chain((0..200_000).map(|_| aspis_kfuzz::rng::interesting(&mut rng)));
    let roots: Vec<_> = addresses.filter_map(names).collect();
    assert!(!roots.is_empty());
    let distinct: std::collections::BTreeSet<_> = roots
        .iter()
        .map(|c| match c {
            Cap::CNode { ptr, .. } => *ptr,
            _ => unreachable!(),
        })
        .collect();
    assert!(!distinct.contains(&ROOT) && !distinct.contains(&HANDLES));
    for at in distinct {
        let (radix, _) = if at == POOL {
            (pool::RADIX, 0)
        } else {
            (pool::CNODE_RADIX, 0)
        };
        let target = cnode(at, radix, 0);
        for depth in 1..=64 {
            for _ in 0..200 {
                let i = aspis_kfuzz::rng::interesting(&mut rng);
                if let Ok(s) = lookup::lookup_slot(&mem, target, i, depth) {
                    found += 1;
                    let inside = |base, n: u64| (base..base + (n << 5)).contains(&s.0);
                    assert!(inside(POOL, pool::SLOTS) || inside(FULL, 1 << pool::CNODE_RADIX));
                }
            }
        }
    }
    assert!(found > 100, "{found}");
}
