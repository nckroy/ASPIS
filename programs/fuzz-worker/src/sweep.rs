// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The check that the sandbox holds (`aspis_kfuzz::pool`): an executor
//! makes every CNode call, aimed at every address that can name something,
//! and can use its pool afterwards all the same. `tests/sandbox.rs` in
//! `aspis-kfuzz` proves the layout with the kernel's own lookup; this shows
//! the supervisor built that layout, and the kernel keeps to it.

use aspis_kfuzz::pool::{POOL_CNODE, RADIX, SLOTS, Seed, made};
use aspis_rt::interfaces::{cnode::v1 as cnode, endpoint::v1 as endpoint};
use aspis_rt::kernel::{CNode, Endpoint};
use cnode::plain::{CnodeLayout, SlotName};
use cnode::types::{CopyMode, Kind, Rights};
use idl_rt::kernel::Slot;

/// The one slot the sweep spares, so that something is left to use.
const KEPT: u64 = Seed::Endpoint.slot();

/// Makes every CNode call that takes something away from slot `index` of
/// the CNode at `target`, then those that put something there.
fn every_call(target: u64, index: u64, depth: u8) {
    let t = CNode::from(Slot(target));
    let name = |cnode, index, depth| SlotName {
        cnode,
        index,
        depth,
    };
    let here = name(target, index, depth);
    let spare = made(0, 0);
    let pool = CNode::from(Slot(POOL_CNODE));
    let deep = RADIX as u8;
    // Whatever each call returns, the check is of what is left at the end.
    let _ = cnode::Calls::identify(&t, index, depth);
    // Into it, from the kept slot.
    let kept = name(POOL_CNODE, KEPT, deep);
    let _ = cnode::Calls::copy(&t, index, depth, kept, Rights::READ);
    let _ = cnode::Calls::mint(&t, index, depth, kept, Rights::READ, 1);
    if index % SLOTS != KEPT {
        // Away from it, then back.
        let _ = cnode::Calls::r#move(&pool, spare, deep, here);
        let _ = cnode::Calls::mutate(&t, index, depth, name(POOL_CNODE, spare, deep), 0);
        let _ = cnode::Calls::revoke(&t, index, depth);
        let _ = cnode::Calls::delete(&t, index, depth);
    }
}

/// The sweep (module docs). It returns if the pool still works, and
/// panics if it doesn't.
pub fn run() {
    let deep = RADIX as u8;
    // Every address the executor's space resolves, and 2 to the n above
    // them, as the target: those that name no CNode are refused.
    for target in (0..4 * SLOTS).chain((12..64).map(|b| 1 << b)) {
        if target != POOL_CNODE {
            every_call(target, 0, 1);
            every_call(target, target, 64);
        }
    }
    // Each slot of the pool, then slots by every depth there is.
    for index in 0..SLOTS {
        every_call(POOL_CNODE, index, deep);
    }
    for depth in 0..=65 {
        for index in [0, 1, 2, POOL_CNODE, u64::MAX]
            .into_iter()
            .chain((0..64).map(|b| 1 << b))
        {
            every_call(POOL_CNODE, index, depth);
        }
    }
    // The call made of others, over the whole space.
    let layout = CnodeLayout {
        address: 0,
        depth: 0,
        radix: deep,
        guard_size: 0,
        guard: 0,
    };
    let pool = CNode::from(Slot(POOL_CNODE));
    for dest in [0, 1, POOL_CNODE] {
        let _ = cnode::Calls::copy_table(
            &pool,
            Slot(dest),
            Slot(Seed::Untyped.slot()),
            SlotName {
                cnode: POOL_CNODE,
                index: made(0, 1),
                depth: deep,
            },
            &[layout],
            CopyMode::SKIP,
            u32::MAX,
        );
    }

    // The pool is still there, and what is in it still works.
    let to = made(1, 0);
    let _ = cnode::Calls::delete(&pool, to, deep);
    let kept = SlotName {
        cnode: POOL_CNODE,
        index: KEPT,
        depth: deep,
    };
    if let Err(e) = cnode::Calls::copy(&pool, to, deep, kept, Rights::WRITE) {
        panic!("the pool takes no copy after the sweep: {e:?}");
    }
    match cnode::Calls::identify(&pool, to, deep) {
        Ok(r) if r.kind == Kind::ENDPOINT && r.rights == Rights::WRITE => {}
        other => panic!("the copy after the sweep is {other:?}"),
    }
    let e = Endpoint::from(Slot(to));
    if let Err(e) = endpoint::Calls::nb_send(&e, &endpoint::plain::Message::default()) {
        panic!("the copy can't send after the sweep: {e:?}");
    }
}
