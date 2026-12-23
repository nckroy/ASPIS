// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a system call must have done, checked as it ends (test builds
//! only; C71; kernel specification, "Invariants the prototype checks").
//!
//! The audit ([`super::audit`]) checks that the kernel's records agree with
//! each other. It can't see that a call did something else than it was
//! asked, if what it left is consistent: a copy that keeps a right it was
//! asked to drop, or a call let through without its right. So the dispatch
//! ([`crate::syscall::run`]) notes three things before a call ([`Before::of`])
//! and checks them after it, still under the same hold of the kernel lock
//! ([`Before::after`]):
//!
//! - **A copy is what was asked for.** After `cnode/copy` or `cnode/mint`
//!   returned ok, the destination names the source's object, with the
//!   source's rights masked by x6 and no others, and the badge, or the
//!   guard, that x7 asked for, or the source's own without one.
//! - **The target allowed the call.** A call that returned ok, that began
//!   to wait, or that a preemption point stopped past its checks, had a
//!   target, at dispatch, of a kind one of its methods serves, with the
//!   rights that method's interface declares (`kabi::NEEDS`). The calls
//!   with no target, such as `thread/yield`, are the exception: x0 is no
//!   address of a capability there. Two kinds share `aspis.kernel.device`
//!   (C20a), so its calls are held to the kind each takes as well.
//! - **An advance adds one.** After `eventcount/advance` returned ok, the
//!   count is one more than before (ADR 0053), for the next holder of the
//!   lock can't have run yet.
//!
//! Each check reads what the call was given at dispatch, from before. A call
//! that destroyed its own thread left no status to read, but it went ahead,
//! so its target is checked; what else it did isn't.
//!
//! Only the dispatch calls [`Before::after`], which counts what it checked,
//! so the runner's last step can tell that it still does
//! ([`super::audit::report`]). The tests here call [`Before::check`].

use crate::ipc::eventcount;
use crate::sched::object::{Tcb, Wait, flag};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use kabi::call::{
    ADDRESS_SPACE_WORD_WAIT, ADDRESS_SPACE_WORD_WAKE, CNODE_COPY, CNODE_MINT, DEVICE_INFO,
    DEVICE_MAKE_DEVICE, DEVICE_NARROW, DEVICE_SETUP, EVENTCOUNT_ADVANCE, THREAD_YIELD,
};
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::rights::Rights;
use kinterface::status::DELIVERED;
use kipc::Ec;

/// How many of the dispatch's calls had each thing checked: the target, a
/// copy, an advance.
static CHECKED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// [`CHECKED`], for the runner's last step.
pub fn checked() -> [u64; 3] {
    core::array::from_fn(|i| CHECKED[i].load(Relaxed))
}

/// A call as it was dispatched: what [`Before::after`] needs of it.
pub struct Before {
    number: u16,
    x: [u64; 8],
    pc: u64,
    target: Cap,
    /// For a copy: its destination and source slots, and what the source
    /// held.
    copy: Option<(SlotRef, SlotRef, Cap)>,
    /// For an advance: the eventcount and its count.
    count: Option<(Ec, u64)>,
}

impl Before {
    /// Notes what call `number` of `t` starts from, with `x` its registers.
    pub fn of(t: Tcb, number: u16, x: &[u64; 8]) -> Before {
        let target = crate::ipc::syscall::lookup(t, x[0]).map_or(Cap::Null, |(_, c)| c);
        let slot = |i: usize| crate::syscall::cnode::slot(t, x[i], x[i + 1], x[i + 2]);
        let copy = match number {
            CNODE_COPY | CNODE_MINT => match (slot(0), slot(3)) {
                (Ok(dst), Ok(src)) => Some((dst, src, crate::cap::cap(src))),
                _ => None,
            },
            _ => None,
        };
        let count = match (number, target) {
            (EVENTCOUNT_ADVANCE, Cap::Eventcount { ptr, .. }) => {
                Some((Ec(ptr), eventcount::count(Ec(ptr))))
            }
            _ => None,
        };
        Before {
            number,
            x: *x,
            pc: t.with(|b| b.ctx.pc),
            target,
            copy,
            count,
        }
    }

    /// Checks the call after it, and counts what was checked (module docs).
    pub fn after(&self, t: Tcb) {
        // The state a planted bug would leave goes in first, for the checks
        // to find (`super::plant`).
        let _ = super::plant::after(t, self.number, self.ended_ok(t), &self.x, self.copy);
        for (n, made) in CHECKED.iter().zip(self.check(t)) {
            n.fetch_add(u64::from(made), Relaxed);
        }
    }

    /// Whether the call returned ok: its thread lives, doesn't wait and
    /// isn't to make it again.
    fn ended_ok(&self, t: Tcb) -> bool {
        if t.has(flag::DEAD) {
            return false;
        }
        let (x0, pc) = t.with(|b| (b.ctx.x[0], b.ctx.pc));
        t.wait() == Wait::None && pc == self.pc && x0 & !DELIVERED == kipc::msg::Status::Ok as u64
    }

    /// Checks the call after it, and says whether it checked the target, a
    /// copy and an advance.
    fn check(&self, t: Tcb) -> [bool; 3] {
        if t.has(flag::DEAD) {
            // Nothing but the call itself can have destroyed its thread
            // since the dispatch, so it passed its checks.
            return [self.allowed(), false, false];
        }
        // What the call came to.
        let (x0, pc) = t.with(|b| (b.ctx.x[0], b.ctx.pc));
        let waits = t.wait() != Wait::None;
        let again = pc != self.pc;
        let ok = !waits && !again && x0 & !DELIVERED == kipc::msg::Status::Ok as u64;
        if !(ok || waits || again) {
            return [false; 3];
        }
        let target = self.allowed();
        if !ok {
            return [target, false, false];
        }
        let mut copied = false;
        if let (CNODE_COPY | CNODE_MINT, Some((dst, src, from))) = (self.number, self.copy) {
            self.copied(crate::cap::cap(dst), &from, dst, src);
            copied = true;
        }
        if let Some((e, before)) = self.count {
            let now = eventcount::count(e);
            if now != before.wrapping_add(1) {
                panic!(
                    "postcondition: eventcount/advance: {:#x} went from {before} to {now}",
                    e.0
                );
            }
        }
        [target, copied, self.count.is_some()]
    }

    /// The target was of a kind the call serves, with the rights it needs.
    /// Returns whether the call has a target.
    fn allowed(&self) -> bool {
        if matches!(
            self.number,
            THREAD_YIELD | ADDRESS_SPACE_WORD_WAIT | ADDRESS_SPACE_WORD_WAKE
        ) {
            return false;
        }
        let interface = kinterface::kind::public(u64::from(self.target.kind().code()));
        let call = kabi::Impl::Call(self.number);
        // Two methods of one interface may be one call; either allows it.
        let mut serves = false;
        let allowed = kabi::METHODS
            .iter()
            .filter(|m| m.implementation == call && m.interface == interface)
            .filter(|_| match self.number {
                DEVICE_SETUP | DEVICE_MAKE_DEVICE | DEVICE_NARROW => {
                    matches!(self.target, Cap::DeviceControl { .. })
                }
                DEVICE_INFO => true,
                _ => !matches!(self.target, Cap::DeviceControl { .. }),
            })
            .any(|m| {
                serves = true;
                let needs = Rights::from_bits(kabi::needs(interface, m.name));
                self.target.rights().contains(needs)
            });
        if !allowed {
            let why = if serves {
                "without a right it needs"
            } else {
                "which no method of it serves"
            };
            panic!(
                "postcondition: target: call {:#06x} went ahead on {:x?}, {why}",
                self.number, self.target
            );
        }
        true
    }

    /// The copy `to` in `dst` is what the call asked for of `from`, which
    /// `src` held.
    fn copied(&self, to: Cap, from: &Cap, dst: SlotRef, src: SlotRef) {
        let fail = |what: &str| -> ! {
            panic!(
                "postcondition: cnode/copy: slot {:#x}'s {to:x?} isn't slot {:#x}'s {from:x?} \
                 with rights {:#x} and data {:#x}: its {what}",
                dst.0, src.0, self.x[6], self.x[7]
            )
        };
        if to.kind() != from.kind() || !to.same_object(from) || to.is_binding() {
            fail("object");
        }
        if to.rights() != from.rights().mask(Rights::from_bits(self.x[6] as u8)) {
            fail("rights");
        }
        // Only a mint reads x7.
        let data = (self.number == CNODE_MINT).then_some(self.x[7]);
        match (to, *from) {
            (Cap::Endpoint { badge, .. }, Cap::Endpoint { badge: was, .. })
            | (Cap::LogRing { badge, .. }, Cap::LogRing { badge: was, .. }) => {
                if badge != data.filter(|&d| d != 0).unwrap_or(was) {
                    fail("badge");
                }
            }
            (
                Cap::CNode {
                    guard_size, guard, ..
                },
                Cap::CNode {
                    guard_size: size,
                    guard: value,
                    ..
                },
            ) => {
                // A guard as `cnode/mint` takes it: its size in bits 0 to
                // 5, and its value from bit 6.
                let want = data.map_or((size, value), |d| ((d & 0x3f) as u8, d >> 6));
                if (guard_size, guard) != want {
                    fail("guard");
                }
            }
            _ => {}
        }
    }
}

mod tests {
    use super::*;
    use crate::cap;
    use crate::cap::testkit::Scratch;
    use crate::ipc::testkit::{copy_with, ec_obj, endpoint_obj, idle_thread, scratch};
    use crate::mm::BootCell;
    use crate::testing::catch;
    use kabi::call::{CNODE_DELETE, DEVICE_FAULTS, EVENTCOUNT_READ};
    use kcap::slot;
    use kmem::untyped::ObjectType;

    /// The call [`finds`] checks.
    static CALL: BootCell<Option<(Tcb, Before)>> = BootCell::new(None);

    fn check() {
        // SAFETY: a test body is the cell's only user, and [`finds`] wrote
        // it on this core just before.
        if let Some((t, b)) = unsafe { CALL.get() } {
            b.check(*t);
        }
    }

    /// Call `number` of `t` with `x`, which `does` does in the kernel's
    /// place, and which then says ok.
    fn made(t: Tcb, number: u16, x: [u64; 8], does: impl FnOnce()) {
        let b = Before::of(t, number, &x);
        does();
        t.with(|b| b.ctx.x[0] = kipc::msg::Status::Ok.word(false));
        // SAFETY: as for [`check`].
        unsafe { *CALL.get_mut() = Some((t, b)) };
    }

    /// Expects the last call's check to fail, saying `what`.
    fn finds(what: &str) {
        let m = catch::panics(check);
        let m = m.as_str();
        assert!(
            m.starts_with("postcondition: ") && m.contains(what),
            "\"{m}\" doesn't say {what}"
        );
    }

    /// Puts `c` in `s`, in its place in the tree.
    fn put(s: SlotRef, c: Cap) {
        slot::set_cap(&mut cap::DirectSlots, s, c);
    }

    // A copy that kept a right it was asked to drop passes the audit, since
    // its source has the right too; the postcondition finds it. So does it
    // a badge, an object and a guard that aren't what was asked for.
    crate::kernel_test!(a_copy_that_isnt_what_was_asked_is_found, {
        let mut sc = scratch(18);
        let (_, t) = idle_thread(&mut sc, 10);
        let (e, _) = endpoint_obj(&mut sc);
        let (other, _) = endpoint_obj(&mut sc);
        let own = sc.cnode();
        let cn = copy_with(&mut sc, own, Rights::ALL);
        let c = sc.addr_of(cn);
        let call = |sc: &Scratch, dst, src, rights: Rights, data| {
            let (d, s) = (sc.index_of(dst), sc.index_of(src));
            [c, d, 7, c, s, 7, u64::from(rights.bits()), data]
        };
        let d = sc.take();
        let x = call(&sc, d, e, Rights::READ, 0);
        made(t, CNODE_COPY, x, || {
            cap::mint(e, d, Rights::READ, kcap::ops::MintData::None).unwrap();
        });
        check();
        let right = cap::cap(d);
        put(d, cap::cap(e));
        crate::testing::audit::audit();
        finds("its rights");
        put(d, cap::cap(other));
        finds("its object");
        put(d, right);
        check();

        let m = sc.take();
        let x = call(&sc, m, e, Rights::ALL, 0xb1);
        made(t, CNODE_MINT, x, || {
            cap::mint(e, m, Rights::ALL, kcap::ops::MintData::Badge(0xb1)).unwrap();
        });
        check();
        let right = cap::cap(m);
        put(m, cap::cap(e));
        finds("its badge");
        put(m, right);

        let g = sc.take();
        let node = sc.make(ObjectType::CNode(3));
        let x = call(&sc, g, node, Rights::ALL, 5 << 6 | 4);
        made(t, CNODE_MINT, x, || cap::copy(node, g).unwrap());
        finds("its guard");
        sc.finish();
    });

    // A call that went ahead without its right, or on a kind it doesn't
    // serve, and an advance that didn't add one.
    crate::kernel_test!(a_call_let_through_wrongly_is_found, {
        let mut sc = scratch(18);
        let (_, t) = idle_thread(&mut sc, 10);
        let (e, _) = endpoint_obj(&mut sc);
        let (es, ec) = ec_obj(&mut sc);
        let ro = copy_with(&mut sc, es, Rights::READ);
        let control = sc.take();
        cap::copy(cap::boot::root_slot(cap::boot::DEVICE_CONTROL), control).unwrap();
        let on = |s: SlotRef| [sc.addr_of(s), 0, 0, 0, 0, 0, 0, 0];
        let one = || eventcount::set_count(ec, eventcount::count(ec) + 1);
        made(t, EVENTCOUNT_READ, on(ro), || {});
        check();
        made(t, EVENTCOUNT_ADVANCE, on(es), one);
        check();
        made(t, EVENTCOUNT_ADVANCE, on(ro), one);
        finds("without a right it needs");
        made(t, EVENTCOUNT_READ, on(e), || {});
        finds("which no method of it serves");
        made(
            t,
            EVENTCOUNT_READ,
            [0xc71 << 48, 0, 0, 0, 0, 0, 0, 0],
            || {},
        );
        finds("which no method of it serves");
        made(t, EVENTCOUNT_ADVANCE, on(es), || {});
        finds("eventcount/advance");
        made(t, EVENTCOUNT_ADVANCE, on(es), || {
            one();
            one();
        });
        finds("eventcount/advance");
        // Device control and a device share an interface (C20a), not calls.
        for n in [DEVICE_NARROW, DEVICE_INFO] {
            made(t, n, on(control), || {});
            check();
        }
        made(t, DEVICE_FAULTS, on(control), || {});
        finds("which no method of it serves");
        // So is one that destroyed its own thread, whatever is in x0.
        made(t, CNODE_DELETE, on(e), || t.set(flag::DEAD, true));
        t.with(|b| b.ctx.x[0] = kipc::msg::Status::MissingRight.word(false));
        finds("which no method of it serves");
        t.set(flag::DEAD, false);
        // A refusal says nothing about what the call did.
        made(t, EVENTCOUNT_READ, on(e), || {});
        t.with(|b| b.ctx.x[0] = kipc::msg::Status::MissingRight.word(false));
        check();
        sc.finish();
    });
}
