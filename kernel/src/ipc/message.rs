// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Copying a message, a reply or a fault message from one thread to another
//! (ADR 0054, rules 3, 4 and 7; ADR 0049, rule 6; kernel specification,
//! "Endpoint operations and messages", "Capability transfer" and "Fault
//! delivery"; K28).
//!
//! The registers and the info word are `kipc::msg`'s. Words 0 to 3 move from
//! the sender's saved x2 to x5 into the receiver's, zero past the length.
//! Words 4 and up move from the sender's IPC buffer page to the receiver's,
//! a word at a time, through the direct map, only when both threads have a
//! buffer; otherwise the message is cut to its first 32 octets, and the
//! length says so. The kernel never reads a word's meaning (ADR 0054, rule
//! 4).
//!
//! **Reading the buffer.** Each word the kernel interprets, the capability
//! addresses to send and the receive-slot triples, is read once, with a
//! volatile load, into a local array before any check, since other threads
//! of the address space may write the page at the same time. A page is
//! reached only through its pin: the physical address registration checked
//! (K29; [`super::buffer`]), which the copy in thread slot 7 keeps alive. So
//! the kernel never dereferences a user address, and never faults here (ADR
//! 0048, rule 5). Each receipt into a buffer marks its page dirty in its
//! memory object (C15).

use super::object;
use crate::cap::DirectSlots;
use crate::mm::phys::{DirectMem, Window};
use crate::sched::fault::Kind;
use crate::sched::object::{FaultRecord, Tcb};
use kcap::SlotRef;
use kcap::cap::Cap;
use kcap::lookup;
use kcap::transfer::Send;
use kipc::MAX_CAPS;
use kipc::msg::{self, Info, RecvSlot, buffer};
use kipc::store::{Transfer, Value};

/// The IPC buffer page of `t`, by its physical address, if it has one.
fn buffer_of(t: Tcb) -> Option<u64> {
    let pa = object::ipc(t).buf_pa;
    (pa != 0).then_some(pa)
}

/// Reads the word at offset `off` of the buffer page at `pa`, once.
fn read(pa: u64, off: u64) -> u64 {
    debug_assert!(off.is_multiple_of(8) && off < buffer::SIZE);
    let p = DirectMem.va(pa + off) as *const u64;
    // SAFETY: a page of RAM that registration found in the direct map
    // read-write, kept alive by the copy of its capability in the thread's
    // slot 7 (K29). User threads may write it at the same time, so it is
    // read once, volatile, as memory shared with a device is.
    unsafe { core::ptr::read_volatile(p) }
}

/// Writes the word at offset `off` of the buffer page at `pa`.
fn write(pa: u64, off: u64, v: u64) {
    debug_assert!(off.is_multiple_of(8) && off < buffer::SIZE);
    let p = DirectMem.va(pa + off) as *mut u64;
    // SAFETY: as for `read`; registration checked the direct map covers the
    // page read-write.
    unsafe { core::ptr::write_volatile(p, v) }
}

/// Writes the badge words of the buffer page at `pa`: `badges`, the
/// badges of the capabilities a message unwrapped, at their positions, and
/// zero elsewhere. Every message, reply or fault received into a buffer
/// writes all three, so none is left from an earlier message (K28).
fn badges(pa: u64, badges: &[u64; MAX_CAPS]) {
    for (i, b) in badges.iter().enumerate() {
        write(pa, buffer::BADGES + i as u64 * msg::WORD, *b);
    }
}

/// Copies the message, reply or fault `what` from `from` to `to` (module
/// docs).
///
/// A message or a fault writes the receiver's status, ok, in x0 (K28). The
/// receiver may have blocked in receive with x0 still holding its endpoint
/// capability's address, and a call or a fault that ends its wait leaves
/// donation's result empty, so nothing else writes it. A reply's status is
/// donation's, written as the caller's wait ended.
pub fn transfer(from: Tcb, to: Tcb, what: Transfer) {
    // C15: whatever is written into the receiver's buffer marks its page
    // dirty (K29).
    if buffer_of(to).is_some() {
        super::buffer::written(to);
    }
    match what {
        Transfer::Message {
            ep,
            info,
            badge,
            grant,
        } => {
            message(from, to, ep.0, info, badge, grant);
            received(to);
        }
        // A reply unwraps nothing, as seL4's reply passes no endpoint, and
        // carries no badge.
        Transfer::Reply { info, grant } => message(from, to, 0, info, 0, grant),
        Transfer::Fault { badge } => {
            fault_message(from, to, badge);
            received(to);
        }
        // C15: a page request, which the carrier keeps waiting after. C16:
        // a memory request rides the same role, as its carrier's memory
        // wait says (`kvm::memreq::waiting_on`).
        Transfer::PageRequest { badge } => {
            let mut m = [0u8; kmsg::MAX_LEN];
            let len = if kvm::memreq::waiting_on(&crate::vm::KStore, from.0).is_some() {
                let Some(req) = crate::job::memreq::message(from) else {
                    panic!(
                        "thread {:#x} sent a memory request it doesn't carry",
                        from.0
                    );
                };
                kmsg::memory_request(&req, &mut m)
            } else {
                // `kipc` transfers a page request only from its carrier,
                // which always carries one; a receiver must never read the
                // last message's words as a request.
                let Some((req, _)) = crate::vm::pager::message(from) else {
                    panic!("thread {:#x} sent a page request it doesn't carry", from.0);
                };
                kmsg::page_request(&req, &mut m)
            };
            kernel_message(to, &m, len, badge);
            received(to);
        }
    }
}

/// Writes ok in the x0 of `to`, which has just received.
fn received(to: Tcb) {
    to.with(|b| b.ctx.x[msg::regs::STATUS] = msg::Status::Ok.word(false));
}

/// A message or a reply, sent through the endpoint at `ep` (0 for a
/// reply).
fn message(from: Tcb, to: Tcb, ep: u64, info: u64, badge: u64, grant: bool) {
    let (fb, tb) = (buffer_of(from), buffer_of(to));
    let both = fb.zip(tb);
    let info = Info::decode(info).as_sent(both.is_some());
    let words = info.words();
    let regs = from.with(|b| b.ctx.x);
    to.with(|b| {
        for (w, &r) in msg::regs::MSG.iter().enumerate() {
            b.ctx.x[r] = if (w as u64) < words { regs[r] } else { 0 };
        }
    });
    let (count, unwrapped) = match both {
        Some((fb, tb)) => {
            for i in 0..info.buffer_words() {
                let off = buffer::BUFFER_WORDS + i * msg::WORD;
                write(tb, off, read(fb, off));
            }
            caps(from, to, fb, tb, ep, &info, grant)
        }
        // No capabilities move, but a receiver's buffer still gets its
        // badge words.
        None => {
            if let Some(tb) = tb {
                badges(tb, &[0; MAX_CAPS]);
            }
            (0, 0)
        }
    };
    let out = info.received(count, unwrapped);
    to.with(|b| {
        b.ctx.x[msg::regs::INFO] = out.encode();
        b.ctx.x[msg::regs::BADGE] = badge;
    });
}

/// Transfers the capabilities a message carries, both threads having
/// buffers at `fb` and `tb`, and writes the receiver's badges: how many
/// were transferred, and the unwrapped mask (ADR 0049, rule 6; K28).
fn caps(from: Tcb, to: Tcb, fb: u64, tb: u64, ep: u64, info: &Info, grant: bool) -> (u8, u8) {
    let n = msg::cap_count(info, true);
    let mut done = kcap::transfer::Transferred::default();
    if n > 0 && grant {
        // Read once, each, before anything is checked.
        let mut addrs = [0u64; MAX_CAPS];
        for (i, a) in addrs.iter_mut().enumerate().take(n) {
            *a = read(fb, buffer::CAPS + i as u64 * msg::WORD);
        }
        let mut words = [0u64; buffer::RECV_SLOT_WORDS];
        for (i, w) in words.iter_mut().enumerate() {
            *w = read(tb, buffer::RECV_SLOTS + i as u64 * msg::WORD);
        }
        let (named, k) = msg::recv_slots(&words);
        let mut slots = [SlotRef(0); MAX_CAPS];
        let mut m = 0;
        for s in &named[..k] {
            match resolve(to, s) {
                Some(slot) => {
                    slots[m] = slot;
                    m += 1;
                }
                // A slot that doesn't resolve ends the list.
                None => break,
            }
        }
        done = crate::cap::transfer(
            &Send {
                root: from.slot_cap(1),
                addrs: &addrs[..n],
                grant,
                endpoint: ep,
            },
            &slots[..m],
        );
    }
    badges(tb, &done.badges);
    (done.count as u8, done.unwrapped)
}

/// The receive slot `s` names in `to`'s capability space, as seL4's
/// `lookupTargetSlot`: the CNode at its address, then the index at its
/// depth in that CNode.
fn resolve(to: Tcb, s: &RecvSlot) -> Option<SlotRef> {
    let root = to.slot_cap(1);
    let (_, cnode @ Cap::CNode { .. }) = lookup::lookup_cap(&DirectSlots, root, s.cnode).ok()?
    else {
        return None;
    };
    lookup::lookup_slot(&DirectSlots, cnode, s.index, s.depth).ok()
}

/// The fault `f` records, as `aspis.kernel.fault/1` gives it (C15; kernel
/// specification, "Fault delivery"; K49): the PC, the raw syndrome and
/// `FAR_EL1` where the architecture defines it, then what the kind adds.
/// The record keeps the address, or the call's number, or a context's
/// badge, in `addr`, and the time used, or a capability fault's problem,
/// in `extra`.
///
/// A page fault's badge and key are in the thread's page-wait record
/// (C15), which `page` gives (`kvm::pager::details`).
pub fn fault_of(f: &FaultRecord, page: &kvm::pager::Details) -> (kmsg::Site, kmsg::Fault) {
    use kmsg::{CapProblem, DebugEvent, Fault};
    let site = kmsg::Site::new(f.pc, f.esr, f.addr);
    let fault = match Kind::from_record(f.kind) {
        Some(Kind::Capability) => Fault::Capability {
            address: f.addr,
            problem: match f.extra {
                2 => CapProblem::WrongKind,
                3 => CapProblem::MissingRight,
                _ => CapProblem::Empty,
            },
        },
        Some(Kind::Unmapped) => Fault::Unmapped {
            address: f.addr,
            access: kmsg::access_of(f.esr),
        },
        // C15: the pager's key, or the kernel's own, checked nonzero when
        // it was kept (kernel specification K74), so the fallback, the
        // kernel's `no_pager`, is never taken.
        Some(Kind::PageUnavailable) => Fault::PageUnavailable {
            address: f.addr,
            badge: page.badge,
            key: kmsg::Key::from_octets(&page.key).unwrap_or(kmsg::Key::NO_PAGER),
        },
        Some(Kind::PageDeadline) => Fault::PageDeadline {
            address: f.addr,
            badge: page.badge,
            cause: if f.extra == 2 {
                kmsg::DeadlineCause::Canceled
            } else {
                kmsg::DeadlineCause::TimedOut
            },
        },
        // C15: the need and the cause in `extra` (`crate::sched::fault`).
        Some(Kind::Memory) => Fault::Memory {
            address: f.addr,
            need: if f.extra & 0xff == kmsg::MemoryNeed::Frame as u64 {
                kmsg::MemoryNeed::Frame
            } else {
                kmsg::MemoryNeed::KernelMemory
            },
            cause: match (f.extra >> 8) & 0xff {
                1 => kmsg::MemoryCause::AtLimit,
                2 => kmsg::MemoryCause::Refused,
                3 => kmsg::MemoryCause::TimedOut,
                4 => kmsg::MemoryCause::Canceled,
                _ => kmsg::MemoryCause::NoRequest,
            },
        },
        Some(Kind::UnknownSyscall) => Fault::UnknownSyscall { number: f.addr },
        Some(Kind::Timeout) => Fault::Timeout {
            badge: f.addr,
            used: f.extra,
        },
        Some(Kind::Withdrawn) => Fault::ContextWithdrawn { badge: f.addr },
        // The event from the syndrome's class: a `BRK` or a hardware
        // breakpoint, a software step or a watchpoint; the address is the
        // PC, or a watchpoint's fault address (C70; K70).
        Some(Kind::Debug) => Fault::Debug {
            event: match aspis_kdebug::step::event_of(aspis_kdebug::regs::ec::of(f.esr)) {
                Some(aspis_kdebug::step::Event::SingleStep) => DebugEvent::SingleStep,
                Some(aspis_kdebug::step::Event::Watchpoint) => DebugEvent::Watchpoint,
                Some(aspis_kdebug::step::Event::Breakpoint) | None => DebugEvent::Breakpoint,
            },
            address: f.addr,
        },
        Some(Kind::UserException) | None => Fault::UserException {
            class: kmsg::exception_class(f.esr),
            iss: kmsg::iss(f.esr),
        },
    };
    (site, fault)
}

/// The fault message of `from`'s fault record, sent on an endpoint copy
/// with `badge`: a request of `aspis.kernel.fault/1`, encoded by its
/// generated binding through `kmsg` (C15; kernel specification, "Fault
/// delivery"). Its first 32 octets, the call header, travel in x2 to x5 as
/// big-endian words; the rest, the method's request, in the handler's
/// buffer as octets, a word at a time in memory order, or not at all
/// without one, when the length says only the header came. It carries no
/// capabilities, so the buffer's badge words are zero.
///
/// A timeout fault's `used` is read here, at delivery, as seL4 17.0.0's
/// `setMRs_fault` reads it: the counts the thread's context has used since
/// `sched_context/consumed` or the last timeout fault read them, which it
/// resets, as `schedContext_updateConsumed` does for both. A fault withdrawn
/// before delivery reads nothing.
fn fault_message(from: Tcb, to: Tcb, badge: u64) {
    let mut f = from.with(|b| b.s.fault);
    if Kind::from_record(f.kind) == Some(Kind::Timeout) {
        f.extra = from.sc().map_or(0, |c| {
            c.with(|h| {
                let since = h.consumed.saturating_sub(h.consumed_read);
                h.consumed_read = h.consumed;
                since
            })
        });
    }
    let page = kvm::pager::details(&crate::vm::KStore, from.0);
    let (site, fault) = fault_of(&f, &page);
    let mut m = [0u8; kmsg::MAX_LEN];
    let len = kmsg::fault(&site, &fault, &mut m);
    kernel_message(to, &m, len, badge);
}

/// Writes a message the kernel sends, `len` octets of `m`, a request of a
/// `[local]` interface, into `to`'s registers and buffer, with `badge`: a
/// fault message, or a page request (C15).
fn kernel_message(to: Tcb, m: &[u8; kmsg::MAX_LEN], len: usize, badge: u64) {
    let words = kmsg::register_words(m);
    let tb = buffer_of(to);
    if let Some(tb) = tb {
        // The octets past the header, zero past the length.
        let (body, _) = m[kmsg::HEADER..len.next_multiple_of(8)].as_chunks::<8>();
        for (i, &o) in body.iter().enumerate() {
            write(
                tb,
                buffer::BUFFER_WORDS + i as u64 * msg::WORD,
                u64::from_ne_bytes(o),
            );
        }
        badges(tb, &[0; MAX_CAPS]);
    }
    let info = Info {
        label: 0,
        len: len as u16,
        caps: 0,
        unwrapped: 0,
        advance: false,
    }
    .as_sent(tb.is_some());
    to.with(|b| {
        for (w, &r) in msg::regs::MSG.iter().enumerate() {
            b.ctx.x[r] = words[w];
        }
        b.ctx.x[msg::regs::INFO] = info.encode();
        b.ctx.x[msg::regs::BADGE] = badge;
    });
}

/// What a thread gets besides its status when an eventcount wait, a
/// wait-set wait or a bound eventcount's advance ends its wait (K28): the
/// count or the mask in x1; for an advance, the advance info word in x1,
/// no words, and the count in x6. None writes the buffer, whose badge words
/// keep the last message's (K28).
pub fn woke(t: Tcb, v: Value) {
    t.with(|b| match v {
        Value::Count(c) | Value::Mask(c) => b.ctx.x[msg::regs::INFO] = c,
        Value::Advance(c) => {
            b.ctx.x[msg::regs::INFO] = Info::advance().encode();
            for &r in &msg::regs::MSG {
                b.ctx.x[r] = 0;
            }
            b.ctx.x[msg::regs::BADGE] = c;
        }
    });
}
