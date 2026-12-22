// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Kinds (K75): public and private invert each other on every kind retype
//! makes; every other public value has no private kind; every kcap tag has
//! the public kind of its interface.

use kabi::{iface, kind as k};
use kcap::cap::Kind;
use kinterface::kind::{NONE, private, public};

#[test]
fn retypable_kinds_invert() {
    let retypable = [
        iface::UNTYPED,
        iface::CNODE,
        iface::ADDRESS_SPACE,
        iface::ENDPOINT,
        iface::THREAD,
        iface::SCHED_CONTEXT,
        iface::REPLY,
        iface::EVENTCOUNT,
        iface::WAIT_SET,
    ];
    for p in retypable {
        let code = private(p).unwrap_or_else(|| panic!("{p:#06x} has no private kind"));
        assert_eq!(public(u64::from(code)), p);
    }
    for p in 0..=u16::MAX {
        if !retypable.contains(&p) {
            assert_eq!(private(p), None, "{p:#06x}");
        }
    }
}

#[test]
fn every_tag_has_its_interfaces_kind() {
    let want = [
        (Kind::Null, NONE),
        (Kind::Untyped, iface::UNTYPED),
        (Kind::CNode, iface::CNODE),
        // No interface.
        (Kind::Frame, NONE),
        (Kind::AddressSpace, iface::ADDRESS_SPACE),
        (Kind::Endpoint, iface::ENDPOINT),
        (Kind::Thread, iface::THREAD),
        (Kind::SchedContext, iface::SCHED_CONTEXT),
        (Kind::SchedControl, iface::SCHED_CONTROL),
        (Kind::Reply, iface::REPLY),
        (Kind::Eventcount, iface::EVENTCOUNT),
        (Kind::WaitSet, iface::WAIT_SET),
        (Kind::MemoryObject, iface::MEMORY),
        (Kind::Pager, iface::PAGER_OBJECT),
        (Kind::DeviceMemory, iface::DEVICE_MEMORY),
        (Kind::Job, iface::JOB),
        (Kind::JobMemory, iface::JOB_MEMORY),
        (Kind::LogRing, iface::LOG_RING),
        (Kind::BootFramebuffer, iface::BOOT_FRAMEBUFFER),
        (Kind::IrqControl, iface::INTERRUPT_CONTROL),
        (Kind::IrqHandler, iface::INTERRUPT_HANDLER),
        (Kind::ItsDevice, iface::ITS_DEVICE),
        (Kind::DeviceControl, iface::DEVICE),
        (Kind::Device, iface::DEVICE),
        (Kind::Power, iface::POWER),
    ];
    for (kind, p) in want {
        assert_eq!(public(u64::from(kind.code())), p, "{kind:?}");
    }
    // The zombie's tag, the ITS table's, the SMMU table's, the unused ones
    // and anything past a byte are no kind.
    for code in [6, 22, 26, 28, 31, 255, 256, u64::MAX] {
        assert_eq!(public(code), NONE, "{code}");
    }
    // Every private code kabi lists has a public kind, but for null and
    // the frame.
    for code in k::ALL {
        let none = code == k::NULL || code == k::FRAME;
        assert_eq!(public(u64::from(code)) == NONE, none, "{code}");
    }
}
