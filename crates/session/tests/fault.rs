// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is read of the kernel's own faults (`kmsg`), of every kind.

use aspis_session::fault::{Missing, NoPage, missed, no_page};
use kmsg::{
    Access, CapProblem, DeadlineCause, DebugEvent, Fault, Key, MemoryCause, MemoryNeed, Site,
};

const AT: u64 = 0x7f_1234_5678;

fn octets(f: Fault) -> Vec<u8> {
    let mut out = [0; kmsg::MAX_LEN];
    // Another address than the fault's own.
    let n = kmsg::fault(&Site::new(0x40_0000, 0x9200_0007, 0x55), &f, &mut out);
    out[..n].to_vec()
}

#[test]
fn a_missing_page_is_told_with_its_address() {
    let (address, badge) = (AT, 9);
    let all = [
        (
            Fault::Unmapped {
                address,
                access: Access::Read,
            },
            Missing::Unmapped,
        ),
        (
            Fault::PageUnavailable {
                address,
                badge,
                key: Key::NO_PAGER,
            },
            Missing::Unavailable,
        ),
        (
            Fault::PageDeadline {
                address,
                badge,
                cause: DeadlineCause::TimedOut,
            },
            Missing::Deadline,
        ),
        (
            Fault::Memory {
                address,
                need: MemoryNeed::Frame,
                cause: MemoryCause::AtLimit,
            },
            Missing::Memory,
        ),
    ];
    for (fault, why) in all {
        let message = octets(fault);
        assert_eq!(no_page(&message), Some(NoPage { why, address }));
        // It is somebody else's doing at their addresses alone.
        assert_eq!(missed(&message, |at| at == address), Some(why));
        assert_eq!(missed(&message, |at| at != address), None);
        // Cut short, it says nothing.
        for n in 0..message.len() {
            assert_eq!(no_page(&message[..n]), None, "{n} octets of {fault:?}");
        }
    }
}

#[test]
fn no_other_fault_is_one() {
    let others = [
        Fault::Capability {
            address: AT,
            problem: CapProblem::Empty,
        },
        Fault::UserException { class: 0, iss: 0 },
        Fault::UnknownSyscall { number: 1 },
        Fault::Timeout { badge: 1, used: 2 },
        Fault::ContextWithdrawn { badge: 1 },
        Fault::Debug {
            event: DebugEvent::Breakpoint,
            address: AT,
        },
    ];
    for fault in others {
        assert_eq!(no_page(&octets(fault)), None, "{fault:?}");
        assert_eq!(missed(&octets(fault), |_| true), None, "{fault:?}");
    }
}
