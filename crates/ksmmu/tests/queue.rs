// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The queues' positions and wrap bits, and the wait for a `CMD_SYNC` (Arm
//! IHI 0070 H.a, 3.5.1, 6.3.26 to 6.3.29, 6.3.130, 6.3.131 and 7.1).

use aspis_ksmmu::queue::{
    COMMANDS, CommandError, EVENTS, Failure, Queue, WaitStep, events_read, overflowed, wait_step,
};
use aspis_ksmmu::regs::{GERROR_CMDQ, GERROR_EVENTQ_ABORT, GERROR_SERVICE_FAILURE};

#[test]
fn each_queue_is_a_page() {
    assert_eq!((COMMANDS.entries(), COMMANDS.bytes()), (256, 4096));
    assert_eq!((EVENTS.entries(), EVENTS.bytes()), (128, 4096));
    // The hint in bit 62, the address, and LOG2SIZE in 4:0.
    assert_eq!(COMMANDS.base(0x4040_0000), Some(0x4000_0000_4040_0008));
    assert_eq!(EVENTS.base(0x4040_1000), Some(0x4000_0000_4040_1007));
    assert_eq!(COMMANDS.base(0x4040_0800), None);
    assert_eq!(EVENTS.base(1 << 48), None);
}

/// Runs a producer and a consumer past the wrap bit twice, with every fill
/// from empty to full, against plain counters.
fn model(q: Queue, entry: u64) {
    let n = q.entries();
    for start in 0..4 * n {
        for fill in 0..=n {
            let consumer = q.advance(0, start);
            let producer = q.advance(consumer, fill);
            assert_eq!(q.used(producer, consumer), Some(fill));
            assert_eq!(q.free(producer, consumer), Some(n - fill));
            // Empty is equal positions; full, equal indexes only.
            assert_eq!(producer == consumer, fill == 0);
            assert_eq!(producer ^ consumer == n, fill == n);
            assert_eq!(q.offset(producer), ((start + fill) % n) as u64 * entry);
        }
    }
}

#[test]
fn positions_wrap() {
    model(COMMANDS, 16);
    model(EVENTS, 32);
    // By hand: the last command's index is 255; the next wraps to 0 with
    // the wrap bit, 256, set, and once more round clears it.
    assert_eq!(COMMANDS.advance(255, 1), 256);
    assert_eq!(COMMANDS.offset(256), 0);
    assert_eq!(COMMANDS.advance(511, 1), 0);
    assert_eq!(COMMANDS.offset(511), 255 * 16);
}

#[test]
fn positions_no_queue_reaches_are_refused() {
    for q in [COMMANDS, EVENTS] {
        let n = q.entries();
        for behind in 1..n {
            assert_eq!(q.used(0, behind), None);
            assert_eq!(q.free(0, behind), None);
        }
    }
}

#[test]
fn bits_above_a_position_are_ignored() {
    assert_eq!(COMMANDS.position(0xffff_fe05), 5);
    assert_eq!(EVENTS.position(0x8000_0105), 5);
    assert_eq!(EVENTS.used(0x8000_0007, 0x0000_0005), Some(2));
    assert_eq!(EVENTS.advance(0x8000_00ff, 1), 0);
}

#[test]
fn a_wait_ends_when_the_target_is_reached() {
    for target in 0..512 {
        for behind in 0..512 {
            let cons = COMMANDS.advance(target, 512 - behind);
            let want = match behind {
                0 => WaitStep::Done,
                1..=256 => WaitStep::Again,
                _ => WaitStep::Failed(Failure::Position),
            };
            assert_eq!(wait_step(cons, target, 0, 0), want, "{target} {behind}");
        }
    }
    // The error code is unknown while no error is active, and means
    // nothing.
    assert_eq!(wait_step(0x7f00_0005, 5, 0, 0), WaitStep::Done);
}

#[test]
fn a_stopped_queue_fails_the_wait() {
    let failed = |e| WaitStep::Failed(Failure::Command(e));
    for (code, e) in [
        (0, CommandError::Other(0)),
        (1, CommandError::Illegal),
        (2, CommandError::Abort),
        (3, CommandError::DeviceInvalidation),
        (0x7f, CommandError::Other(0x7f)),
    ] {
        // Bit 31 is reserved, and not part of the code.
        for reserved in [0, 1 << 31] {
            let cons = reserved | code << 24 | 4;
            // Active is a difference, whichever register's bit is set.
            assert_eq!(wait_step(cons, 6, GERROR_CMDQ, 0), failed(e));
            assert_eq!(wait_step(cons, 6, 0, GERROR_CMDQ), failed(e));
            // It decides over the position.
            assert_eq!(wait_step(cons, 4, GERROR_CMDQ, 0), failed(e));
        }
    }
    // An acknowledged one doesn't.
    assert_eq!(wait_step(4, 6, GERROR_CMDQ, GERROR_CMDQ), WaitStep::Again);
}

#[test]
fn other_global_errors() {
    let service = WaitStep::Failed(Failure::ServiceFailure);
    assert_eq!(wait_step(4, 6, GERROR_SERVICE_FAILURE, 0), service);
    assert_eq!(wait_step(6, 6, GERROR_SERVICE_FAILURE, 0), service);
    // A lost event doesn't stop commands.
    assert_eq!(wait_step(4, 6, GERROR_EVENTQ_ABORT, 0), WaitStep::Again);
    assert_eq!(wait_step(6, 6, GERROR_EVENTQ_ABORT, 0), WaitStep::Done);
}

#[test]
fn an_overflow_is_acknowledged_with_the_position() {
    // OVFLG toggles at a loss, so either value may be the news.
    assert!(!overflowed(0x0000_0010, 0x0000_0005));
    assert!(overflowed(0x8000_0010, 0x0000_0005));
    assert!(overflowed(0x0000_0010, 0x8000_0005));
    assert!(!overflowed(0x8000_0010, 0x8000_0005));
    for prod in [0x0000_0010, 0x8000_0010] {
        let cons = events_read(0x10, prod);
        assert!(!overflowed(prod, cons));
        assert_eq!(EVENTS.used(prod, cons), Some(0));
    }
    assert_eq!(events_read(0x0000_0010, 0x8000_0010), 0x8000_0010);
}
