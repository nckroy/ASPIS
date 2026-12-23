// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Request IDs, the deadlines a call gets, and when the runtime sends a
//! call again by itself (ADR 0071, rules 1, 5 and 6).

use aspis_call::{
    header::RequestId,
    ids::{
        CANCELED, DEADLINE_PASSED, IdSource, LastSend, MAX_AUTO_RETRIES, Retry, auto_retry,
        close_deadline, close_share, kernel_deadline, resolve,
    },
    limits::Timing,
    protocol::ProtocolMethod,
};
use idl_rt::{
    channel::Deadline,
    error::{Disposition, ErrorKey, Outcome, RpcError},
    rpc::v1::errors::detail,
    view::Unknown,
};

const T: Timing = Timing::at(1_000);

fn id(prefix: u8, counter: u64) -> Option<RequestId> {
    let mut id = [prefix; 16];
    id[8..].copy_from_slice(&counter.to_be_bytes());
    Some(RequestId(id))
}

#[test]
fn ids_count_from_one_with_the_current_prefix() {
    let mut ids = IdSource::new();
    assert_eq!(ids.next([7; 8]), id(7, 1));
    assert_eq!(ids.next([7; 8]), id(7, 2));
    // The process got a name, and with it a new prefix. The counter goes on.
    assert_eq!(ids.next([9; 8]), id(9, 3));
    // Even a prefix of zeros never makes the kernel's ID.
    assert_ne!(IdSource::default().next([0; 8]), Some(RequestId::KERNEL));
}

#[test]
fn the_counter_never_wraps() {
    let mut ids = IdSource::at(u64::MAX - 1);
    assert_eq!(ids.next([7; 8]), id(7, u64::MAX - 1));
    assert_eq!(ids.next([7; 8]), None);
    assert_eq!(ids.next([7; 8]), None);
}

#[test]
fn deadlines_inherit_clamp_and_detach() {
    use Deadline::*;
    for (option, served, want) in [
        (Inherit, None, None),
        (Inherit, Some(50), Some(50)),
        (At(40), None, Some(40)),
        (At(40), Some(50), Some(40)),
        (At(60), Some(50), Some(50)),
        (Detached(None), Some(50), None),
        (Detached(Some(60)), Some(50), Some(60)),
        (Detached(Some(60)), None, Some(60)),
    ] {
        assert_eq!(resolve(option, served), want, "{option:?} in {served:?}");
    }
}

#[test]
fn a_close_is_detached_with_one_second() {
    // It takes no served deadline, so it can't inherit one.
    assert_eq!(close_deadline(5_000, &T), 6_000);
    assert_eq!(close_deadline(u64::MAX - 1, &T), u64::MAX);
    // What is left, in equal parts, and what one doesn't use is the others'.
    for (now, closes, end) in [
        (5_000, 4, Some(5_250)),
        (5_250, 3, Some(5_500)),
        (5_250, 1, Some(6_000)),
        (5_999, 1, Some(6_000)),
        // Too little to share, none at all, and nothing to close.
        (5_998, 3, None),
        (6_000, 1, None),
        (6_001, 1, None),
        (5_000, 0, None),
    ] {
        assert_eq!(close_share(now, 6_000, closes), end, "{now}, {closes}");
    }
    assert_eq!(close_share(0, u64::MAX, 1), Some(u64::MAX));
}

#[test]
fn a_retry_without_deadline_gets_the_kernel_window() {
    let first = 2_000;
    assert_eq!(kernel_deadline(None, first, false, &T), None);
    // Counted from the first send, however late the retry is.
    assert_eq!(kernel_deadline(None, first, true, &T), Some(57_000));
    // Before the server forgets an answer it gave at once.
    assert!(first + T.window > 57_000);
    // A call's own deadline is the kernel's too, each time.
    assert_eq!(kernel_deadline(Some(9), first, false, &T), Some(9));
    assert_eq!(kernel_deadline(Some(9), first, true, &T), Some(9));
}

const LIMIT: u64 = 1_000;

fn after(outcome: Outcome, e: &RpcError<'_>, retry_after: Option<u64>) -> LastSend {
    LastSend::Error {
        outcome,
        disposition: e.disposition(),
        key: e.key(),
        retry_after,
    }
}

fn overloaded() -> RpcError<'static> {
    RpcError::Overloaded(detail::Overloaded {
        unknown_: Unknown::default(),
    })
}

fn unreachable() -> RpcError<'static> {
    RpcError::Unreachable(detail::Unreachable {
        cause: idl_rt::rpc::v1::types::UnreachableCause::NO_ROUTE,
        unknown_: Unknown::default(),
    })
}

#[test]
fn automatic_retries_only_in_three_cases() {
    let retry = |last: &LastSend| auto_retry(1, 0, last, 10, LIMIT);
    let later = after(Outcome::Refused, &overloaded(), Some(90));
    assert_eq!(retry(&later), Retry::At(100));
    assert_eq!(
        retry(&after(Outcome::Refused, &overloaded(), None)),
        Retry::Now
    );
    assert_eq!(
        retry(&after(Outcome::Unreachable, &unreachable(), None)),
        Retry::Now
    );
    assert_eq!(retry(&LastSend::ServerExited), Retry::Now);
    // The same advice, when the call may have run.
    for o in [Outcome::Failed, Outcome::Indeterminate] {
        assert_eq!(retry(&after(o, &unreachable(), None)), Retry::No, "{o:?}");
    }
    // An interface's own refusal that says "later" counts as well.
    let app = LastSend::Error {
        outcome: Outcome::Refused,
        disposition: Disposition::LATER,
        key: ErrorKey {
            interface: [3; 32],
            major: 1,
            code: CANCELED,
        },
        retry_after: None,
    };
    assert_eq!(retry(&app), Retry::Now);
    // Other advice.
    for d in [
        Disposition::NONE,
        Disposition::REBIND,
        Disposition::HIGHER,
        Disposition(9),
    ] {
        let last = LastSend::Error {
            outcome: Outcome::Refused,
            disposition: d,
            key: overloaded().key(),
            retry_after: None,
        };
        assert_eq!(retry(&last), Retry::No, "{d:?}");
    }
}

#[test]
fn a_stopped_call_is_never_sent_again() {
    let passed = RpcError::DeadlinePassed(detail::DeadlinePassed {
        unknown_: Unknown::default(),
    });
    let canceled = RpcError::Canceled(detail::Canceled {
        unknown_: Unknown::default(),
    });
    assert_eq!(passed.key().code, DEADLINE_PASSED);
    assert_eq!(canceled.key().code, CANCELED);
    // Its advice alone would have it sent again.
    assert_eq!(passed.disposition(), Disposition::LATER);
    for e in [passed, canceled] {
        for outcome in [Outcome::Refused, Outcome::Unreachable] {
            for disposition in [e.disposition(), Disposition::LATER] {
                let last = LastSend::Error {
                    outcome,
                    disposition,
                    key: e.key(),
                    retry_after: None,
                };
                assert_eq!(auto_retry(1, 0, &last, 10, LIMIT), Retry::No);
            }
        }
    }
}

#[test]
fn automatic_retries_are_few_and_in_time() {
    let later = |wait| after(Outcome::Refused, &overloaded(), Some(wait));
    for n in 0..=u8::MAX {
        let want = if n < MAX_AUTO_RETRIES {
            Retry::Now
        } else {
            Retry::No
        };
        assert_eq!(auto_retry(1, n, &LastSend::ServerExited, 10, LIMIT), want);
    }
    assert_eq!(MAX_AUTO_RETRIES, 3);
    // Not at the deadline, nor by a wait that ends there.
    let exited = &LastSend::ServerExited;
    assert_eq!(auto_retry(1, 0, exited, LIMIT - 1, LIMIT), Retry::Now);
    assert_eq!(auto_retry(1, 0, exited, LIMIT, LIMIT), Retry::No);
    assert_eq!(auto_retry(1, 0, &later(989), 10, LIMIT), Retry::At(999));
    assert_eq!(auto_retry(1, 0, &later(990), 10, LIMIT), Retry::No);
    assert_eq!(auto_retry(1, 0, &later(u64::MAX), 10, LIMIT), Retry::No);
}

#[test]
fn no_automatic_retry_of_a_dup_or_a_close() {
    for m in ProtocolMethod::ALL {
        let want = match m {
            ProtocolMethod::SessionDup
            | ProtocolMethod::SessionClose
            | ProtocolMethod::StreamClose => Retry::No,
            // A pull names its position, an eventcount is the same one, and a
            // badge that was exported stays so.
            ProtocolMethod::StreamNext
            | ProtocolMethod::StreamReady
            | ProtocolMethod::SessionExported => Retry::Now,
        };
        let got = auto_retry(m.number(), 0, &LastSend::ServerExited, 10, LIMIT);
        assert_eq!(got, want, "{}", m.name());
    }
}

#[test]
fn counts_become_nanoseconds_rounded_up() {
    let t = Timing::at(62_500_000);
    assert_eq!(t.nanoseconds(1), 16);
    assert_eq!(t.nanoseconds(62_500_000), 1_000_000_000);
    assert_eq!(Timing::at(3).nanoseconds(1), 333_333_334);
    assert_eq!(Timing::at(1).nanoseconds(u64::MAX), u64::MAX);
}
