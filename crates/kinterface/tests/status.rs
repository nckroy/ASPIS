// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Status translation (K30): every status, both kinds, the delivered bit.

use aspis_kil_format::word::{DELIVERED, Error, Space, decode, rpc};
use kinterface::status::{self, Kind, kind_of, translate};

/// eventcount/wait's declared codes: object_destroyed, invalid_capability,
/// wrong_kind, missing_right.
const WAIT: u64 = 1 << 3 | 1 << 4 | 1 << 5 | 1 << 6;

fn err(w: u64) -> Error {
    decode(w).expect("well formed").expect("an error")
}

#[test]
fn ok_is_zero() {
    assert_eq!(translate(0, WAIT, Kind::Plain), 0);
    assert_eq!(translate(0, 0, Kind::Session), 0);
}

#[test]
fn declared_codes_are_the_interfaces_own() {
    for code in 3..=23u64 {
        for kind in [Kind::Plain, Kind::Session] {
            if kind == Kind::Session && (code == 3 || code == 4) {
                continue;
            }
            let all = u64::MAX;
            let e = err(translate(code, all, kind));
            assert_eq!((e.space, e.code), (Space::Own, code as u16), "{code}");
            assert!(!e.delivered);
            // Undeclared: internal.
            let e = err(translate(code, all & !(1 << code), kind));
            assert_eq!((e.space, e.code), (Space::Rpc, rpc::INTERNAL), "{code}");
        }
    }
}

#[test]
fn canceled_and_timed_out_are_rpc_errors_with_their_delivered_bit() {
    for (status, want) in [(1, rpc::CANCELED), (2, rpc::DEADLINE_PASSED)] {
        for kind in [Kind::Plain, Kind::Session] {
            for delivered in [false, true] {
                let s = status | if delivered { status::DELIVERED } else { 0 };
                let w = translate(s, u64::MAX, kind);
                let e = err(w);
                assert_eq!(
                    (e.space, e.code, e.delivered),
                    (Space::Rpc, want, delivered)
                );
                assert_eq!(w & DELIVERED != 0, delivered);
            }
        }
    }
}

#[test]
fn a_sessions_end_and_its_servers_exit() {
    let ended = err(translate(3, 0, Kind::Session));
    assert_eq!(
        (ended.space, ended.code, ended.detail, ended.delivered),
        (
            Space::Rpc,
            rpc::SESSION_ENDED,
            rpc::SESSION_END_UNKNOWN,
            false
        )
    );
    let ended = err(translate(4, 0, Kind::Session));
    assert_eq!(
        (ended.code, ended.detail),
        (rpc::SESSION_ENDED, rpc::SESSION_END_UNKNOWN)
    );
    let exited = err(translate(3 | status::DELIVERED, 0, Kind::Session));
    assert_eq!(
        (exited.space, exited.code, exited.detail, exited.delivered),
        (
            Space::Rpc,
            rpc::INDETERMINATE,
            rpc::INDETERMINATE_SERVER_EXITED,
            true
        )
    );
    // A plain method keeps object_destroyed as its own, with the bit.
    let own = err(translate(3 | status::DELIVERED, WAIT, Kind::Plain));
    assert_eq!((own.space, own.code, own.delivered), (Space::Own, 3, true));
}

#[test]
fn anything_else_is_internal() {
    // Every code of the catalog declared: 3 to 23.
    let catalog = ((1u64 << 24) - 1) & !7;
    for s in [24, 63, 64, 255, 0x1ff, 1 << 9, u64::MAX, status::DELIVERED] {
        let e = err(translate(s, catalog, Kind::Plain));
        assert_eq!((e.space, e.code), (Space::Rpc, rpc::INTERNAL), "{s:#x}");
    }
}

#[test]
fn every_word_translate_makes_decodes_back() {
    // `aspis_kil_format::word::decode` refuses a detail byte on an error
    // without an enum detail: every word translate makes, for every status,
    // both kinds, both delivered bits and every declared set's bits, reads
    // back as itself.
    for declared in [0, WAIT, u64::MAX] {
        for kind in [Kind::Plain, Kind::Session] {
            for code in 0..70u64 {
                for d in [0, DELIVERED] {
                    let w = translate(code | d, declared, kind);
                    let back = decode(w).unwrap_or_else(|_| panic!("{w:#x} from {code}"));
                    assert_eq!(back.map_or(0, Error::word), w, "status {code}");
                }
            }
        }
    }
}

#[test]
fn only_a_send_a_send_without_blocking_and_a_call_are_on_a_session() {
    use kabi::call::*;
    for n in ALL {
        let session = matches!(n, ENDPOINT_SEND | ENDPOINT_NB_SEND | ENDPOINT_CALL);
        assert_eq!(kind_of(n) == Kind::Session, session, "{n:#06x}");
    }
}

/// The status check's own rules (kernel specification K30;
/// `kernel/src/testing/status.rs`), over the generated table.
#[test]
fn the_status_check_allows_what_a_call_declares() {
    use kabi::call::{ENDPOINT_SEND, EVENTCOUNT_READ, EVENTCOUNT_WAIT, MEMORY_MAP};
    use kinterface::status::allowed;
    // Ok, from any call; nothing from a number that is no call.
    assert!(allowed(EVENTCOUNT_READ, 0));
    assert!(!allowed(0xffff, 0));
    // Canceled and timed out only from a call that takes a deadline.
    assert!(!allowed(EVENTCOUNT_READ, 1));
    assert!(!allowed(EVENTCOUNT_READ, 2));
    assert!(allowed(EVENTCOUNT_WAIT, 2));
    assert!(allowed(EVENTCOUNT_WAIT, 1 | status::DELIVERED));
    // Declared codes pass; an undeclared one doesn't.
    assert!(allowed(EVENTCOUNT_READ, 4));
    assert!(!allowed(EVENTCOUNT_READ, 3));
    assert!(allowed(EVENTCOUNT_WAIT, 3));
    // The delivered bit alone is no status.
    assert!(!allowed(EVENTCOUNT_READ, status::DELIVERED));
    // A call on a session maps invalid capability to its end.
    assert!(allowed(ENDPOINT_SEND, 4));
    // memory/map and device_memory/map are one call, and both declare
    // object destroyed (`cargo xtask idl` makes their rows agree).
    let rows = kabi::declared(MEMORY_MAP);
    assert_eq!(rows.len(), 2);
    assert!(
        rows.windows(2)
            .all(|w| w[0].errors == w[1].errors && w[0].waits == w[1].waits)
    );
    assert!(allowed(MEMORY_MAP, 3));
    // A code past every call's declarations passes for none.
    for d in kabi::DECLARED {
        assert!(!allowed(d.call, 63), "{d:?}");
    }
}

/// Rows that disagree hold the call to what every one declares.
#[test]
fn disagreeing_rows_allow_only_what_all_declare() {
    use kabi::Declared;
    use kinterface::status::allowed_by;
    let rows = [
        Declared {
            call: 0x0a01,
            interface: 0x010a,
            errors: 1 << 3 | 1 << 4,
            waits: true,
        },
        Declared {
            call: 0x0a01,
            interface: 0x0112,
            errors: 1 << 4,
            waits: false,
        },
    ];
    assert!(allowed_by(&rows, 0x0a01, 4));
    assert!(!allowed_by(&rows, 0x0a01, 3));
    assert!(!allowed_by(&rows, 0x0a01, 2));
    assert!(allowed_by(&rows[..1], 0x0a01, 3));
    assert!(allowed_by(&rows[..1], 0x0a01, 2));
    assert!(!allowed_by(&[], 0x0a01, 0));
}
