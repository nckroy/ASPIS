// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel's statuses as the library's return words (kernel
//! specification K30; ADR 0059, rule 2; ADR 0065, rule 8;
//! docs/design/call-language.md, "Kernel results").
//!
//! A system call returns its status in x0: a number of the one catalog
//! (`kipc::msg::Status`), whose numbers are also the `[kernel]`
//! interfaces' error codes, with bit 8 set when a call that ended
//! canceled, timed out or "object destroyed" had been delivered. A
//! library function returns `aspis_kil_format::word`'s word instead:
//!
//! | Status | Return word |
//! |---|---|
//! | 0, ok | 0 |
//! | 1, canceled | `aspis.rpc` `canceled`, with the delivered bit |
//! | 2, timed out | `aspis.rpc` `deadline_passed`, with the delivered bit |
//! | a code the method declares | the interface's own error, the same code |
//! | anything else | `aspis.rpc` `internal` |
//!
//! A call on a session, endpoint send, send without blocking and call
//! ([`Kind::Session`]), first maps two more, since the target is a
//! session's capability:
//!
//! | Status | Return word |
//! |---|---|
//! | 3, object destroyed, before delivery | `session_ended`, reason `unknown` |
//! | 3, object destroyed, after delivery | `indeterminate`, cause `server_exited`, delivered |
//! | 4, invalid capability | `session_ended`, reason `unknown` |
//!
//! Each method declares, in its IDL, every status its decoder can return,
//! so `internal` means a kernel and library out of step. The IDL
//! compiler's ABI module gives each method's declared codes as a mask
//! (`ERRORS`), which the library passes here. A test kernel checks the
//! claim (kernel specification K30). `cargo xtask idl` generates
//! `kabi::DECLARED`, each call's masks, from the same IDL, and requires
//! the rows of one call to agree. The test kernel asks [`allowed`] of
//! every status a system call returns, as the call returns to EL0, which
//! runs it through [`translate`] with the call's mask and [`kind_of`].
//! The run fails if any would be `internal`
//! (`kernel/src/testing/status.rs`).

use aspis_kil_format::word::{Error, rpc};

/// The bit of a status word that says the call had been delivered
/// (`kipc::msg::DELIVERED`).
pub const DELIVERED: u64 = 1 << 8;

/// How a method's statuses are mapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Every method but these three.
    Plain,
    /// Endpoint send, send without blocking and call: calls on a session.
    Session,
}

/// How call `n`'s statuses are mapped: [`Kind::Session`] for endpoint
/// send, send without blocking and call, [`Kind::Plain`] for every other.
/// The library's stubs pass this, and a test kernel's status check uses it
/// too, so the two can't drift.
pub const fn kind_of(n: u16) -> Kind {
    use kabi::call::{ENDPOINT_CALL, ENDPOINT_NB_SEND, ENDPOINT_SEND};
    match n {
        ENDPOINT_SEND | ENDPOINT_NB_SEND | ENDPOINT_CALL => Kind::Session,
        _ => Kind::Plain,
    }
}

/// The return word for status word `status` from a method that declares
/// the error codes in `declared` (bit `c` for code `c`).
pub fn translate(status: u64, declared: u64, kind: Kind) -> u64 {
    if status == 0 {
        return 0;
    }
    let delivered = status & DELIVERED != 0;
    let code = status & !DELIVERED;
    let rpc_error = |code: u16, detail: u8, delivered: bool| {
        Error {
            delivered,
            detail,
            ..Error::rpc(code)
        }
        .word()
    };
    match (kind, code) {
        // A status of 0 with the delivered bit isn't one the kernel makes.
        (_, 0) => rpc_error(rpc::INTERNAL, 0, false),
        (_, 1) => rpc_error(rpc::CANCELED, 0, delivered),
        (_, 2) => rpc_error(rpc::DEADLINE_PASSED, 0, delivered),
        (Kind::Session, 3) if delivered => {
            rpc_error(rpc::INDETERMINATE, rpc::INDETERMINATE_SERVER_EXITED, true)
        }
        (Kind::Session, 3 | 4) => rpc_error(rpc::SESSION_ENDED, rpc::SESSION_END_UNKNOWN, false),
        (_, c) if c < 64 && declared.checked_shr(c as u32).unwrap_or(0) & 1 != 0 => Error {
            delivered,
            ..Error::own(c as u16)
        }
        .word(),
        _ => rpc_error(rpc::INTERNAL, 0, false),
    }
}

/// Whether call `n` may return status word `status` (module docs; kernel
/// specification K30): what a test kernel's status check asks of every
/// status (`kernel/src/testing/status.rs`). It may return ok; canceled or
/// timed out, with or without the delivered bit, if its methods take a
/// `deadline` (`kabi::Declared::waits`); and any other status that
/// [`translate`] maps, with the call's declared mask and [`kind_of`],
/// to something other than `aspis.rpc`'s `internal`, as the library's
/// stubs do. A number that is no call returns nothing.
pub fn allowed(n: u16, status: u64) -> bool {
    allowed_by(kabi::declared(n), n, status)
}

/// [`allowed`] over the rows `rows` of call `n`'s declared statuses. The
/// rows of one call agree (`cargo xtask idl`), since the kernel can't
/// tell which of the call's methods a stub made; this holds the call to
/// what every row declares all the same.
pub fn allowed_by(rows: &[kabi::Declared], n: u16, status: u64) -> bool {
    if rows.is_empty() {
        return false;
    }
    let (errors, waits) = rows
        .iter()
        .fold((u64::MAX, true), |(e, w), d| (e & d.errors, w && d.waits));
    if status == 0 {
        return true;
    }
    match status & !DELIVERED {
        1 | 2 => waits,
        _ => translate(status, errors, kind_of(n)) != internal(),
    }
}

/// The library's return word for `aspis.rpc`'s `internal`, as
/// [`translate`] makes it.
fn internal() -> u64 {
    Error {
        delivered: false,
        detail: 0,
        ..Error::rpc(rpc::INTERNAL)
    }
    .word()
}
