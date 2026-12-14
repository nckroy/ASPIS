// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The word a library function returns (K30; ADR 0065, rule 8).
//!
//! 0 is success. Anything else is an error:
//!
//! | Bits | Field |
//! |---|---|
//! | 0-15 | the error's code |
//! | 16-17 | its code space: 1 the interface's own typed errors ([`OWN`]), 2 `aspis.rpc`'s ([`RPC`]) |
//! | 18 | set when the call had been delivered before it ended ([`DELIVERED`]); on an own error, that it had run, or changed something, so it isn't refused (ADR 0065, rule 5): such as a `cnode/copy_table` refused after it made a CNode or copied a slot |
//! | 19-23 | 0 |
//! | 24-31 | for an `aspis.rpc` error whose detail is one enum, its value ([`Error::detail`]): `session_ended`'s reason, `indeterminate`'s cause; otherwise 0 |
//! | 32-63 | 0 |
//!
//! The library turns the kernel's statuses into these
//! (`kinterface::status`): a status the method declares is its own error,
//! with the same number, since the kernel's status numbers and the
//! `[kernel]` interfaces' error codes are one catalog; "canceled" and
//! "timed out" are `aspis.rpc`'s `canceled` and `deadline_passed`, whose
//! outcome the delivered bit decides; and anything else is `aspis.rpc`'s
//! `internal`. Detail beyond the enum, such as `its_setup`'s `need_bits`,
//! comes back in the function's result words, which it writes whatever
//! the result.

/// The interface's own typed errors.
pub const OWN: u8 = 1;
/// `aspis.rpc`'s system errors.
pub const RPC: u8 = 2;
/// The delivered bit.
pub const DELIVERED: u64 = 1 << 18;

/// The `aspis.rpc` codes the library and the runtime make (ADR 0065,
/// rule 6; docs/design/call-language.md, "The system errors").
pub mod rpc {
    pub const VERSION_UNSUPPORTED: u16 = 4;
    pub const NO_SUCH_METHOD: u16 = 6;
    pub const SESSION_ENDED: u16 = 12;
    pub const DEADLINE_PASSED: u16 = 14;
    pub const CANCELED: u16 = 15;
    pub const INDETERMINATE: u16 = 17;
    pub const INTERNAL: u16 = 27;
    /// `session_ended`'s reason `unknown` (`session_end`).
    pub const SESSION_END_UNKNOWN: u8 = 4;
    /// `indeterminate`'s cause `server_exited` (`indeterminate_cause`).
    pub const INDETERMINATE_SERVER_EXITED: u8 = 2;
}

/// Which code space an error's code is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Space {
    /// The interface's own typed errors.
    Own,
    /// `aspis.rpc`'s system errors.
    Rpc,
}

/// An error, as a return word carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub space: Space,
    /// Never 0.
    pub code: u16,
    /// The call had been delivered before it ended.
    pub delivered: bool,
    /// The value of an `aspis.rpc` error's one enum detail field, or 0.
    pub detail: u8,
}

impl Error {
    /// An interface's own error, not delivered.
    pub const fn own(code: u16) -> Error {
        Error {
            space: Space::Own,
            code,
            delivered: false,
            detail: 0,
        }
    }

    /// An `aspis.rpc` error, not delivered, with no detail.
    pub const fn rpc(code: u16) -> Error {
        Error {
            space: Space::Rpc,
            code,
            delivered: false,
            detail: 0,
        }
    }

    /// The word that carries it. An error's code is never 0: [`decode`]
    /// refuses a word that carries one.
    pub const fn word(self) -> u64 {
        let space = match self.space {
            Space::Own => OWN,
            Space::Rpc => RPC,
        };
        self.code as u64
            | (space as u64) << 16
            | if self.delivered { DELIVERED } else { 0 }
            | (self.detail as u64) << 24
    }
}

/// A return word that no library writes: a nonzero reserved bit, a code
/// space other than 1 or 2, an error code of 0, or a detail byte on an
/// error that has no enum detail (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// Reads a return word: `Ok(None)` for success.
pub const fn decode(w: u64) -> Result<Option<Error>, Malformed> {
    if w == 0 {
        return Ok(None);
    }
    if w & !0xff07_ffff != 0 {
        return Err(Malformed);
    }
    let code = (w & 0xffff) as u16;
    let space = match (w >> 16) & 3 {
        1 => Space::Own,
        2 => Space::Rpc,
        _ => return Err(Malformed),
    };
    if code == 0 {
        return Err(Malformed);
    }
    let detail = (w >> 24) as u8;
    let has_detail =
        matches!(space, Space::Rpc) && matches!(code, rpc::SESSION_ENDED | rpc::INDETERMINATE);
    if detail != 0 && !has_detail {
        return Err(Malformed);
    }
    Ok(Some(Error {
        space,
        code,
        delivered: w & DELIVERED != 0,
        detail,
    }))
}
