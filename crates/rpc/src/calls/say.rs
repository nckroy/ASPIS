// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The errors that a network server answers with itself.

use alloc::vec::Vec;

use aspis_call::header::{Answer, Info, ResponseHead};
use idl_rt::{
    envelope::{self, Fields},
    error::{AppError, Disposition, Outcome, RpcError},
    rpc::v1::{
        errors::detail,
        types::{IndeterminateCause, LimitKind, SessionEnd, UnreachableCause},
    },
    view::Unknown,
    wire::{EncodeCx, Writer},
};

/// An error, before it is written.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct No {
    pub(crate) outcome: Outcome,
    pub(crate) error: RpcError<'static>,
    pub(crate) retry_after: Option<u64>,
}

fn unknown_() -> Unknown<'static> {
    Unknown::default()
}

impl No {
    pub(crate) fn new(outcome: Outcome, error: RpcError<'static>) -> No {
        No {
            outcome,
            error,
            retry_after: None,
        }
    }

    /// Nothing has run, and it was refused here.
    pub(crate) fn refused(error: RpcError<'static>) -> No {
        No::new(Outcome::Refused, error)
    }

    pub(crate) fn malformed() -> No {
        No::refused(RpcError::Malformed(detail::Malformed {
            unknown_: unknown_(),
        }))
    }

    /// There is no place for it now.
    pub(crate) fn overloaded(retry_after: u64) -> No {
        No {
            retry_after: Some(retry_after),
            ..No::refused(RpcError::Overloaded(detail::Overloaded {
                unknown_: unknown_(),
            }))
        }
    }

    pub(crate) fn no_such_method(method: u16) -> No {
        No::refused(RpcError::NoSuchMethod(detail::NoSuchMethod {
            method,
            session_minor: 0,
            since_minor: None,
            unknown_: unknown_(),
        }))
    }

    pub(crate) fn no_such_object() -> No {
        No::refused(RpcError::NoSuchObject(detail::NoSuchObject {
            unknown_: unknown_(),
        }))
    }

    pub(crate) fn no_such_stream() -> No {
        No::refused(RpcError::NoSuchStream(detail::NoSuchStream {
            unknown_: unknown_(),
        }))
    }

    pub(crate) fn session_ended(outcome: Outcome) -> No {
        let error = detail::SessionEnded {
            reason: SessionEnd::UNKNOWN,
            unknown_: unknown_(),
        };
        No::new(outcome, RpcError::SessionEnded(error))
    }

    pub(crate) fn limit(limit: LimitKind, maximum: usize) -> No {
        No::refused(RpcError::ResourceLimit(detail::ResourceLimit {
            limit,
            maximum: u32::try_from(maximum).unwrap_or(u32::MAX),
            unknown_: unknown_(),
        }))
    }

    pub(crate) fn no_memory(outcome: Outcome) -> No {
        let error = detail::NoMemory {
            unknown_: unknown_(),
        };
        No::new(outcome, RpcError::NoMemory(error))
    }

    pub(crate) fn internal(outcome: Outcome) -> No {
        let error = detail::Internal {
            unknown_: unknown_(),
        };
        No::new(outcome, RpcError::Internal(error))
    }

    /// The capability at this place can't go to another node.
    pub(crate) fn not_remotable(outcome: Outcome, place: usize) -> No {
        let error = detail::CapabilityNotRemotable {
            position: u8::try_from(place).unwrap_or(u8::MAX),
            unknown_: unknown_(),
        };
        No::new(outcome, RpcError::CapabilityNotRemotable(error))
    }

    pub(crate) fn deadline_passed(outcome: Outcome) -> No {
        let error = detail::DeadlinePassed {
            unknown_: unknown_(),
        };
        No::new(outcome, RpcError::DeadlinePassed(error))
    }

    pub(crate) fn canceled(outcome: Outcome) -> No {
        let error = detail::Canceled {
            unknown_: unknown_(),
        };
        No::new(outcome, RpcError::Canceled(error))
    }

    pub(crate) fn unreachable(cause: UnreachableCause) -> No {
        let error = detail::Unreachable {
            cause,
            unknown_: unknown_(),
        };
        No::new(Outcome::Unreachable, RpcError::Unreachable(error))
    }

    pub(crate) fn indeterminate(cause: IndeterminateCause) -> No {
        No::new(Outcome::Indeterminate, indeterminate(cause))
    }

    /// Its envelope, which is the body of an error reply.
    pub(crate) fn envelope(&self) -> Vec<u8> {
        let ran = matches!(self.outcome, Outcome::Failed | Outcome::Indeterminate);
        let fields = Fields {
            outcome: self.outcome,
            // After a method ran, "retry later" would make it run twice.
            disposition: if ran {
                Disposition::NONE
            } else {
                self.error.disposition()
            },
            key: self.error.key(),
            cause: None,
            retry_after: self.retry_after,
        };
        let mut octets = [0; envelope::MAX_ENVELOPE];
        let mut w = Writer::new(&mut octets);
        let detail =
            &mut |w: &mut Writer<'_>| AppError::encode_detail(&self.error, w, &EncodeCx::ANY);
        // The compiler bounds every detail, so it fits. An empty envelope
        // would be malformed at its reader.
        match envelope::encode(&mut w, &fields, detail) {
            Ok(()) => w.written().to_vec(),
            Err(_) => Vec::new(),
        }
    }
}

pub(crate) fn indeterminate(cause: IndeterminateCause) -> RpcError<'static> {
    RpcError::Indeterminate(detail::Indeterminate {
        cause,
        unknown_: unknown_(),
    })
}

/// The head of an error reply to this method.
pub(crate) fn error_to(method: u16) -> ResponseHead {
    ResponseHead {
        answer: Answer::Error,
        info: Info::NONE,
        method,
    }
}

/// An answer that fits a message of kernel IPC.
pub(crate) fn message(head: &ResponseHead, body: &[u8]) -> Vec<u8> {
    let mut octets = [0; ResponseHead::OCTETS];
    let mut w = Writer::new(&mut octets);
    // It has room, and nothing spilled.
    let _ = head.encode(&mut w, None);
    let mut message = w.written().to_vec();
    message.extend_from_slice(body);
    message
}
