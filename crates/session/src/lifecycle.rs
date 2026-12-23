// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What every server of `aspis.lifecycle` answers alike: the root server's
//! question whether it still takes calls (C73; ADR 0082, rule 7).
//!
//! `stop` is each server's own. A server whose main loop waits for its other
//! threads, or that knows of one that hangs, may leave [`alive`] out and not
//! answer instead.

use aspis_interfaces::aspis::lifecycle::v1::{errors::Error, methods::alive::Reply};
use idl_rt::{channel::Fail, view::Unknown};

/// The answer to `alive`, at once.
pub fn alive<'a>() -> Result<Reply<'a>, Fail<'a, Error<'a>>> {
    Ok(Reply {
        unknown_: Unknown::default(),
    })
}
