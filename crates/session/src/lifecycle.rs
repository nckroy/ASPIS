// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What every server of `aspis.lifecycle` answers alike: the root server's
//! question whether it still takes calls (C73; ADR 0082, rule 7).
//!
//! A server with something to finish has a `stop` of its own, and one that has
//! nothing serves [`Idle`]. A server that knows of a thread of its own that
//! hangs answers [`hangs`] in place of [`alive`].

use aspis_interfaces::aspis::lifecycle::v1::methods::{alive, stop};
use aspis_interfaces::aspis::lifecycle::v1::{self as lifecycle, errors::Error};
use aspis_rt::slots::CSlot;
use idl_rt::channel::{Ctx, Fail};
use idl_rt::error::RpcError;
use idl_rt::rpc::v1::errors::detail::Internal;
use idl_rt::view::Unknown;

/// The answer to `alive`, at once.
pub fn alive<'a>() -> Result<alive::Reply<'a>, Fail<'a, Error<'a>>> {
    Ok(alive::Reply {
        unknown_: Unknown::default(),
    })
}

/// The answer to `alive` of a server one of whose threads hangs. For the root
/// server it is no answer, so it ends the process if this goes on.
pub fn hangs<'a>() -> Result<alive::Reply<'a>, Fail<'a, Error<'a>>> {
    Err(Fail::rpc(RpcError::Internal(Internal {
        unknown_: Unknown::default(),
    })))
}

/// The answer to `stop` of a server whose end loses nothing.
pub fn stop<'a>() -> Result<stop::Reply<'a>, Fail<'a, Error<'a>>> {
    Ok(stop::Reply {
        unknown_: Unknown::default(),
    })
}

/// `aspis.lifecycle` for a server that has nothing to finish.
#[derive(Clone, Copy, Debug)]
pub struct Idle;

impl lifecycle::Server for Idle {
    type Cap = CSlot;

    fn stop<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: stop::Request<'a>,
    ) -> Result<stop::Reply<'a>, Fail<'a, Error<'a>>> {
        stop()
    }

    fn alive<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: alive::Request<'a>,
    ) -> Result<alive::Reply<'a>, Fail<'a, Error<'a>>> {
        alive()
    }
}
