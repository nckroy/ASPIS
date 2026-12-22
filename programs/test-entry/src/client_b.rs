// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Holds a grant with fewer groups than `client-a`'s, and is refused a
//! method that its session's groups leave out.

use aspis_session::{Binder, Session, Want};
use idl_rt::error::Outcome;
use idl_rt::view::{Str, Unknown};

use crate::client_a::did;
use crate::interfaces::org::example::store::v1::{self as store, methods};
use crate::{Process, limit, opts, stay};

/// What it tells `store` that it did.
pub const REFUSED: u32 = 1;

pub fn run(p: &Process<'_, '_>) -> ! {
    let mut b = Binder::new(p.caller, p.named("store"));
    let mut bind = |groups: &[Str<'_>]| -> Option<Session<'_, aspis_session::Rt>> {
        let want = Want {
            groups: Some(groups),
            ..Want::all(&store::META, "client-b")
        };
        b.bind(&want, limit()).ok()
    };
    // The grant has `write` alone.
    assert!(bind(&["read".into()]).is_none(), "a group it wasn't given");
    let Some(channel) = bind(&["write".into()]) else {
        panic!("no session of the group it was given");
    };
    let mut store = store::Client { channel };
    let unknown_ = Unknown::default();
    match store.who(&opts(), methods::who::Request { unknown_ }) {
        Err(e) => {
            let name = e.rpc().and_then(|e| e.name());
            assert_eq!(
                (name, e.outcome),
                (Some("method_not_granted"), Outcome::Refused)
            );
        }
        Ok(r) => panic!("a method outside its groups answered {r:?}"),
    }
    did(&mut store, REFUSED);
    p.ready();
    stay()
}
