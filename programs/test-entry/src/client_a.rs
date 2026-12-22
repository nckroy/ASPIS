// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Binds with its grant, finds that the server takes it for whom it is, and
//! uses the session that `offer` offered, from its first run on.

use aspis_session::{Binder, Session, Want};
use idl_rt::view::Unknown;

use crate::interfaces::org::example::{counter::v1 as counter, store::v1 as store};
use crate::{Process, limit, opts, stay};

/// What it tells `store` that it did.
pub const BOUND: u32 = 1;
pub const OFFERED: u32 = 2;

/// `ROLE`: the role that its grant has.
pub fn run(p: &Process<'_, '_>) -> ! {
    let unknown_ = Unknown::default;
    let mut b = Binder::new(p.caller, p.named("store"));
    // The client's own label isn't its grant's: the server must say that.
    let channel = match b.bind(&Want::all(&store::META, "anybody"), limit()) {
        Err(_) => {
            // The grant leaves out `admin`, so all of it is too much.
            let groups = ["read".into(), "write".into()];
            let want = Want {
                groups: Some(&groups),
                ..Want::all(&store::META, "anybody")
            };
            match b.bind(&want, limit()) {
                Ok(s) => s,
                Err(e) => panic!("bind: {e:?}"),
            }
        }
        Ok(_) => panic!("a bind that asks for more than the grant allows"),
    };
    let mut store = store::Client { channel };
    let req = store::methods::who::Request {
        unknown_: unknown_(),
    };
    match store.who(&opts(), req) {
        Ok(r) => {
            assert_eq!(u64::from(r.role), p.number("ROLE"), "the role");
            assert_eq!(&*r.label, "client-a", "the label");
        }
        Err(e) => panic!("who: {e:?}"),
    }
    did(&mut store, BOUND);

    if p.start.cap("counter").is_some() {
        let offered: Session<'_, aspis_session::Rt> =
            Session::borrowed(p.caller, p.named("counter"), counter::MINOR);
        let mut counter = counter::Client { channel: offered };
        let req = counter::methods::next::Request {
            unknown_: unknown_(),
        };
        match counter.next(&opts(), req) {
            Ok(r) => say!(p, "the offered session counts {}", r.count),
            Err(e) => panic!("next: {e:?}"),
        }
        did(&mut store, OFFERED);
    }
    p.ready();
    stay()
}

/// Tells `store` that this client did `what`.
pub fn did(store: &mut store::Client<Session<'_, aspis_session::Rt>>, what: u32) {
    let unknown_ = Unknown::default();
    if let Err(e) = store.did(&opts(), store::methods::did::Request { what, unknown_ }) {
        panic!("did {what}: {e:?}");
    }
}
