// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Binds with its grant, finds that the server takes it for whom it is, and
//! uses the session that `offer` offered, from its first run on. Then it
//! asks `store` who it is, again and again: when `store` has been started
//! again, the old session ends, and the grant, which the client still holds,
//! gives a new one.

use aspis_session::{Binder, NotBound, Session, Want};
use idl_rt::error::{CallError, RpcError};
use idl_rt::view::Unknown;

use crate::interfaces::org::example::{counter::v1 as counter, store::v1 as store};
use crate::{Process, limit, opts, sleep_ms};

/// What it tells `store` that it did.
pub const BOUND: u32 = 1;
pub const OFFERED: u32 = 2;

/// How often it asks, once it is ready.
const EVERY_MS: u64 = 250;
/// How often it tries to bind again. The grant works once the root server
/// has minted it again, which comes after the new `store` is ready.
const TRIES: u32 = 80;

type Store<'c> = store::Client<Session<'c, aspis_session::Rt>>;

/// `ROLE`: the role that its grant has.
pub fn run(p: &Process<'_, '_>) -> ! {
    let unknown_ = Unknown::default;
    let mut b = Binder::new(p.caller, p.named("store"));
    // The client's own label isn't its grant's: the server must say that.
    // The grant leaves out `admin`, so all of it is too much.
    if b.bind(&Want::all(&store::META, "anybody"), limit()).is_ok() {
        panic!("a bind that asks for more than the grant allows");
    }
    let mut store = match bind(&mut b) {
        Ok(s) => s,
        Err(e) => panic!("bind: {e:?}"),
    };
    match who(p, &mut store) {
        Ok(()) => {}
        Err(e) => panic!("who: {e:?}"),
    }
    did(&mut store, BOUND);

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
    p.ready();
    loop {
        sleep_ms(EVERY_MS);
        let Err(e) = who(p, &mut store) else {
            continue;
        };
        // A call that the old `store` had taken, or one that waits for the
        // new one too long, says something else: the next one tells.
        let Some(RpcError::SessionEnded(_)) = e.rpc() else {
            say!(p, "store doesn't answer: {:?}", e.outcome);
            continue;
        };
        say!(p, "the session with store is refused, session_ended");
        store = again(&mut b);
        match who(p, &mut store) {
            Ok(()) => say!(p, "its grant binds again"),
            Err(e) => panic!("who, on the new session: {e:?}"),
        }
    }
}

/// Binds what the grant allows.
fn bind<'b, 'c>(b: &'b mut Binder<'c, aspis_session::Rt>) -> Result<Store<'c>, NotBound<'b>> {
    let groups = ["read".into(), "write".into()];
    let want = Want {
        groups: Some(&groups),
        ..Want::all(&store::META, "anybody")
    };
    b.bind(&want, limit())
        .map(|channel| store::Client { channel })
}

/// Binds with the grant, as soon as it works again.
fn again<'c>(b: &mut Binder<'c, aspis_session::Rt>) -> Store<'c> {
    for _ in 0..TRIES {
        if let Ok(s) = bind(b) {
            return s;
        }
        sleep_ms(EVERY_MS);
    }
    panic!("the grant doesn't bind again");
}

/// Asks `store` who this client is: what its grant says.
fn who<'s>(
    p: &Process<'_, '_>,
    store: &'s mut Store<'_>,
) -> Result<(), CallError<'s, store::errors::Error<'s>>> {
    let unknown_ = Unknown::default();
    let r = store.who(&opts(), store::methods::who::Request { unknown_ })?;
    assert_eq!(u64::from(r.role), p.number("ROLE"), "the role");
    assert_eq!(&*r.label, "client-a", "the label");
    Ok(())
}

/// Tells `store` that this client did `what`.
pub fn did(store: &mut store::Client<Session<'_, aspis_session::Rt>>, what: u32) {
    let unknown_ = Unknown::default();
    if let Err(e) = store.did(&opts(), store::methods::did::Request { what, unknown_ }) {
        panic!("did {what}: {e:?}");
    }
}
