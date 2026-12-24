// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a client sees while the node has no authority yet (C23b; ADR 0078,
//! rule 11). The name service answers then, but it knows no directory.
//!
//! **The first boot of the disk** has an authority. The client makes a name,
//! and keeps the ID of `/` in an object of its own at the storage server.
//!
//! **In the second** the authority comes some time after the first call here
//! is answered (`root.names.test-node-after`). Until then a method on `/`
//! gets `not_ready`, a bind by that ID `overloaded`, with a time to try again,
//! and `//` works. Neither error says that the object is gone. Afterwards the
//! same bind works, and the name is there.

use aspis_interfaces::aspis::{
    base::v1 as base,
    bind::v1 as bind,
    directory::v1::{self as directory, methods},
};
use aspis_names::client::{Client, From, Namespace};
use aspis_object_id::well_known;
use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::error::{CallError, ErrorKind, RawError};
use idl_rt::view::{Bytes, Seq, Str};
use idl_rt::wire::Id;

use super::kept::{AGAIN_MS, GROUPS, Names, TRIES};
use super::{Dir, make_directory, u, why};
use crate::stored::{AUTHORITY, Opened, Said, Stored, must};
use crate::{Process, limit, opts, sleep_ms, stay};

/// The name that the first boot makes.
const NAME: &[u8] = b"before";
/// The object with the ID, and the attribute that it is in.
const KEPT: u32 = 1;
const IDENTITY: u32 = 0x100;

/// What a bind of `/` asks for, by this ID or as what the grant is for.
fn want(object: Option<Id>) -> Want<'static> {
    Want {
        object,
        groups: Some(GROUPS),
        ..Want::all(&directory::META, "before")
    }
}

/// The ID of `/`, which the service says of the one that every node's root
/// has.
fn identity(p: &Process<'_, '_>) -> Id {
    let of = well_known::root_directory(AUTHORITY).map(|id| id.octets());
    let want = Want {
        object: of,
        ..Want::all(&base::META, "before")
    };
    let mut root = match Binder::new(p.caller, p.named("service")).bind(&want, limit()) {
        Ok(channel) => base::Client { channel },
        Err(e) => panic!("no session of aspis.base: {e:?}"),
    };
    let id = match root.describe(&opts(), base::methods::describe::Request { unknown_: u() }) {
        Ok(r) => r.info.object,
        Err(e) => panic!("describe: {e:?}"),
    };
    assert_ne!(Some(id), of, "it has an ID of its own");
    id
}

fn first(p: &Process<'_, '_>, s: &mut Stored<'_>) {
    let mut names = Names::new(p);
    assert_eq!(make_directory(&mut names.root, NAME), Ok(()));
    let mine = s.id(KEPT);
    let o: Opened<'_> = must(s.create(mine, 0, 0), "create");
    s.set_attribute(mine, IDENTITY, &identity(p));
    s.commit(&[mine]);
    s.close(o);
    say!(p, "made a name, and keeps the ID of /");
}

/// The error of a bind of `/` by its ID that isn't made again.
fn refused(p: &Process<'_, '_>, id: Id) -> &'static str {
    let mut c = bind::Client {
        channel: Session::<Rt>::borrowed(p.caller, p.named("tree"), bind::MINOR),
    };
    c.channel.set_auto_retries(0);
    let req = bind::methods::bind::Request {
        object: Some(id),
        interface: directory::ID,
        major: directory::MAJOR,
        minimum_minor: 0,
        groups: Some(Seq::Slice(GROUPS)),
        credentials: None,
        label: Str::Borrowed("before"),
        unknown_: u(),
    };
    match c.bind(&opts(), req) {
        Ok(_) => panic!("/ can be bound by its ID, and it isn't read"),
        Err(CallError {
            kind: ErrorKind::Rpc(e),
            raw:
                Some(RawError {
                    retry_after: Some(_),
                    ..
                }),
            ..
        }) => e.name().unwrap_or("another error"),
        Err(e) => panic!("a bind of / by its ID: {e:?}"),
    }
}

/// Whether [`NAME`] is there.
fn look(root: &mut Dir<'_>) -> Result<(), &'static str> {
    let req = methods::walk::Request {
        path: Bytes::Borrowed(NAME),
        unknown_: u(),
    };
    root.walk(&opts(), req).map(drop).map_err(why)
}

fn second(p: &Process<'_, '_>, id: Id) {
    // As every bind by no ID, it works before anything is read.
    let mut root = match Binder::new(p.caller, p.named("tree")).bind(&want(None), limit()) {
        Ok(channel) => Client { channel },
        Err(e) => panic!("no session on /: {e:?}"),
    };
    root.channel.set_auto_retries(0);
    assert_eq!(look(&mut root), Err("not_ready"));
    assert_eq!(refused(p, id), "overloaded");
    let Some(mut space) = Namespace::new(p.start, p.caller, p.name, &[Str::Borrowed("lookup")])
    else {
        panic!("its namespace names a capability that isn't there");
    };
    if let Err(e) = space.open(b"//", From::Table, limit()) {
        panic!("open //: {e:?}");
    }
    // Still, so the authority didn't come in between.
    assert_eq!(look(&mut root), Err("not_ready"));
    say!(p, "/ isn't ready, by its ID neither, and // is");

    let mut by_id = None;
    for _ in 0..TRIES {
        match Binder::new(p.caller, p.named("tree")).bind(&want(Some(id)), limit()) {
            Ok(channel) => {
                by_id = Some(Client { channel });
                break;
            }
            Err(_) => sleep_ms(AGAIN_MS),
        }
    }
    let Some(mut by_id) = by_id else {
        panic!("/ can't be bound by its ID");
    };
    // The session from before is as good as the new one.
    assert_eq!((look(&mut by_id), look(&mut root)), (Ok(()), Ok(())));
    say!(p, "the same bind works, and the name is there");
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut s = Stored::new(p, 1);
    match s.octets(s.id(KEPT), IDENTITY) {
        Ok(id) => second(p, id),
        Err(e) if e.said == Said::NoSuchObject => first(p, &mut s),
        Err(e) => panic!("the ID of /: {e:?}"),
    }
    p.ready();
    stay()
}
