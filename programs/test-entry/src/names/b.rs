// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! May look names up and list, and nothing else. It watches `/` while `a`
//! makes and removes [`TICK`], and opens and closes `watches` more streams.
//! It is refused a change, and a collection by way of `open`. Its second
//! prefix is `//`, by a grant with the role 1, where nothing is before there
//! is a realm. And it asks the service's own object what it is.

use aspis_call::stream::StreamEntry;
use aspis_interfaces::aspis::{
    base::v1 as base,
    collection::v1::{self as collection, methods as listing},
    directory::v1::{self as directory, methods},
};
use aspis_names::client::{Failed, From, Namespace};
use aspis_names::resolve::Error;
use aspis_object_id::{Class, well_known};
use aspis_session::{Binder, Pull, Want, stream::Pulled};
use idl_rt::view::{Bytes, Str};

use super::{Dir, List, TICK, change, link, list, make_directory, u, watch, why};
use crate::{Process, limit, opts, stay};

const GROUPS: &[Str<'static>] = &[Str::Borrowed("lookup"), Str::Borrowed("list")];

/// The most batches that it reads until [`TICK`] has come and gone. `a`
/// changes something four times a second.
const BATCHES: usize = 100;

/// A session of `aspis.collection` by way of `open` would give a client that
/// may only look names up the right to list them.
fn open_as_collection(root: &mut Dir<'_>) {
    let req = methods::open::Request {
        path: Bytes::Borrowed(b""),
        interface: collection::ID,
        major: collection::MAJOR,
        min_minor: 0,
        unknown_: u(),
    };
    let r = root.open(&opts(), req).map(drop).map_err(why);
    assert_eq!(r, Err("no_such_interface"));
}

/// How many members a collection has, up to 3, and its last position.
fn members(l: &mut List<'_>) -> (usize, u64) {
    let req = listing::list::Request {
        after_key: None,
        limit: None,
        unknown_: u(),
    };
    match l.list(&opts(), req) {
        Ok(r) => (r.rows.iter().count(), r.position),
        Err(e) => panic!("list: {e:?}"),
    }
}

/// Waits until [`TICK`] has come and gone, or gone and come, since the
/// position `since`. Both are changes that `a` makes while this waits.
fn follow(l: &mut List<'_>, since: u64) {
    let (id, start) = watch(l, Some(0));
    let mut stream = Pull::new(&mut l.channel, id, start, 8);
    let (mut came, mut went) = (false, false);
    for _ in 0..BATCHES {
        let batch = match stream.next(limit()) {
            Ok(Pulled::Batch(b)) => b,
            other => panic!("/'s changes: {other:?}"),
        };
        for e in batch.iter() {
            let StreamEntry::Item { position, item } = e else {
                continue;
            };
            let c = change(item);
            if position > since && c.key == Bytes::Borrowed(TICK) {
                came |= !c.gone;
                went |= c.gone;
            }
        }
        if came && went {
            return;
        }
    }
    panic!("no tick in {BATCHES} batches");
}

/// The service's own object, which is no directory and says so.
fn describe(p: &Process<'_, '_>) {
    let me = well_known::reserved(well_known::NAME_SERVICE).map(|id| id.octets());
    let want = Want {
        object: me,
        ..Want::all(&base::META, p.name)
    };
    let mut service = match Binder::new(p.caller, p.named("service")).bind(&want, limit()) {
        Ok(channel) => base::Client { channel },
        Err(e) => panic!("no session of aspis.base: {e:?}"),
    };
    match service.describe(&opts(), base::methods::describe::Request { unknown_: u() }) {
        Ok(r) => {
            let i = r.info;
            assert_eq!((Some(i.object), i.class), (me, Class::NODE_SERVICE.0));
            assert!(i.r#type.is_none() && i.attributes.is_none());
            let served = i.interfaces.iter().map(|v| (v.interface, v.major));
            assert!(served.eq([(base::ID, base::MAJOR)]));
        }
        Err(e) => panic!("describe: {e:?}"),
    }
    for (interface, minor) in [(base::ID, Some(base::MINOR)), (directory::ID, None)] {
        let req = base::types::InterfaceReq {
            interface,
            major: 1,
            min_minor: 0,
        };
        let req = base::methods::supports::Request { req, unknown_: u() };
        match service.supports(&opts(), req) {
            Ok(r) => assert_eq!(r.minor, minor),
            Err(e) => panic!("supports: {e:?}"),
        }
    }
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.name = p.text("NAME");
    let watches = p.number("watches");
    let Some(mut names) = Namespace::new(p.start, p.caller, p.name, GROUPS) else {
        panic!("its namespace names a capability that isn't there");
    };
    let mut root = match names.open(b"/", From::Table, limit()) {
        Ok(d) => d.client,
        Err(e) => panic!("open /: {e:?}"),
    };
    let refused = Err("method_not_granted");
    assert_eq!(link(&mut root, b"mine", [0x53; 32]), refused);
    assert_eq!(make_directory(&mut root, b"mine"), refused);
    open_as_collection(&mut root);

    let mut l = match list(&mut root, p.caller, b"") {
        Ok(l) => l,
        Err(e) => panic!("open_collection: {e}"),
    };
    let (some, since) = members(&mut l);
    assert!(some > 0);
    follow(&mut l, since);
    say!(p, "saw the other client's changes");
    // Each has the readiness eventcount that the one before it had.
    for _ in 0..watches {
        let (id, start) = watch(&mut l, None);
        drop(Pull::new(&mut l.channel, id, start, 8));
    }
    drop((l, root));

    let mut network = match names.open(b"//", From::Table, limit()) {
        Ok(d) => d.client,
        Err(e) => panic!("open //: {e:?}"),
    };
    match list(&mut network, p.caller, b"") {
        Ok(mut l) => assert_eq!(members(&mut l).0, 0),
        Err(e) => panic!("open_collection of //: {e}"),
    }
    let realm = names.walk(b"//realm", From::Table, true, limit());
    assert_eq!(realm, Err(Failed::Path(Error::NoSuchName)));

    describe(p);
    say!(p, "the name service gave it no more than its grants say");
    p.ready();
    stay()
}
