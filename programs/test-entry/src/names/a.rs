// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Makes a directory, finds it by its path, and says what `walk`, `open` and
//! the close of what `open` gave take. `calls` in its environment is how
//! often it makes each, which `root.names-a.calls` can change for a run.

use aspis_interfaces::aspis::directory::v1::{methods, types::MemberKind};
use aspis_names::client::{Failed, From, Namespace};
use aspis_names::resolve::{End, Error};
use aspis_startup_block::Systype;
use idl_rt::view::{Bytes, Str, Unknown};

use super::Times;
use crate::{Process, limit, opts, stay};

const GROUPS: &[Str<'static>] = &[Str::Borrowed("lookup"), Str::Borrowed("change")];

/// The directory that it makes.
const NAME: &[u8] = b"made-by-a";
const PATH: &[u8] = b"/made-by-a";

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.name = p.text("NAME");
    let calls = p.number("calls");
    assert_eq!(p.start.systype(), Some(Systype::Native), "the manifest's");
    let Some(mut names) = Namespace::new(p.start, p.caller, p.name, GROUPS) else {
        panic!("its namespace names a capability that isn't there");
    };

    let mut root = match names.open(b"/", From::Table, limit()) {
        Ok(d) => d,
        Err(e) => panic!("open /: {e:?}"),
    };
    let request = methods::make_directory::Request {
        name: Bytes::Borrowed(NAME),
        unknown_: Unknown::default(),
    };
    if let Err(e) = root.client.make_directory(&opts(), request) {
        panic!("make_directory: {e:?}");
    }
    drop(root);

    let (mut walks, mut opens, mut closes) = (Times::new(), Times::new(), Times::new());
    for _ in 0..calls {
        let found = match walks.of(|| names.walk(PATH, From::Table, true, limit())) {
            Ok(f) => f,
            Err(e) => panic!("walk: {e:?}"),
        };
        assert_eq!(
            (found.end, found.kind),
            (End::Directory, MemberKind::COLLECTION)
        );
        assert_eq!(&*found.path, PATH);
    }
    walks.say(p, "walk");
    for _ in 0..calls {
        let there = match opens.of(|| names.open(PATH, From::Table, limit())) {
            Ok(d) => d,
            Err(e) => panic!("open: {e:?}"),
        };
        assert_eq!(&*there.path, PATH);
        closes.of(|| drop(there));
    }
    opens.say(p, "open");
    closes.say(p, "close");

    let nothing = names.walk(b"/made-by-nobody", From::Table, true, limit());
    assert_eq!(nothing, Err(Failed::Path(Error::NoSuchName)));
    say!(p, "the name service answered as it should");
    p.ready();
    stay()
}
