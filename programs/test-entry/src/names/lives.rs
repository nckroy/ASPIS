// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that lives through each restart of the name service, which `kept`
//! beside it doesn't: its grant is without `restart_with` (C23b; ADR 0078,
//! rule 11). It makes a directory with a name in it, or finds those that the
//! last boot left. Then it looks for the name again and again. When its
//! session has ended with the service, it binds with the same grant, and must
//! find the name with the same object.

use aspis_interfaces::aspis::directory::v1::{methods, types};
use idl_rt::view::Bytes;

use super::kept::{AGAIN_MS, BESIDE, ENDED, LATER, Names, TRIES};
use super::script::Path;
use super::{Dir, link, make_directory, u, why};
use crate::{Process, opts, sleep_ms, stay};

/// Its name, below [`BESIDE`], the path of that, and what is there.
const NAME: &[u8] = b"on";
const PATH: &[u8] = b"lives/on";
const OBJECT: [u8; 32] = [0x54; 32];

/// How often it looks, which is longer than any run.
const LOOKS: u32 = 10_000;

/// The object at [`PATH`].
fn look(root: &mut Dir<'_>) -> Result<Option<[u8; 32]>, &'static str> {
    let req = methods::walk::Request {
        path: Bytes::Borrowed(PATH),
        unknown_: u(),
    };
    match root.walk(&opts(), req).map_err(why)?.result {
        types::Walked::Entry(e) => Ok(e.object),
        other => panic!("its name leads to {other:?}"),
    }
}

/// Makes the directory and the name.
fn make(names: &mut Names<'_>) {
    assert_eq!(make_directory(&mut names.root, BESIDE), Ok(()));
    let dir = Path::new(&[BESIDE]).map(|dir| names.open(&dir));
    match dir {
        Some(Ok(mut dir)) => assert_eq!(link(&mut dir, NAME, OBJECT), Ok(())),
        other => panic!("its directory: {other:?}"),
    }
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let mut names = Names::new(p);
    match look(&mut names.root) {
        Ok(there) => {
            assert_eq!(there, Some(OBJECT));
            say!(p, "found its name from the last boot");
        }
        Err("no_such_entry") => {
            make(&mut names);
            say!(p, "made its name");
        }
        Err(e) => panic!("its name: {e}"),
    }
    p.ready();
    let mut restarts = 0;
    for _ in 0..LOOKS {
        sleep_ms(AGAIN_MS);
        match look(&mut names.root) {
            Ok(there) => assert_eq!(there, Some(OBJECT)),
            Err(ENDED) => {
                restarts += 1;
                names = Names::new(p);
                assert_eq!(after(&mut names), Ok(Some(OBJECT)), "after a restart");
                say!(p, "found its name after restart {restarts}");
            }
            Err(e) => panic!("its name: {e}"),
        }
    }
    stay()
}

/// The object, once the service can say it.
fn after(names: &mut Names<'_>) -> Result<Option<[u8; 32]>, &'static str> {
    for _ in 0..TRIES {
        match look(&mut names.root) {
            Err(LATER) => sleep_ms(AGAIN_MS),
            there => return there,
        }
    }
    Err(LATER)
}
