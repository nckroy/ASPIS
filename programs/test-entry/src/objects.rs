// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Looks at the boot's objects that routes give it: which there are, and
//! that it can do no more with each than it needs.

use aspis_rt::interfaces::memory::v1 as memory;
use aspis_rt::kernel::Memory;
use aspis_rt::window::{Ro, Rw};
use idl_rt::kernel::Slot;

use crate::{Process, stay};

/// What a device tree starts with.
const TREE: [u8; 4] = 0xd00d_feed_u32.to_be_bytes();

/// The object behind a route, and its pages, if this machine has it.
fn object(p: &Process<'_, '_>, name: &str) -> Option<(Memory, u64)> {
    let object = Memory::from(Slot(p.start.cap(name)?));
    match memory::Calls::info(&object) {
        Ok(i) => Some((object, i.pages)),
        Err(e) => panic!("{name}: {e:?}"),
    }
}

/// Checks an object that is only to be read, and calls `f` with its octets.
fn read_only(p: &mut Process<'_, '_>, name: &str, f: impl FnOnce(&[u8]) -> bool) -> bool {
    let Some((object, pages)) = object(p, name) else {
        return false;
    };
    let writable = Rw::map_in(p.addresses(pages), object, 0);
    assert!(writable.is_err(), "{name} can be written to");
    match Ro::map_in(p.addresses(pages), object, 0) {
        Ok(there) => assert!(f(there.bytes()), "{name} isn't what it should be"),
        Err((_, e)) => panic!("can't map {name}: {e:?}"),
    }
    true
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let tree = read_only(p, "tree", |o| o.starts_with(&TREE));
    // The kernel's arguments are in it, and those of this test among them.
    let argument = b"test.boot";
    let information = read_only(p, "information", |o| {
        o.windows(argument.len()).any(|w| w == argument)
    });
    let screen = object(p, "screen").map(|(object, pages)| {
        let last = pages.saturating_sub(1);
        match Rw::map_in(p.addresses(1), object, last) {
            Ok(there) => assert!(there.write_word(0, 0), "the screen's last page"),
            Err((_, e)) => panic!("can't map the screen: {e:?}"),
        }
    });
    // Nobody reads it but who it is for.
    let seed = object(p, "seed").is_some();
    say!(
        p,
        "tree {tree}, information {information}, screen {}, seed {seed}",
        screen.is_some()
    );
    p.ready();
    stay()
}
