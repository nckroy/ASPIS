// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Looks at the boot's objects that routes give it: which there are, and
//! that it can do no more with each than it needs. It also uses the whole of
//! the capability table that its manifest entry gives it.

use aspis_rt::interfaces::{eventcount::v1 as eventcount, memory::v1 as memory};
use aspis_rt::kernel::{Eventcount, Memory};
use aspis_rt::untyped::Object;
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

/// Takes every free slot of the table, uses the last one, and gives them all
/// back. Returns how many slots the table has.
fn table(p: &mut Process<'_, '_>) -> u64 {
    let own = p.start.block.self_;
    let slots = 1 << own.radix;
    let free = p.caller.space.available();
    let mut last = None;
    for _ in 0..free {
        last = p.caller.space.alloc().or(last);
    }
    assert_eq!(p.caller.space.available(), 0);
    let Some(last) = last else {
        panic!("no free slot");
    };
    assert_eq!(last.address, slots - 1, "the table's last slot");
    if let Err(e) = p.start.untyped.retype(Object::Eventcount, 1, &last) {
        panic!("can't make an object in the last slot: {e:?}");
    }
    let made = Eventcount::from(Slot(last.address));
    assert!(eventcount::Calls::advance(&made).is_ok_and(|n| n == 1));
    p.caller.space.discard(&p.caller.kernel, last);
    for a in slots - free..slots - 1 {
        match p.start.slot(a) {
            Some(s) => p.caller.space.free(s),
            None => panic!("no slot {a}"),
        }
    }
    assert_eq!(p.caller.space.available(), free);
    slots
}

/// How many font files the image has, and their octets. Each is what the build
/// put there.
fn fonts(octets: &[u8]) -> (usize, usize) {
    // The object is whole pages. The image is as long as its header says.
    let image = match initfs::Image::parse(octets) {
        Err(initfs::Error::LengthMismatch { declared, .. }) => {
            let len = usize::try_from(declared).unwrap_or(usize::MAX);
            initfs::Image::parse(octets.get(..len).unwrap_or(octets))
        }
        r => r,
    };
    let image = match image {
        Ok(i) => i,
        Err(e) => panic!("the initial image: {e:?}"),
    };
    let all = image.entries().filter(|e| e.name.ends_with(".ttf"));
    all.fold((0, 0), |(n, sum), e| {
        assert!(e.kind == initfs::Kind::Data && e.verify(), "{}", e.name);
        (n + 1, sum + e.data.len())
    })
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    // Nothing has taken a slot yet, so the free ones are the last ones.
    let table = table(p);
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
        "tree {tree}, information {information}, screen {}, seed {seed}, table {table}",
        screen.is_some()
    );
    let mut files = (0, 0);
    if read_only(p, "image", |o| {
        files = fonts(o);
        true
    }) {
        let (n, octets) = files;
        say!(p, "{n} font files in the image, {octets} octets");
    }
    p.ready();
    stay()
}
