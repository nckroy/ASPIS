// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which page a run got by the route `slot_key`, in a test build alone.
//!
//! **The program doesn't use that page yet** (ADR 0097, rule 6), so nothing
//! else would show that the root server gave a run the storage server's page
//! instead, or this one to write. The boot test wants [`check`]'s good line
//! once for each run (`slot_key` in `xtask/src/boot_test.rs`).
//!
//! **It reads the page's first 16 octets,** which have no key, and maps the
//! page only for that.
//!
//! Once the slot is sealed, the program itself reads the page, and says what
//! is wrong with it. That it can't write there is still for this to show.

use aspis_driver::Process;
use aspis_interfaces::aspis::kernel::memory::v1::errors::Error;
use aspis_log::fixed;
use aspis_rt::kernel::Memory;
use aspis_rt::window::{Area, Rw, Shared, WindowError};
use idl_rt::error::ErrorKind;
use idl_rt::kernel::Slot;

use crate::record::LOG;

/// What the page begins with: whose it is, the version, and the flags, of
/// which only "the present key is there" is set (`crates/seal/src/page.rs`).
/// The storage server's begins with `ASPISDSK`.
const HEAD: [u8; 16] = *b"ASPISKEY\x01\x00\x01\x00\x00\x00\x00\x00";

/// Looks at the page, if the run got one, and says what it is. The root
/// server says when it got none.
///
/// It allocates nothing: the first arena is S's ([`crate::setup`]).
pub fn check(p: &mut Process<'_, '_>) {
    let Some(page) = p.start.cap("slot_key") else {
        return;
    };
    let page = Memory::from(Slot(page));
    let Some(area) = cant_write(p.addresses(1), page) else {
        fixed!(LOG, ERROR, "slot_key: the page isn't to read only");
        return;
    };
    if is_own(area, page) {
        fixed!(LOG, NOTICE, "slot_key: this service's page, to read only");
    } else {
        fixed!(LOG, ERROR, "slot_key: the page isn't this service's");
    }
}

/// Whether the kernel refuses to map the page to write, for want of the
/// right. Then the addresses come back, with nothing there.
fn cant_write(area: Area, page: Memory) -> Option<Area> {
    match Rw::map_in(area, page, 0) {
        Ok(window) => {
            // The page isn't to stay mapped, and the answer is no already.
            let _ = window.unmap();
            None
        }
        Err((area, WindowError::Map(e))) => {
            matches!(e.kind, ErrorKind::App(Error::MissingRight(_))).then_some(area)
        }
        Err(_) => None,
    }
}

/// Whether the page is the key service's, with a key.
fn is_own(area: Area, page: Memory) -> bool {
    let Ok(window) = Shared::map_in(area, page, 0) else {
        return false;
    };
    let mut head = [0; HEAD.len()];
    let was_read = window.read(0, &mut head);
    let is_gone = window.unmap().is_ok();
    was_read && is_gone && head == HEAD
}
