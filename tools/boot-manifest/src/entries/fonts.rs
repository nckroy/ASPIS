// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entry of the font service (C44a): it reads the font files of the initial
//! image when it starts, and answers which fonts there are and how their letters
//! look. **The files are there as Noto's release has them.** The build makes
//! nothing from them, so a font is read when the system runs, as one is that a
//! person loads.
//!
//! **No production table has it yet.** It comes with Display SVG, its only
//! client.
//!
//! **It gets nothing that a hostile font could use:** the initial image, which
//! holds no secret, the log, and a page of its own that outlives its runs, for
//! the file whose check ended one. Where people load fonts ([`loading`]) it has
//! three grants more: for its own objects in the store, for random bits, and to
//! read the font disk. It waits for none of their servers, so letters are on the
//! screen before the store is there, and without it.
//!
//! **What it adds to core 0** is [`shares::WHOLE_US`] of [`shares::PERIOD_US`],
//! 10%.

use aspis_devices::roles::role;
use aspis_display_svg::shares::FEWEST_CORES;
use aspis_fonts::service::ENDPOINT;
use aspis_fonts::shares::{self, CHECKS_PRIORITY, CORE, LIVENESS_MS, PRIORITY};
use aspis_fonts::shipped::FILES;
use aspis_interfaces::aspis::{
    block::v1 as block, entropy::v1 as randomness, font::v1 as font, sequence::v1 as sequence,
    store::v1 as store,
};
use aspis_object_id::well_known;

use super::{
    devices::{self, BLOCK},
    entropy::{ENTROPY, MAIN},
    storage::{STORAGE, STORE},
};
use crate::table::{Allowed, Entry, Resource, StopPhase, Thread, allows};

/// The entry, and its executable's name, which rule 47 of `aspis-boot`'s checks
/// knows.
pub const FONTS: &str = "fonts";
pub const FONT_SERVICE: &str = "font-service";

/// The pages that a run has from the start, 2 MiB, and the most that it may
/// borrow beside them: 8 MiB, and 36 where people load fonts. Its heap has 32, and
/// is used where outlines are kept, where a file is checked, and for the files that
/// were loaded (`programs/font-service/src/main.rs`).
const PAGES: u32 = 512;
const LIMIT: u32 = 2_048;
const LIMIT_LOADING: u32 = 9_216;
const READY_WITHIN_MS: u32 = 20_000;
/// It has nothing to save.
const STOPS_MS: u32 = 2_000;

/// The name of the grant on it at a client (`programs/display-svg/src/fonts.rs`).
pub const GRANT: &str = "fonts";

/// The font disk's driver.
pub const DISK: &str = "virtio-blk-1";
/// Its manager's number at the storage server: that of its interface.
const MANAGER: u32 = well_known::FONT as u32;

/// What a client may do there.
fn reads() -> Vec<Allowed<'static>> {
    vec![allows(font::ID, font::META.major, Some(&["read"]))]
}

/// The same entry with letters from the font service. **It never waits for that,**
/// neither at its start nor later, and goes on when it ends.
pub fn with_fonts(client: Entry) -> Entry {
    let client = client.grant(GRANT, FONTS, ENDPOINT, None, reads());
    client.start_without()
}

/// The font service. **It is ready before it has a font,** and says how far it
/// is. Whoever draws has letters of its own until then, and without the service.
/// If it ends it is started again. A node on which nobody draws leaves it out.
pub fn font_service() -> Entry {
    // The thread that answers is another one, which the first makes.
    let thread = Thread::on(CORE)
        .priority(CHECKS_PRIORITY)
        .max_priority(PRIORITY)
        .calls_at(CHECKS_PRIORITY);
    Entry::server(FONTS, FONT_SERVICE)
        .fewest_cores(FEWEST_CORES as u8)
        .thread(thread.budget_us(shares::WHOLE_US, shares::PERIOD_US))
        .serves_on_another_thread(ENDPOINT, PRIORITY)
        .image_data("image", &FILES)
        .route("log", Resource::LogWrite)
        .keep_pages(1)
        .pages(PAGES, LIMIT)
        .ready_within_ms(READY_WITHIN_MS)
        .may_be_late()
        .lifecycle()
        .liveness_ms(LIVENESS_MS)
        .stop_within_ms(STOPS_MS)
        .stops(StopPhase::Server)
}

/// The font service of a node on which people load fonts from a disk, which the
/// node keeps.
///
/// - **One grant on the storage server is for both of its interfaces:** the store
///   and the numbers of new objects.
/// - **It reads the font disk and can't write it.**
/// - If one of the three isn't there, nothing can be loaded, and the service says
///   why.
pub fn loading() -> Entry {
    font_service()
        .pages(PAGES, LIMIT_LOADING)
        .grant(
            "store",
            STORAGE,
            STORE,
            Some(MANAGER),
            vec![
                allows(store::ID, store::META.major, None),
                allows(sequence::ID, sequence::META.major, None),
            ],
        )
        .start_without()
        .grant(
            "entropy",
            ENTROPY,
            MAIN,
            None,
            vec![allows(
                randomness::ID,
                randomness::META.major,
                Some(&["draw"]),
            )],
        )
        .start_without()
        .grant(
            "disk",
            DISK,
            BLOCK,
            None,
            vec![allows(block::ID, block::META.major, Some(&["read"]))],
        )
        .start_without()
}

/// The driver of the font disk. It comes once the device manager has found that
/// disk, and a node without one goes on.
pub fn disk() -> Entry {
    devices::virtio_blk(DISK, role::BLK_1)
}
