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
//! the file whose check ended one. It has no grant at all.
//!
//! **What it adds to core 0** is [`shares::WHOLE_US`] of [`shares::PERIOD_US`],
//! 10%.

use aspis_display_svg::shares::FEWEST_CORES;
use aspis_fonts::service::ENDPOINT;
use aspis_fonts::shares::{self, CORE, LIVENESS_MS, PRIORITY};
use aspis_fonts::shipped::FILES;
use aspis_interfaces::aspis::font::v1 as font;

use crate::table::{Allowed, Entry, Resource, StopPhase, Thread, allows};

/// The entry, and its executable's name, which rule 45 of `aspis-boot`'s checks
/// knows.
pub const FONTS: &str = "fonts";
pub const FONT_SERVICE: &str = "font-service";

/// The pages that a run has from the start, 2 MiB, and the most that it may
/// borrow beside them: 8 MiB. Its heap is that large, and is used where outlines
/// are kept and where a file is checked (`programs/font-service/src/main.rs`).
const PAGES: u32 = 512;
const LIMIT: u32 = 2_048;
const READY_WITHIN_MS: u32 = 20_000;
/// It has nothing to save.
const STOPS_MS: u32 = 2_000;

/// The name of the grant on it at a client (`programs/display-svg/src/fonts.rs`).
pub const GRANT: &str = "fonts";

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
    let thread = Thread::on(CORE).priority(PRIORITY);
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
