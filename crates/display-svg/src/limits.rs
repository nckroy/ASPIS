// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every number of the surfaces, in one place, each with its reason.
//!
//! **The budgets are measured** in QEMU on the development machine, with `cargo
//! xtask boot-test screen-times`, and the numbers are beside them. No test there
//! judges them. The rates are chosen. Nothing else depends on their values, but
//! for the assertions here.
//!
//! What one document may hold (elements, levels, text, the work to draw it
//! once) is the document's own to limit.

use aspis_input::system::{self, Means, Row};
use aspis_interfaces::aspis::{
    screen::v1::{
        consts as screen,
        types::{Chord, Modifiers},
    },
    surface::v1::consts as surface,
};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

// ---- How many ------------------------------------------------------------

/// Most surfaces at one time: 16 windows, the root, the console and a pad, and
/// room for more windows.
pub const SURFACES: usize = screen::MAX_SURFACES as usize;
/// Most that the window manager can make. One is kept for the console, which
/// the server makes itself.
pub const MADE: usize = SURFACES - 1;
/// Most roots, and most pads, at one time. There is one screen, and one person
/// types one passphrase.
pub const OF_ONE_KIND: usize = 1;
/// Most pixels of a side: four times the largest screen there is today
/// (1024 by 768). In 1/4096 of a pixel it is far below what an `i32` holds.
pub const SIDE: u32 = screen::MAX_SIDE;
/// Most events that wait at a surface: some seconds of fast typing.
pub const EVENTS: usize = surface::MAX_EVENTS as usize;
/// Most keys that the window manager keeps for itself.
pub const CHORDS: usize = screen::MAX_CHORDS as usize;
/// Most keys that count as held at one time: three times a person's fingers.
/// Past it the one held longest is let go of.
pub const HELD: usize = 32;
/// Most pointer events that wait to be matched with an element. Moves are
/// merged, so these are clicks, and turns of the wheel, while the studio does
/// one piece of work.
pub const POINTS: usize = 32;

// ---- Memory --------------------------------------------------------------

/// Most octets of one batch.
pub const BATCH: usize = surface::MAX_OPERATIONS as usize;
/// Most octets of a text to measure.
pub const MEASURED: usize = surface::MAX_MEASURED as usize;

/// Most octets of all documents together. A server whose heap is full ends,
/// and every window with it, so this is counted before memory is taken.
pub const MEMORY: usize = 8 * MIB;
/// The window manager's part of it, which no client can use.
pub const MANAGER_MEMORY: usize = 4 * MIB;
/// Most octets of one client's documents together.
pub const CLIENT_MEMORY: usize = 2 * MIB;
/// What each surface may have whatever the others use, so that two clients at
/// their bound don't keep a third from drawing at all. An empty document must
/// take less.
pub const SET_ASIDE: usize = 32 * KIB;
/// What all clients share, beyond what is set aside.
pub const SHARED_MEMORY: usize = MEMORY - MANAGER_MEMORY - MADE * SET_ASIDE;

const _: () = assert!(SHARED_MEMORY >= CLIENT_MEMORY && CLIENT_MEMORY >= MADE * SET_ASIDE);

/// Most records of the log ring that the console's text takes in one turn. Each
/// is a call to the kernel, and keys wait for it.
pub const CONSOLE_RECORDS: usize = 64;

/// Most octets of the console's document, on top of [`MEMORY`], so that no
/// client keeps the log from the screen, nor the log a client. Its text on a
/// screen of [`SIDE`] by [`SIDE`] pixels has at most 0.6 MiB.
pub const CONSOLE_MEMORY: usize = MIB;

/// What a document may take beyond that while a batch is checked: what the
/// batch replaces is there until it is kept, and with it the way back. One
/// batch is checked at a time, so this counts once. A batch that replaces a
/// client's whole memory fits.
pub const WAY_BACK: usize = 2 * MIB;

const _: () = assert!(WAY_BACK >= CLIENT_MEMORY);

/// Batches wait beside the documents, one for each surface: a client whose
/// document is as large as it may be must still be able to make it smaller.
/// So this comes on top of [`MEMORY`].
pub const WAITING: usize = SURFACES * BATCH;

// ---- Pictures ------------------------------------------------------------
//
// They are counted before memory is taken, so that the window manager hears
// that one is too many when it asks, and nothing fails later. Each surface has
// two (`Easel`), at 4 octets for a pixel.

/// Most pixels of all windows together: eight screens of 1024 by 768. With two
/// pictures each that is 48 MiB. A larger number costs 8 octets for each pixel
/// in the program's memory, and nothing else.
pub const PIXELS: u32 = 6_291_456;
/// Most pixels of the pad, and of the console: the screen's, or these if that
/// has fewer. A larger screen costs 24 octets for each pixel more, with the
/// root's. Each has a part of its own, so that windows never keep the window
/// manager from its pad.
pub const SCREEN_PIXELS: u32 = 786_432;

// ---- The program's heap ---------------------------------------------------
//
// Each of its threads has an arena, whose blocks the others may free. A server
// whose arena is full ends, so all have room for every limit reached at
// once. `fuzz/gate/tests/display_svg_heap.rs` runs that in arenas of these
// sizes.

/// The arena of the thread that draws: the pictures, the documents with a way
/// back, the letters' tools and the lists. It has room for the largest screen of
/// a virtio GPU's driver, 1920 by 1200 (C48), where all of that takes up to 113
/// MiB; at 1024 by 768 it is 78. A page that is never written costs nobody
/// anything, and the program's row says how many a run may have.
pub const DRAWING_HEAP: usize = 120 * MIB;
/// The arena of the thread that takes keys: the batches and texts that wait,
/// which the other thread frees, the places for events, the console's text, and
/// 0.2 MiB of the tables that the program serves with.
pub const KEYS_HEAP: usize = 4 * MIB;
/// The arena of the thread that fetches letters. The outlines stay in it
/// (`aspis_text::limits::OUTLINES`), and beside them there is one block that is
/// being read, and those on their way, each of up to 0.6 MiB.
pub const FONTS_HEAP: usize = 16 * MIB;

// ---- Drawing -------------------------------------------------------------
//
// In units of work (`aspis_svg::work`). A unit is the same on every machine, so
// that tests are too. In QEMU on the development machine a unit takes 5 to 9
// microseconds of processor time, and with the thread's share of 35% some 14 to
// 26 on the clock. So a round in which everybody uses up all of it, 34,000
// units, takes half a second to a second there.
//
// With its check, the copies and the frame, a letter typed into a row of 128 is
// 20 units, a row of text 25, and a window of 1024 by 700 full of text that
// scrolls by a line 310 to 350. It was some 1,400 before what only moves was
// moved.
//
// The attention key waits for the turn under way, then for the root document
// with the pad, 730 units, and then for the driver. When it is quiet that takes
// 6 to 28 ms, or 51 at the most. Among the dearest clients it takes 95 to 115 ms
// on a calm machine and 129 to 132 on one that does other work, or 202, so the
// goal of 100 ms is missed there. Of that the turn under way, mostly the check of
// a batch, is 45 ms on average, and no smaller budget makes it shorter, since a
// check is done in one piece.

/// Work between two looks at what waits. A click and the check of a batch wait
/// no longer than that and one largest piece (`aspis_svg::work::LARGEST`).
pub const PIECE: u32 = 1_000;
/// The root document's part of a round. It puts all pictures together.
pub const ROOT_BUDGET: u32 = 16_000;
/// The pad's.
pub const PAD_BUDGET: u32 = 4_000;
/// The console's. All of its text on a screen of 1024 by 768 takes 1,757 with
/// the frame (`a_full_screen_fits_a_round` in `tests/console.rs`), so it needs
/// most of this whenever it scrolls.
pub const CONSOLE_BUDGET: u32 = 2_000;
/// One client's, for all its surfaces together, their checks among it.
pub const CLIENT_BUDGET: u32 = 2_000;
/// The drawing of all clients together. What the root and the pad don't use
/// isn't given to them: then a round would take longer just when a pad comes
/// up.
pub const CLIENTS_BUDGET: u32 = 8_000;
/// The checks and texts of all clients together. It is apart from their
/// drawing, so that whoever sends the dearest batches keeps nobody from being
/// drawn, and whoever is dear to draw keeps nobody from an answer. The dearest
/// batch takes half of it if it is kept, and all of it if it is refused, since
/// all has to be worked out once more then.
pub const CHECKS_BUDGET: u32 = 4_000;
/// How many of a document's steps (`Price::steps`) count as a unit. On the
/// development machine, in the profile `user`, so many steps of the dearest
/// batch take 1.0 microsecond, and a unit of drawing half-clear rectangles over
/// a whole screen 2.0 (`how_long_a_unit_takes` in `tests/dear.rs`). So a check
/// is counted rather too high than too low. With typed operations the two had
/// the same proportion: 1.2 and 3.0, on a busier machine.
pub const STEPS_OF_A_UNIT: u64 = 128;
/// How many octets of a batch count as a step, for whoever reads them. A path
/// that fills a batch takes 2.9 nanoseconds for an octet there, and a step 8 to
/// 10 (`how_long_it_takes_to_read_a_batch` in `tests/dear.rs`). So the longest
/// batch is 171 units, beside what its operations are.
pub const OCTETS_OF_A_STEP: usize = 3;

/// How many clients a round draws at least, if as many wait and none of them
/// owes anything. What one takes beyond its own budget is no part of
/// [`CLIENTS_BUDGET`].
pub const CLIENTS_A_ROUND: usize = (CLIENTS_BUDGET / CLIENT_BUDGET) as usize;

const _: () = assert!(
    CLIENTS_A_ROUND >= 1
        && PIECE <= PAD_BUDGET
        && PIECE <= CONSOLE_BUDGET
        && PIECE <= ROOT_BUDGET
        && PIECE <= CLIENT_BUDGET
        && CLIENTS_BUDGET.is_multiple_of(CLIENT_BUDGET)
);

// ---- Rates ---------------------------------------------------------------

/// Nanoseconds in a second, which is how time is counted here.
pub const SECOND: u64 = 1_000_000_000;

/// How long the desk waits for the window manager to come back before it says
/// that it doesn't. A new run that the root server starts opens the screen long
/// before, also on a slow host.
pub const GONE_AFTER: u64 = 30 * SECOND;

/// How often something may be done, for each surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// It divides [`SECOND`], so that no time is lost to rounding.
    pub per_second: u32,
    /// At once, after a while without any.
    pub burst: u32,
}

impl Rate {
    /// How long one takes, in nanoseconds.
    pub const fn each(self) -> u64 {
        SECOND / self.per_second as u64
    }

    const fn whole(self) -> bool {
        self.burst > 0 && SECOND.is_multiple_of(self.per_second as u64)
    }
}

/// Changes: twice as many as a screen shows, and a second's typing at once.
pub const CHANGES: Rate = Rate {
    per_second: 125,
    burst: 32,
};
/// Octets of operations: two of the longest batches at once, then one about
/// every 66 ms.
pub const OCTETS: Rate = Rate {
    per_second: 1_000_000,
    burst: 2 * BATCH as u32,
};
/// Texts to measure: a screen full of lines at once.
pub const MEASURES: Rate = Rate {
    per_second: 250,
    burst: 64,
};

/// New places of the text cursor, for each of which there is a frame: as many
/// as changes, since most changes of a text move it.
pub const CURSORS: Rate = CHANGES;
/// Most pixels of a side of its block. The root document draws those anew, and
/// its holder doesn't pay for that. It is twice the largest letter there is.
pub const CURSOR_SIDE: u32 = surface::MAX_CURSOR_SIDE;

const _: () = assert!(CHANGES.whole() && OCTETS.whole() && MEASURES.whole());
const _: () = assert!(OCTETS.burst as usize >= BATCH);

/// What a client waits that found the server's memory short, in nanoseconds.
/// The limits are there so that it never is.
pub const SHORT_OF_MEMORY: u64 = SECOND / 100;

// ---- Keys ----------------------------------------------------------------

/// The attention key: F12, whatever modifiers are held, so that one which is
/// stuck keeps nobody from the login. No interface can change it. It is matched
/// by the key's usage, never by a text. The one table of the system's keys says
/// which it is ([`system::KEYS`]).
pub const ATTENTION: Chord = Chord {
    modifiers: Modifiers(0),
    usage: attention(system::KEYS),
};

/// The one key that means attention. A table with none, or with more than one,
/// doesn't build.
const fn attention(mut rows: &[Row]) -> u32 {
    let mut found = 0;
    while let [row, rest @ ..] = rows {
        if matches!(row.means, Means::Attention) {
            assert!(found == 0, "one row is the attention key's");
            assert!(row.first.id() == row.last.id(), "and it has one key");
            found = (row.first.page() as u32) << 16 | row.first.id() as u32;
        }
        rows = rest;
    }
    assert!(found != 0, "there is an attention key");
    found
}
