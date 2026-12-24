// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every number of the surfaces, in one place, each with its reason.
//!
//! **The budgets and the rates are guesses** until Display SVG draws on a real
//! screen (steps D2 and D3 of C45a) and they are measured. Nothing else depends
//! on their values, but for the assertions here.
//!
//! What one document may hold (elements, levels, text, the work to draw it
//! once) is the document's own to limit.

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

/// Batches wait beside the documents, one for each surface: a client whose
/// document is as large as it may be must still be able to make it smaller.
/// So this comes on top of [`MEMORY`].
pub const WAITING: usize = SURFACES * BATCH;

// ---- Drawing -------------------------------------------------------------
//
// In units of work (`Document::paint`). A unit is the same on every machine,
// so that tests are too, and D3 chooses the numbers so that a frame takes no
// longer than it may on the slowest one.

/// Most work between two looks at what waits. A click and the check of a batch
/// wait no longer than that.
pub const PIECE: u32 = 1_000;
/// The root document's part of a frame.
pub const ROOT_BUDGET: u32 = 16_000;
/// The pad's.
pub const PAD_BUDGET: u32 = 8_000;
/// One client's, for all its surfaces together.
pub const CLIENT_BUDGET: u32 = 8_000;
/// All clients' together. What the root and the pad don't use isn't given to
/// them: then a frame would take longer just when a pad comes up.
pub const CLIENTS_BUDGET: u32 = 40_000;

/// How many clients a frame serves at least, if as many wait.
pub const CLIENTS_A_FRAME: usize = (CLIENTS_BUDGET / CLIENT_BUDGET) as usize;

const _: () = assert!(
    CLIENTS_A_FRAME >= 1
        && PIECE <= PAD_BUDGET
        && PIECE <= ROOT_BUDGET
        && PIECE <= CLIENT_BUDGET
        && CLIENTS_BUDGET.is_multiple_of(CLIENT_BUDGET)
);

// ---- Rates ---------------------------------------------------------------

/// Nanoseconds in a second, which is how time is counted here.
pub const SECOND: u64 = 1_000_000_000;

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

const _: () = assert!(CHANGES.whole() && OCTETS.whole() && MEASURES.whole());
const _: () = assert!(OCTETS.burst as usize >= BATCH);

/// What a client waits that found the server's memory short, in nanoseconds.
/// The limits are there so that it never is.
pub const SHORT_OF_MEMORY: u64 = SECOND / 100;

// ---- Keys ----------------------------------------------------------------

/// The attention key: F12, whatever modifiers are held, so that one which is
/// stuck keeps nobody from the login. No interface can change it. It is matched
/// by the key's usage, never by a text.
pub const ATTENTION: Chord = Chord {
    modifiers: Modifiers(0),
    // F12 on the page of the keyboard (HID Usage Tables, 0x07).
    usage: 0x0007_0045,
};
