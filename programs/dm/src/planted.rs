// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a test build has for the runs that search the machine's memory for what
//! somebody typed (`xtask/src/typed.rs`): keys and letters that no run types, which
//! the search must find, and a way to leave out the wiping, so that a run can show
//! that the search finds what isn't wiped.
//!
//! And for the runs in which people load fonts a text in a font of theirs
//! ([`sample`]).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

use alloc::vec::Vec;

use aspis_dm::look::{INK, SIZE};
use aspis_driver::Process;
use aspis_raster::Num;
use aspis_svg::{
    Attribute, Families, FontFamily, Generic, Handle, Ink, Kind, List, Op, ROOT, WhiteSpace,
};

/// The press of a key that no run types, in each form that an event has on its
/// way, and letters that no run types. The run that searches the memory must find
/// them, or its search is no good (`xtask/src/typed.rs`).
#[rustfmt::skip]
static PLANTED: [&[u8]; 9] = [
    &[0x01, 0x00, 0xbf, 0x00, 0x01, 0x00, 0x00, 0x00],
    &[0x00, 0x07, 0x00, 0x70, 0x00, 0x00, 0x00, 0x01],
    &[0x01, 0x00, 0x00, 0x00, 0x07, 0x00, 0x70, 0x00],
    &[0x07, 0x00, 0x70, 0x00, 0x01, 0x00, 0x00, 0x00],
    &[0x07, 0x00, 0x70, 0x00, 0x00, 0x20],
    &[0x70, 0x00, 0x07, 0x00, 0x20, 0x01, 0x00],
    &[0x70, 0x00, 0x07, 0x00, 0x01, 0x20],
    &[0x00, 0x07, 0x00, 0x70, 0x01, 0x20, 0x00, 0x00, 0x00, 0x01],
    b"7@planted",
];
static PLANTED_CHARS: [char; 9] = ['7', '@', 'p', 'l', 'a', 'n', 't', 'e', 'd'];

/// Has all of it stay in the program, by reading it.
pub fn keep() {
    core::hint::black_box((&PLANTED, &PLANTED_CHARS));
}

/// Whether what was typed is left where it was.
static LEAVES: AtomicBool = AtomicBool::new(false);

/// The kernel's argument `root.dm.wipes=0` asks for it, before any key comes.
pub fn asked(p: &Process<'_, '_>) {
    LEAVES.store(p.text("wipes") == "0", Relaxed);
    SAMPLES.store(!p.text("sample").is_empty(), Relaxed);
}

/// Whether dm leaves what was typed. No other run does.
pub fn leaves() -> bool {
    LEAVES.load(Relaxed)
}

/// The kernel's argument `root.dm.sample=1` asks for a text in the middle of the
/// bar that names a font, as any document may, and then `monospace`. Nobody else
/// does that on a node where people log in. It stays as it is while the font comes,
/// changes and goes. `xtask/src/font_text.rs` has the same family.
static SAMPLES: AtomicBool = AtomicBool::new(false);
const FAMILY: &str = "Blocks";
const SAMPLE: &str = "Fonts come and go";
/// A number that no element of dm's has, and where the text is.
const ELEMENT: Handle = 0x0fff_ffff;
const AT: (i32, i32) = (430, 20);
/// The document that has it.
static DOCUMENT: AtomicU64 = AtomicU64::new(u64::MAX);

/// dm's own document was made.
pub fn is_root(surface: u64) {
    DOCUMENT.store(surface, Relaxed);
}

/// The operations of a change, with the text above all that is there.
pub fn sample<'a>(surface: u64, number: u64, ops: &[Op<'a>]) -> Vec<Op<'a>> {
    let mut all = Vec::from(ops);
    if !SAMPLES.load(Relaxed) || DOCUMENT.load(Relaxed) != surface {
        return all;
    }
    const WISH: Families<'_> = Families {
        names: List::new(&[FAMILY]),
        generic: Generic::Mono,
    };
    let element = ELEMENT;
    if number == 1 {
        let px = |n| Num::whole(n).unwrap_or(Num::ZERO);
        all.extend([
            Op::Families(List::new(&[WISH])),
            Op::Create {
                element,
                kind: Kind::Text,
            },
        ]);
        let set = [
            Attribute::X(px(AT.0)),
            Attribute::Y(px(AT.1)),
            Attribute::Fill(Ink::Color(INK)),
            Attribute::FontSize(px(SIZE)),
            Attribute::WhiteSpace(WhiteSpace::Pre),
            Attribute::FontFamily(FontFamily::List(0)),
        ];
        all.extend(set.map(|value| Op::Set { element, value }));
        all.push(Op::Text {
            element,
            text: SAMPLE,
        });
    }
    let is_above = |op: &Op<'_>| matches!(op, Op::Insert { into: ROOT, .. });
    if number == 1 || ops.iter().any(is_above) {
        all.push(Op::Insert {
            element,
            into: ROOT,
            before: None,
        });
    }
    all
}
