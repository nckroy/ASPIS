// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The page on which the root server tells the memory server what it has: its
//! settings, the core that it runs on, which no capability of its own tells
//! it, and where the originals in its keep node lie in physical memory, which
//! nobody else can learn (ADR 0073, rule 5; ADR 0074, rule 2).
//!
//! It is the first page of the memory server's keep memory. The root server
//! writes it before the start, while nobody else has it mapped. It is of
//! 512 words of 64 bits, the low octet first:
//!
//! | Word | What |
//! |---|---|
//! | 0 | [`VERSION`], written last |
//! | 1 to 5 | the settings, in [`Wanted`]'s order |
//! | 6 | how many originals there are |
//! | 7 | the core of the server's share, counted among those online |
//! | 8 to 263 | an original each: the one at place 0 of the keep node first |
//! | the rest | not read |
//!
//! An original's word is its address, whose low 12 bits are 0, with its size
//! as a power of two in bits 0 to 5, and bit 6 when it was used. Bits 7 to
//! 11 are 0. The originals lie one after the other: no two overlap, and each
//! lies above the one before it.
//!
//! **A page that breaks a rule is a bug** of one of the two programs, so the
//! server doesn't start with it ([`Bad`]). It takes nothing from the page on
//! trust that could make it lend one memory twice.

use crate::pieces::{MAX_BITS, MIN_BITS, ORIGINALS};
use crate::settings::{BadSetting, Settings, Wanted};

/// The page's length.
pub const PAGE: u64 = 4096;

/// The format's version. The high half says what the page is.
pub const VERSION: u64 = 0x6d65_6d6f_0000_0001;

const SETTINGS: u64 = 1;
const COUNT: u64 = 6;
const CORE: u64 = 7;
const FIRST: u64 = 8;
const _: () = assert!((FIRST + ORIGINALS as u64) * 8 <= PAGE);

const BITS: u64 = 0x3f;
const USED: u64 = 1 << 6;
/// What is below an original's address.
const LOW: u64 = (1 << MIN_BITS) - 1;
/// Physical addresses have at most this many bits.
const ADDRESS_BITS: u32 = 48;

/// An original of the node's memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    pub base: u64,
    pub bits: u8,
    /// Something was made from it once, so it is to be reset before it is
    /// given away or carved from its start.
    pub used: bool,
}

/// What is wrong with the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// It isn't mapped as far as it is read.
    Unread,
    /// It is of another version, or was never written.
    Version(u64),
    /// This setting is out of its range.
    Setting(BadSetting),
    /// A setting's word holds more than 32 bits, or the core's more than 16.
    Word(u64),
    /// More originals than there are places for.
    Count(u64),
    /// This original's size, its address or its other bits.
    Original(usize),
    /// This original isn't above the one before it.
    Order(usize),
}

/// The page, read and checked.
#[derive(Clone, Copy, Debug)]
pub struct Handover {
    pub settings: Settings,
    /// The core that the server has its share of, counted among those online,
    /// as `aspis.manager`'s `configure` takes it.
    pub core: u16,
    originals: [Kept; ORIGINALS],
    count: usize,
}

impl Handover {
    /// The originals, by their places in the keep node.
    pub fn originals(&self) -> &[Kept] {
        self.originals.get(..self.count).unwrap_or(&[])
    }

    /// Reads the page. `word` gives the 64-bit word at an octet offset.
    pub fn read(word: impl Fn(u64) -> Option<u64>) -> Result<Handover, Bad> {
        let word = |n: u64| word(n * 8).ok_or(Bad::Unread);
        let version = word(0)?;
        if version != VERSION {
            return Err(Bad::Version(version));
        }
        let setting = |n: u64| {
            let n = SETTINGS + n;
            u32::try_from(word(n)?).map_err(|_| Bad::Word(n))
        };
        let wanted = Wanted {
            low_watermark_pages: setting(0)?,
            reclaim_within_ms: setting(1)?,
            pressure_wait_ms: setting(2)?,
            pager_within_ms: setting(3)?,
            lending_batch_pages: setting(4)?,
        };
        let settings = Settings::new(wanted).map_err(Bad::Setting)?;
        let core = u16::try_from(word(CORE)?).map_err(|_| Bad::Word(CORE))?;
        let n = word(COUNT)?;
        let count = usize::try_from(n).unwrap_or(usize::MAX);
        let mut originals = [Kept::default(); ORIGINALS];
        let places = originals.get_mut(..count).ok_or(Bad::Count(n))?;
        let mut end = 0;
        for (k, to) in places.iter_mut().enumerate() {
            let kept = unpack(word(FIRST + k as u64)?).ok_or(Bad::Original(k))?;
            if kept.base < end {
                return Err(Bad::Order(k));
            }
            end = kept.base + (1 << kept.bits);
            *to = kept;
        }
        Ok(Handover {
            settings,
            core,
            originals,
            count,
        })
    }
}

/// None for one that no page may have.
fn pack(k: Kept) -> Option<u64> {
    let word = k.base | u64::from(k.bits) | if k.used { USED } else { 0 };
    (unpack(word) == Some(k)).then_some(word)
}

fn unpack(word: u64) -> Option<Kept> {
    let k = Kept {
        base: word & !LOW,
        bits: (word & BITS) as u8,
        used: word & USED != 0,
    };
    let good = word & LOW & !(BITS | USED) == 0
        && (MIN_BITS..=MAX_BITS).contains(&k.bits)
        && k.base.is_multiple_of(1 << k.bits)
        && k.base <= (1 << ADDRESS_BITS) - (1 << k.bits);
    good.then_some(k)
}

/// Why the page wasn't written. It is no page then: its version is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotWritten {
    /// It isn't mapped, or not to write.
    Refused,
    /// There are more originals than places in the keep node.
    TooMany,
    /// This one isn't one that a page may have, or isn't above the one
    /// before it.
    Original(usize),
}

/// Writes the page, for the originals at places 0, 1 and so on of the keep
/// node. `put` writes a 64-bit word at an octet offset, and says whether it
/// did. The settings go down as they are: the reader checks them. Returns
/// how many originals there are.
pub fn write(
    settings: &Wanted,
    core: u16,
    originals: impl IntoIterator<Item = Kept>,
    mut put: impl FnMut(u64, u64) -> bool,
) -> Result<usize, NotWritten> {
    let mut put = |n: u64, word: u64| put(n * 8, word).then_some(()).ok_or(NotWritten::Refused);
    put(0, 0)?;
    let words = [
        settings.low_watermark_pages,
        settings.reclaim_within_ms,
        settings.pressure_wait_ms,
        settings.pager_within_ms,
        settings.lending_batch_pages,
    ];
    for (n, w) in (SETTINGS..).zip(words) {
        put(n, w.into())?;
    }
    let (mut count, mut end) = (0, 0);
    for k in originals {
        if count >= ORIGINALS {
            return Err(NotWritten::TooMany);
        }
        let word = pack(k).filter(|_| k.base >= end);
        put(
            FIRST + count as u64,
            word.ok_or(NotWritten::Original(count))?,
        )?;
        end = k.base + (1 << k.bits);
        count += 1;
    }
    put(COUNT, count as u64)?;
    put(CORE, core.into())?;
    put(0, VERSION)?;
    Ok(count)
}
