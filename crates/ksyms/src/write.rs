// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The table's writer, for the build (`xtask`'s `ksyms` step), and the
//! rule that picks one symbol per address (kernel specification K68).
//!
//! The build reads `kernel.elf`'s symbols, keeps the functions and
//! assembly labels in the kernel's text, demangles their names, and hands
//! them to [`select`] and then [`write`]. Both are deterministic: the same
//! symbols give the same octets, whatever order they come in (ADR 0038,
//! rule 1).

use std::{string::String, vec::Vec};

use crate::{
    BUILD_ID_LEN, BUILD_ID_SHA3_256, ENTRY_SIZE, HEADER_SIZE, MAGIC, MAX_NAME, MAX_SIZE, VERSION,
    printable,
};

/// A symbol the build found, before [`select`] keeps one per address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// Its offset from the kernel's start.
    pub offset: u32,
    /// Its size, from the ELF symbol; 0 for an assembly label.
    pub size: u32,
    /// Its name, demangled.
    pub name: String,
    /// A function (`STT_FUNC`), rather than a label (`STT_NOTYPE`).
    pub function: bool,
    /// A global symbol, rather than a local one.
    pub global: bool,
}

/// A symbol the table holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    /// Its offset from the kernel's start.
    pub offset: u32,
    /// Its size; 0 for an assembly label, which runs to the next symbol.
    pub size: u32,
    /// Its name, demangled; [`write`] cuts it to 255 octets.
    pub name: String,
}

/// Why [`write`] refused to write a table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// A name with an octet that isn't printable ASCII.
    NotAscii(String),
    /// An empty name.
    EmptyName { offset: u32 },
    /// The symbols aren't sorted by offset, or two share one.
    Order { offset: u32 },
    /// A symbol that starts at or past the end of the text, or runs past
    /// it.
    Bounds { offset: u32 },
    /// The table would be larger than [`MAX_SIZE`].
    TooLarge(usize),
}

impl core::fmt::Display for WriteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WriteError::NotAscii(name) => write!(f, "a name that isn't printable ASCII: {name:?}"),
            WriteError::EmptyName { offset } => write!(f, "an empty name at +{offset:#x}"),
            WriteError::Order { offset } => {
                write!(f, "symbols out of order or repeated at +{offset:#x}")
            }
            WriteError::Bounds { offset } => {
                write!(f, "a symbol at +{offset:#x} outside the text")
            }
            WriteError::TooLarge(n) => {
                write!(f, "a table of {n} octets, over the {MAX_SIZE}-octet limit")
            }
        }
    }
}

impl std::error::Error for WriteError {}

/// Keeps one symbol per address, sorted by offset. Where several share an
/// address, the one kept is, in this order of preference: a function over
/// a label, a global symbol over a local one, the larger size, and then
/// the name that sorts first. So the result doesn't depend on the order
/// the candidates come in.
pub fn select(mut candidates: Vec<Candidate>) -> Vec<Symbol> {
    candidates.sort_by(|a, b| {
        a.offset
            .cmp(&b.offset)
            .then(b.function.cmp(&a.function))
            .then(b.global.cmp(&a.global))
            .then(b.size.cmp(&a.size))
            .then(a.name.cmp(&b.name))
    });
    candidates.dedup_by_key(|c| c.offset);
    candidates
        .into_iter()
        .map(|c| Symbol {
            offset: c.offset,
            size: c.size,
            name: c.name,
        })
        .collect()
}

/// `name` as the table stores it: refused unless it is printable ASCII,
/// and cut to 255 octets, the last three `...`, if it is longer.
pub fn fit_name(name: &str) -> Result<String, WriteError> {
    if !printable(name.as_bytes()) {
        return Err(WriteError::NotAscii(name.into()));
    }
    if name.len() <= MAX_NAME {
        return Ok(name.into());
    }
    // ASCII, so every octet boundary is a character boundary.
    let mut cut = String::from(name.get(..MAX_NAME.saturating_sub(3)).unwrap_or_default());
    cut.push_str("...");
    Ok(cut)
}

/// Writes the table: `symbols`, sorted by offset with no offset twice, as
/// [`select`] returns them; `text_end`, the end of the kernel's text as an
/// offset; and the build ID, SHA3-256 of `kernel.elf`.
pub fn write(
    symbols: &[Symbol],
    text_end: u32,
    build_id: &[u8; BUILD_ID_LEN],
) -> Result<Vec<u8>, WriteError> {
    let mut entries = Vec::with_capacity(symbols.len().saturating_mul(ENTRY_SIZE));
    let mut names: Vec<u8> = Vec::new();
    let mut previous: Option<u32> = None;
    for s in symbols {
        if previous.is_some_and(|p| s.offset <= p) {
            return Err(WriteError::Order { offset: s.offset });
        }
        previous = Some(s.offset);
        let end = s.offset.checked_add(s.size);
        if s.offset >= text_end || end.is_none_or(|e| e > text_end) {
            return Err(WriteError::Bounds { offset: s.offset });
        }
        if s.name.is_empty() {
            return Err(WriteError::EmptyName { offset: s.offset });
        }
        let name = fit_name(&s.name)?;
        let name_at = u32::try_from(names.len()).map_err(|_| WriteError::TooLarge(names.len()))?;
        // 1 to 255 octets, from fit_name.
        names.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
        names.extend_from_slice(name.as_bytes());
        entries.extend_from_slice(&s.offset.to_le_bytes());
        entries.extend_from_slice(&s.size.to_le_bytes());
        entries.extend_from_slice(&name_at.to_le_bytes());
    }
    let total = HEADER_SIZE
        .saturating_add(entries.len())
        .saturating_add(names.len());
    if total > MAX_SIZE {
        return Err(WriteError::TooLarge(total));
    }
    // Every count below fits u32: the table is at most 1 MiB.
    let u32_of = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&u16::try_from(HEADER_SIZE).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&u16::try_from(ENTRY_SIZE).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&u32_of(symbols.len()).to_le_bytes());
    out.extend_from_slice(&u32_of(HEADER_SIZE).to_le_bytes());
    out.extend_from_slice(&u32_of(HEADER_SIZE.saturating_add(entries.len())).to_le_bytes());
    out.extend_from_slice(&u32_of(names.len()).to_le_bytes());
    out.extend_from_slice(&text_end.to_le_bytes());
    out.extend_from_slice(&BUILD_ID_SHA3_256.to_le_bytes());
    out.extend_from_slice(&u16::try_from(BUILD_ID_LEN).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(build_id);
    debug_assert_eq!(out.len(), HEADER_SIZE);
    out.extend_from_slice(&entries);
    out.extend_from_slice(&names);
    Ok(out)
}
