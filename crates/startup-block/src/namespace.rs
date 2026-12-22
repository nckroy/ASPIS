// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! NAMESPACE: the process's namespace, a table of path prefixes (ADR 0078,
//! rule 10; C23).
//!
//! Each prefix leads to one of the capabilities in CAPS, by its place there:
//! a session of the directory at that prefix, or a bind grant that a session
//! is bound with. The table is the process's own view: what no prefix covers,
//! it can't name.
//!
//! **One function says what a prefix is,** [`is_prefix`], for everybody who
//! writes or reads one: this record, the boot manifest's check, the spawn
//! engine and the path resolver.

use crate::{Error, u32_at, zero};

/// The most prefixes a block carries. A larger table goes in a memory object
/// that CAPS names (ADR 0078, rule 10).
pub const MAX_PREFIXES: usize = 8;
/// The longest prefix, in octets.
pub const MAX_PREFIX: usize = 48;
/// One NAMESPACE entry's length.
pub const PREFIX_ENTRY_LEN: usize = 56;
/// The payload before the entries: the count, SYSTYPE and what is reserved.
pub(crate) const NAMESPACE_HEAD_LEN: usize = 8;

/// The flag of an entry whose capability is a bind grant.
const GRANT: u8 = 1;

/// The value of the variable `SYSTYPE` in variant links: the process's
/// personality (ADR 0078, rule 9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Systype {
    Native,
    Posix,
}

impl Systype {
    /// The text that takes the place of `$(SYSTYPE)`.
    pub const fn text(self) -> &'static str {
        match self {
            Systype::Native => "native",
            Systype::Posix => "posix",
        }
    }

    /// Its octet in the block. 0 is for none.
    pub(crate) const fn octet(this: Option<Systype>) -> u8 {
        match this {
            None => 0,
            Some(Systype::Native) => 1,
            Some(Systype::Posix) => 2,
        }
    }

    /// What an octet says, or None for one that says nothing.
    fn from_octet(o: u8) -> Option<Option<Systype>> {
        match o {
            0 => Some(None),
            1 => Some(Some(Systype::Native)),
            2 => Some(Some(Systype::Posix)),
            _ => None,
        }
    }
}

/// Whether `path` is an absolute path in its one clean form: `/`, or `//`,
/// the network root, or one of the two and then names with one `/` between
/// two. So it has no `.`, no `..`, no zero octet, no `/` at its end and no
/// other doubled one.
pub fn is_clean_path(path: &[u8]) -> bool {
    let names = match path {
        [b'/', b'/', names @ ..] | [b'/', names @ ..] => names,
        _ => return false,
    };
    names.is_empty()
        || names
            .split(|c| *c == b'/')
            .all(|n| !matches!(n, b"" | b"." | b"..") && !n.contains(&0))
}

/// Whether `path` can be a prefix of a namespace: a clean path
/// ([`is_clean_path`]) of at most [`MAX_PREFIX`] octets.
pub fn is_prefix(path: &[u8]) -> bool {
    path.len() <= MAX_PREFIX && is_clean_path(path)
}

/// One prefix of a namespace, as the record has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix<'a> {
    /// The prefix ([`is_prefix`]).
    pub path: &'a [u8],
    /// The place of its capability in CAPS, from 0.
    pub cap: u8,
    /// Whether the capability is a bind grant, and not a session.
    pub grant: bool,
}

impl<'a> Prefix<'a> {
    /// The checks the decoder and the writer make of a prefix after `before`,
    /// the one before it, in a block whose CAPS has `caps` entries.
    pub(crate) fn check(&self, before: Option<&[u8]>, caps: usize) -> Result<(), Error> {
        if !is_prefix(self.path) {
            return Err(Error::BadPrefix);
        }
        if before.is_some_and(|b| b >= self.path) {
            return Err(Error::PrefixOrder);
        }
        if usize::from(self.cap) >= caps {
            return Err(Error::BadPrefixCap);
        }
        Ok(())
    }

    /// Its entry's octets before the path: the capability, the flags and the
    /// length.
    pub(crate) fn head(&self) -> [u8; 3] {
        [
            self.cap,
            if self.grant { GRANT } else { 0 },
            self.path.len() as u8,
        ]
    }

    /// The prefix in an entry that was checked.
    fn from_entry(e: &'a [u8; PREFIX_ENTRY_LEN]) -> Prefix<'a> {
        let [cap, flags, len, _, _, _, _, _, path @ ..] = e;
        Prefix {
            path: path.get(..usize::from(*len)).unwrap_or(&[]),
            cap: *cap,
            grant: flags & GRANT != 0,
        }
    }
}

/// NAMESPACE, as the block holds it: its entries, read on demand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Namespace<'a> {
    /// The value of `SYSTYPE`, if the spawner set one. A variant link that
    /// names it leads nowhere without.
    pub systype: Option<Systype>,
    /// The entries' octets, [`PREFIX_ENTRY_LEN`] each, already checked.
    entries: &'a [u8],
}

impl<'a> Namespace<'a> {
    /// How many prefixes: at least 1.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.entries.len() / PREFIX_ENTRY_LEN
    }

    /// The prefixes, in the block's order, which is that of their octets.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Prefix<'a>> + Clone + use<'a> {
        let entries = self.entries.as_chunks::<PREFIX_ENTRY_LEN>().0;
        entries.iter().map(Prefix::from_entry)
    }
}

/// Checks NAMESPACE's payload, in a block whose CAPS has `caps` entries.
pub(crate) fn decode(p: &[u8], caps: usize) -> Result<Namespace<'_>, Error> {
    let count = u32_at(p, 0).ok_or(Error::BadRecordLength)? as usize;
    if count > MAX_PREFIXES {
        return Err(Error::TooManyPrefixes);
    }
    // A payload too short for its head is a length error.
    let head = p.get(..NAMESPACE_HEAD_LEN).ok_or(Error::BadRecordLength)?;
    if !zero(head.get(5..).unwrap_or(&[])) {
        return Err(Error::NonzeroReserved);
    }
    if p.len() != NAMESPACE_HEAD_LEN + count * PREFIX_ENTRY_LEN {
        return Err(Error::BadRecordLength);
    }
    let systype = head.get(4).and_then(|o| Systype::from_octet(*o));
    let (Some(systype), true) = (systype, count > 0) else {
        return Err(Error::BadNamespace);
    };
    let entries = p.get(NAMESPACE_HEAD_LEN..).ok_or(Error::BadRecordLength)?;
    let mut before = None;
    for e in entries.as_chunks::<PREFIX_ENTRY_LEN>().0 {
        let [_, flags, len, a, b, c, d, f, path @ ..] = e;
        if flags & !GRANT != 0 || !zero(&[*a, *b, *c, *d, *f]) {
            return Err(Error::NonzeroReserved);
        }
        let len = usize::from(*len);
        if len > MAX_PREFIX {
            return Err(Error::BadPrefix);
        }
        if !zero(path.get(len..).unwrap_or(&[])) {
            return Err(Error::NonzeroPadding);
        }
        let prefix = Prefix::from_entry(e);
        prefix.check(before, caps)?;
        before = Some(prefix.path);
    }
    Ok(Namespace { systype, entries })
}
