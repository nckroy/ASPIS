// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is stored of a directory, and the store it is in (ADR 0078, rule 11;
//! ADR 0077).
//!
//! One directory is one object of the store, in the form of
//! `aspis.directory.record/1`: a page with the header, then pages of
//! [`IN_PAGE`] slots, each with one entry or with zeros. This module has that
//! form, and [`Backing`], what a tree asks of a store. When which page is
//! written is the tree's ([`Tree`](crate::tree::Tree)).
//!
//! **A store of its own.** Nothing here knows `aspis-store`: on a node, a
//! `Backing` is a client of the storage server. The crate's tests have one
//! over the store itself, on a simulated disk.
//!
//! **What a page has is never trusted.** Whatever isn't in the form is
//! [`Bad`], and the tree then takes nothing of the directory.

use aspis_interfaces::aspis::directory::record::v1::{consts, types};
use aspis_object_id::{Class, ObjectId, Uuid};
use idl_rt::{
    view::Bytes,
    wire::{DecodeCx, DecodeError, EncodeCx, EncodeError, Mode, Reader, Writer, decode_all},
};

use crate::name::{check_variant_target, is_entry_name, is_symbolic_target};

/// A page's length in octets.
pub const PAGE: usize = 4096;
/// The slots in a page.
pub const IN_PAGE: usize = 4;
/// A slot's length in octets.
pub const SLOT: usize = PAGE / IN_PAGE;
/// Most slots in one directory, entries and tombstones.
pub const SLOTS: usize = consts::MAX_SLOTS as usize;
/// Most pages of one directory: the header's, and those of its slots.
pub const PAGES: u32 = pages(SLOTS);

/// The pages of a directory of so many slots.
pub(crate) const fn pages(slots: usize) -> u32 {
    1 + slots.div_ceil(IN_PAGE) as u32
}

/// The attribute that the object of a root directory has, and no other object
/// of the name service. The service finds its root by it, whatever authority
/// the node has by then (ADR 0078, rule 11).
pub const MARK: u32 = 0x100;
/// The value of [`MARK`]. Any other is no mark.
pub const MARKED: [u8; 1] = [1];
/// How many pages every stored directory may have: its header, and one page
/// of slots.
pub const OWN_PAGES: u32 = 2;
/// How many more all stored directories may have together. The object of a
/// directory never gets shorter, so without a bound one client could fill the
/// store by making and removing names. A store that already has more is still
/// read.
pub const SHARED_PAGES: u32 = 896;
/// The most IDs that one call of [`Search::objects`] gives.
pub const LISTED: usize = 16;

/// Every position is below this, given or stored. A change that would need
/// another is refused, so nothing is written that can't be read.
pub(crate) const POSITIONS: u64 = 1 << 63;
/// A stored position of this or more says nothing of other directories'. So a
/// record that nobody honest wrote can't leave the tree without positions:
/// there are 2^62 above it for all others.
pub(crate) const FAR: u64 = 1 << 62;

/// Why a page, or how many there are, can't be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// The store failed. Another start may do better.
    Failed,
    /// The store had no time for it, and it may work later.
    Busy,
    /// What is there isn't what was written.
    Damaged,
}

/// Why a change of an object wasn't made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotDone {
    /// The store has no room.
    NoSpace,
    /// The store failed.
    Failed,
    /// The store had no time for it, and it may work later.
    Busy,
    /// The store takes no change until it starts again, and has then lost
    /// everything that wasn't committed.
    Stopped,
}

/// What became of a commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It is durable.
    Done,
    /// Nothing is, and the changes are still there, not committed.
    Not(NotDone),
    /// Nobody knows until the store starts again. It is all of it or nothing
    /// even then.
    Unknown,
}

/// A store of directories: objects of pages, which change together.
///
/// - A change is seen at once by whoever reads the object here, and lasts
///   once a commit names the object.
/// - A page is read into one buffer, and written from it. The buffer is the
///   store's, since on a node it is memory that the storage server sees too.
pub trait Backing {
    /// Says that a change begins, or a piece of the start: what comes until
    /// the next one shares one limit on its time. A store that still owes a
    /// [`revert`](Backing::revert) makes it here, and nothing begins before
    /// that is done.
    fn begin(&mut self) -> Result<(), NotDone> {
        Ok(())
    }

    /// An object whose revert was owed until the last
    /// [`begin`](Backing::begin), and failed for good in it. It is owed no
    /// more, and whoever began never commits that object again. Each comes
    /// once. The start may leave them: it reverts what it reads.
    fn lost(&mut self) -> Option<[u8; 32]> {
        None
    }

    /// An ID for a new directory, of the class `directory`, that nothing ever
    /// had. Whatever it fails with, nothing is stored.
    fn fresh(&mut self) -> Result<[u8; 32], NotDone>;

    /// How many pages an object has, and 0 if there is no such object.
    fn pages(&mut self, id: &[u8; 32]) -> Result<u32, Unread>;

    /// The buffer of the page that is read or written next, [`PAGE`] octets.
    fn buffer(&mut self) -> &mut [u8];

    /// Reads a page into the buffer.
    fn read(&mut self, id: &[u8; 32], page: u32) -> Result<(), Unread>;

    /// Writes a page from the buffer.
    fn write(&mut self, id: &[u8; 32], page: u32) -> Result<(), NotDone>;

    /// Makes an object of so many pages, all zeros.
    fn create(&mut self, id: &[u8; 32], pages: u32) -> Result<(), NotDone>;

    /// Makes an object longer, with zeros.
    fn resize(&mut self, id: &[u8; 32], pages: u32) -> Result<(), NotDone>;

    fn delete(&mut self, id: &[u8; 32]) -> Result<(), NotDone>;

    /// Gives an object the mark of a root directory ([`MARK`]).
    fn mark(&mut self, id: &[u8; 32]) -> Result<(), NotDone>;

    /// Drops every change of an object since its last commit. One that was
    /// never committed is gone. That there is no such object, or no change of
    /// it, is no error.
    ///
    /// [`NotDone::Busy`]: it isn't done yet, and the store owes it. It is done
    /// before anything else [begins](Backing::begin), so no commit ever takes
    /// those changes along. After any other error nobody owes it, since
    /// waiting doesn't help.
    fn revert(&mut self, id: &[u8; 32]) -> Result<(), NotDone>;

    /// Makes every change of these objects durable, or none of them. There
    /// are 1 to 3, and none twice.
    fn commit(&mut self, ids: &[[u8; 32]]) -> Outcome;
}

/// What a call of a search gave ([`Search::objects`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listed {
    /// So many objects, the first of the caller's array.
    pub count: usize,
    /// The search is over.
    pub done: bool,
    /// The store's list of objects is damaged somewhere. There may be more
    /// objects, which neither this call lists nor any later one.
    pub missing: bool,
}

/// What the start asks of a store besides, to find the root directory
/// ([`Start`](crate::start::Start)).
pub trait Search: Backing {
    /// The node's authority is known now: what [`Backing::fresh`] makes has
    /// it. The start says so before it searches.
    fn has_authority(&mut self, _node: &Uuid) {}

    /// The IDs of the service's own next objects. It goes on where the last
    /// call ended, or begins again. An object is there if a commit or a revert
    /// would take it: also one that was never committed, or whose deletion
    /// wasn't.
    ///
    /// No IDs and no end is an answer too: the store looked at other
    /// managers' objects alone.
    fn objects(
        &mut self,
        from_start: bool,
        found: &mut [[u8; 32]; LISTED],
    ) -> Result<Listed, Unread>;

    /// Whether an object has the mark of a root directory ([`MARK`]). None if
    /// there is no such object.
    fn is_marked(&mut self, id: &[u8; 32]) -> Result<Option<bool>, Unread>;
}

/// No store: for a tree whose directories are all volatile, which asks it
/// for nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Volatile;

impl Backing for Volatile {
    fn fresh(&mut self) -> Result<[u8; 32], NotDone> {
        Err(NotDone::Stopped)
    }

    fn pages(&mut self, _: &[u8; 32]) -> Result<u32, Unread> {
        Ok(0)
    }

    fn buffer(&mut self) -> &mut [u8] {
        &mut []
    }

    fn read(&mut self, _: &[u8; 32], _: u32) -> Result<(), Unread> {
        Err(Unread::Failed)
    }

    fn write(&mut self, _: &[u8; 32], _: u32) -> Result<(), NotDone> {
        Err(NotDone::Stopped)
    }

    fn create(&mut self, _: &[u8; 32], _: u32) -> Result<(), NotDone> {
        Err(NotDone::Stopped)
    }

    fn resize(&mut self, _: &[u8; 32], _: u32) -> Result<(), NotDone> {
        Err(NotDone::Stopped)
    }

    fn delete(&mut self, _: &[u8; 32]) -> Result<(), NotDone> {
        Err(NotDone::Stopped)
    }

    fn mark(&mut self, _: &[u8; 32]) -> Result<(), NotDone> {
        Err(NotDone::Stopped)
    }

    fn revert(&mut self, _: &[u8; 32]) -> Result<(), NotDone> {
        Err(NotDone::Stopped)
    }

    fn commit(&mut self, _: &[[u8; 32]]) -> Outcome {
        Outcome::Not(NotDone::Stopped)
    }
}

/// A page, a slot or a record isn't in its form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Bad;

/// A directory's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header {
    /// None for the root.
    pub(crate) parent: Option<[u8; 32]>,
    pub(crate) highest: u64,
    pub(crate) floor: u64,
}

/// What an entry names, or named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Names<'r> {
    Object([u8; 32]),
    Directory([u8; 32]),
    /// The target is empty exactly when the entry is gone.
    Symbolic(&'r [u8]),
    Variant(&'r [u8]),
}

/// An entry, as its slot has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Record<'r> {
    pub(crate) name: &'r [u8],
    pub(crate) position: u64,
    pub(crate) gone: bool,
    pub(crate) names: Names<'r>,
}

/// Whether an ID is one of the node's own well-known ones, which name
/// something else once the node has another authority (KT-11: a root
/// directory, `0xf001`, is one).
pub(crate) fn is_own_well_known(node: &[u8; 16], id: &[u8; 32]) -> bool {
    ObjectId::from_octets(*id).is_well_known() && id.starts_with(node)
}

/// Writes a record into a page or a slot: its length, its octets, and zeros.
pub(crate) fn put(
    into: &mut [u8],
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>,
) -> Option<()> {
    into.fill(0);
    let (len, rest) = into.split_first_chunk_mut::<2>()?;
    let mut w = Writer::new(rest);
    f(&mut w).ok()?;
    *len = u16::try_from(w.len()).ok()?.to_be_bytes();
    Some(())
}

/// Reads one that [`put`] wrote.
pub(crate) fn get<'p, T>(
    from: &'p [u8],
    f: impl FnOnce(&mut Reader<'p>, &mut DecodeCx) -> Result<T, DecodeError>,
) -> Result<T, Bad> {
    let (len, rest) = from.split_first_chunk::<2>().ok_or(Bad)?;
    let len = usize::from(u16::from_be_bytes(*len));
    let (octets, zeros) = rest.split_at_checked(len).ok_or(Bad)?;
    if zeros.iter().any(|o| *o != 0) {
        return Err(Bad);
    }
    decode_all(octets, &mut DecodeCx::new(0, Mode::Strict, 0), f).map_err(|_| Bad)
}

/// What a decoder read from a page. It is always borrowed.
fn borrowed(b: Bytes<'_>) -> Result<&[u8], Bad> {
    match b {
        Bytes::Borrowed(b) => Ok(b),
        #[allow(unreachable_patterns, reason = "idl-rt has one more with `alloc`")]
        _ => Err(Bad),
    }
}

impl Header {
    /// None if the page is no page.
    pub(crate) fn write(&self, page: &mut [u8]) -> Option<()> {
        let h = types::Header {
            format: consts::FORMAT,
            parent: match self.parent {
                None => types::Parent::Top(types::Top::Root),
                Some(id) => types::Parent::Directory(id),
            },
            highest_position: self.highest,
            floor: self.floor,
        };
        put(page, |w| h.encode(w, &EncodeCx::ANY))
    }

    pub(crate) fn read(page: &[u8]) -> Result<Header, Bad> {
        let h = get(page, types::Header::decode)?;
        let sound = h.format == consts::FORMAT
            && (1..POSITIONS).contains(&h.highest_position)
            && (1..=h.highest_position).contains(&h.floor);
        sound
            .then_some(Header {
                parent: match h.parent {
                    types::Parent::Top(types::Top::Root) => None,
                    types::Parent::Directory(id) => Some(id),
                },
                highest: h.highest_position,
                floor: h.floor,
            })
            .ok_or(Bad)
    }
}

impl<'r> Record<'r> {
    pub(crate) fn write(&self, slot: &mut [u8]) -> Option<()> {
        let e = types::Entry {
            name: Bytes::Borrowed(self.name),
            position: self.position,
            gone: self.gone,
            target: match self.names {
                Names::Object(id) => types::Target::Object(id),
                Names::Directory(id) => types::Target::Directory(id),
                Names::Symbolic(t) => types::Target::SymbolicLink(Bytes::Borrowed(t)),
                Names::Variant(t) => types::Target::VariantLink(Bytes::Borrowed(t)),
            },
        };
        put(slot, |w| e.encode(w, &EncodeCx::ANY))
    }

    /// Reads a slot, None for a free one. `node` is the node's authority, and
    /// `highest` the header's position, above which no entry is.
    pub(crate) fn read(
        slot: &'r [u8],
        node: &[u8; 16],
        highest: u64,
    ) -> Result<Option<Record<'r>>, Bad> {
        if slot.iter().all(|o| *o == 0) {
            return Ok(None);
        }
        let e = get(slot, types::Entry::decode)?;
        let (name, gone) = (borrowed(e.name)?, e.gone);
        // An object is anything but a directory, and neither is one that
        // would mean something else under another authority.
        let is_id = |id: &[u8; 32], directory: bool| {
            let is = ObjectId::from_octets(*id).class() == Class::DIRECTORY;
            is == directory && !is_own_well_known(node, id)
        };
        let text = |t: Bytes<'r>, is: fn(&[u8]) -> bool| {
            let t = borrowed(t)?;
            let sound = if gone { t.is_empty() } else { is(t) };
            sound.then_some(t).ok_or(Bad)
        };
        let names = match e.target {
            types::Target::Object(id) if is_id(&id, false) => Names::Object(id),
            types::Target::Directory(id) if is_id(&id, true) => Names::Directory(id),
            types::Target::Object(_) | types::Target::Directory(_) => return Err(Bad),
            types::Target::SymbolicLink(t) => Names::Symbolic(text(t, is_symbolic_target)?),
            types::Target::VariantLink(t) => {
                Names::Variant(text(t, |t| check_variant_target(t).is_ok())?)
            }
        };
        let sound = is_entry_name(name) && (1..=highest).contains(&e.position);
        sound
            .then_some(Some(Record {
                name,
                position: e.position,
                gone,
                names,
            }))
            .ok_or(Bad)
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "a test may stop"
)]
mod tests {
    use super::*;

    const NODE: [u8; 16] = [0x11; 16];

    fn id(class: u16, sequence: u64) -> [u8; 32] {
        let mut id = [0x11; 32];
        id[16..24].copy_from_slice(&sequence.to_be_bytes());
        id[24] = 1;
        id[25..27].copy_from_slice(&class.to_be_bytes());
        id
    }

    fn round(r: &Record<'_>, highest: u64) -> Result<(), Bad> {
        let mut slot = [0xff; SLOT];
        r.write(&mut slot).unwrap();
        let read = Record::read(&slot, &NODE, highest)?.unwrap();
        assert_eq!(read, *r);
        Ok(())
    }

    #[test]
    fn a_record_is_read_as_it_was_written() {
        let sound = Record {
            name: b"n",
            position: 7,
            gone: false,
            names: Names::Object(id(1, 1 << 16)),
        };
        let with = |gone, names| Record {
            gone,
            names,
            ..sound
        };
        let (directory, long) = (id(8, 1 << 16), [b'x'; 400]);
        for (r, ok) in [
            (sound, true),
            (with(true, sound.names), true),
            (with(false, Names::Directory(directory)), true),
            (with(true, Names::Directory(directory)), true),
            (with(false, Names::Symbolic(&long)), true),
            (with(false, Names::Variant(b"$(ARCH)")), true),
            (with(true, Names::Symbolic(b"")), true),
            (with(true, Names::Variant(b"")), true),
            // A link's target is there as long as the link is.
            (with(false, Names::Symbolic(b"")), false),
            (with(true, Names::Symbolic(b"x")), false),
            (with(true, Names::Variant(b"x")), false),
            (with(false, Names::Variant(b"$(HOME)")), false),
            // A directory is no object, nor the reverse.
            (with(false, Names::Object(directory)), false),
            (with(false, Names::Directory(id(1, 1 << 16))), false),
            // The node's own well-known IDs (KT-11).
            (with(false, Names::Object(id(1, 0xf000))), false),
            (with(true, Names::Object(id(1, 0xffff))), false),
            (with(false, Names::Directory(id(8, 0xf001))), false),
            (
                Record {
                    name: b"..",
                    ..sound
                },
                false,
            ),
            (
                Record {
                    position: 0,
                    ..sound
                },
                false,
            ),
            (
                Record {
                    position: 9,
                    ..sound
                },
                false,
            ),
        ] {
            assert_eq!(round(&r, 8), if ok { Ok(()) } else { Err(Bad) }, "{r:?}");
        }
        // Another node's, and the reserved authority's, are as good as any.
        for other in [0x12, 0xff] {
            let mut id = id(8, 0xf001);
            id[..16].fill(other);
            round(&with(false, Names::Directory(id)), 8).unwrap();
        }
    }

    #[test]
    fn a_slot_that_isnt_in_its_form_is_bad() {
        let mut slot = [0; SLOT];
        assert_eq!(Record::read(&slot, &NODE, 8), Ok(None));
        slot[SLOT - 1] = 1;
        assert_eq!(Record::read(&slot, &NODE, 8), Err(Bad));
        let r = Record {
            name: b"n",
            position: 7,
            gone: false,
            names: Names::Symbolic(b"x"),
        };
        r.write(&mut slot).unwrap();
        let len = usize::from(slot[1]) + 2;
        assert_eq!(Record::read(&slot, &NODE, 8), Ok(Some(r)));
        for at in [0, 1, len, SLOT - 1] {
            let mut bad = slot;
            bad[at] ^= 1;
            assert_eq!(Record::read(&bad, &NODE, 8), Err(Bad), "{at}");
        }
        assert_eq!(Record::read(&[], &NODE, 8), Ok(None));
        assert_eq!(Record::read(&[1], &NODE, 8), Err(Bad));
    }

    #[test]
    fn a_header_is_read_as_it_was_written() {
        let mut page = [0xff; PAGE];
        let sound = Header {
            parent: Some(id(8, 1 << 16)),
            highest: 9,
            floor: 9,
        };
        for (h, ok) in [
            (sound, true),
            (
                Header {
                    parent: None,
                    highest: POSITIONS - 1,
                    floor: 1,
                },
                true,
            ),
            (Header { floor: 0, ..sound }, false),
            (Header { floor: 10, ..sound }, false),
            (
                Header {
                    highest: POSITIONS,
                    ..sound
                },
                false,
            ),
        ] {
            h.write(&mut page).unwrap();
            let read = Header::read(&page);
            assert_eq!(read, if ok { Ok(h) } else { Err(Bad) }, "{h:?}");
        }
        // Zeros are no header, and nor is one of another form.
        assert_eq!(Header::read(&[0; PAGE]), Err(Bad));
        sound.write(&mut page).unwrap();
        page[3] ^= 2;
        assert_eq!(Header::read(&page), Err(Bad));
    }

    #[test]
    fn a_directory_has_65_pages_at_most() {
        assert_eq!((SLOT, PAGES), (1024, 65));
        assert_eq!([0, 1, 4, 5].map(pages), [1, 2, 2, 3]);
    }
}
