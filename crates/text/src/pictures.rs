// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The pictures that were made, as long as there is room.
//!
//! They lie in two halves. A picture that is made or looked for goes into the
//! younger one, and once that is full it becomes the older one, and what was in
//! that goes. So each picture stays for as long as one half of the others takes
//! to be used, no search is ever made for the oldest, and the memory has a
//! bound.
//!
//! **What is drawn never depends on what is here:** a picture is worked out from
//! its key alone.

use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};

use aspis_raster::Mask;
use aspis_svg::{Face, Glyph};

use crate::limits::PICTURES;

/// A letter's picture, and where it lies.
#[derive(Debug)]
pub(crate) struct Picture {
    pub(crate) cover: Vec<u8>,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) left: i32,
    pub(crate) above: i32,
}

impl Picture {
    pub(crate) fn glyph(&self) -> Option<Glyph<'_>> {
        Some(Glyph {
            mask: Mask::new(&self.cover, self.width, self.height).ok()?,
            left: self.left,
            above: self.above,
        })
    }

    /// About what it takes on the heap.
    fn octets(&self) -> usize {
        self.cover.capacity().next_multiple_of(64) + 64
    }
}

/// 32 letters of a face. The face's size in the document makes no difference to
/// its pictures, so it is left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    number: [u16; 8],
    pixels: i32,
    block: u32,
}

#[derive(Debug)]
struct Page {
    pictures: Box<[Option<Picture>; 32]>,
    octets: usize,
}

impl Page {
    fn new() -> Self {
        Self {
            pictures: Box::new([const { None }; 32]),
            octets: size_of::<[Option<Picture>; 32]>() + size_of::<Key>() + 64,
        }
    }
}

#[derive(Debug, Default)]
struct Half {
    pages: BTreeMap<Key, Page>,
    octets: usize,
}

#[derive(Debug, Default)]
pub(crate) struct Pictures {
    young: Half,
    old: Half,
    /// How many were made.
    pub(crate) made: u64,
}

impl Pictures {
    /// A picture, which `make` makes if it isn't here.
    pub(crate) fn get(
        &mut self,
        face: &Face,
        letter: char,
        make: impl FnOnce() -> Option<Picture>,
    ) -> Option<&Picture> {
        let (block, at) = aspis_font_info::block_of(letter);
        let key = Key {
            number: face.number,
            pixels: face.pixels.raw(),
            block,
        };
        if !self.young.pages.contains_key(&key) {
            let page = self.old.take(&key).unwrap_or_else(Page::new);
            self.make_room(page.octets);
            self.young.put(key, page);
        }
        let is_there = |half: &Half| {
            (half.pages.get(&key)).is_some_and(|p| matches!(p.pictures.get(at), Some(Some(_))))
        };
        if !is_there(&self.young) {
            let picture = make()?;
            self.made += 1;
            let mut page = self.young.take(&key)?;
            if page.octets + picture.octets() > PICTURES / 2 {
                // Very large ones, which take the room of each other.
                page = Page::new();
            }
            page.octets += picture.octets();
            if let Some(place) = page.pictures.get_mut(at) {
                *place = Some(picture);
            }
            self.make_room(page.octets);
            self.young.put(key, page);
        }
        self.young.pages.get(&key)?.pictures.get(at)?.as_ref()
    }

    /// Something so large is about to come into the younger half.
    fn make_room(&mut self, octets: usize) {
        if self.young.octets + octets > PICTURES / 2 {
            self.old = core::mem::take(&mut self.young);
        }
    }

    pub(crate) fn clear(&mut self) {
        self.young = Half::default();
        self.old = Half::default();
    }

    pub(crate) const fn octets(&self) -> usize {
        self.young.octets + self.old.octets
    }
}

impl Half {
    fn take(&mut self, key: &Key) -> Option<Page> {
        let page = self.pages.remove(key)?;
        self.octets -= page.octets;
        Some(page)
    }

    fn put(&mut self, key: Key, page: Page) {
        self.octets += page.octets;
        self.pages.insert(key, page);
    }
}
