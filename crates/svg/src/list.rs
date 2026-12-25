// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use alloc::{boxed::Box, vec::Vec};
use core::fmt;

use crate::octets::{Octets, Packed};

/// A list that somebody else has: as it lies in memory, or in the octets of a
/// batch ([`batch`](crate::batch)).
#[derive(Clone, Copy)]
pub struct List<'a, T>(Form<'a, T>);

#[derive(Clone, Copy)]
enum Form<'a, T> {
    Items(&'a [T]),
    /// They have been read once, so each is there.
    Octets(&'a [u8]),
}

impl<T> List<'_, T> {
    pub const EMPTY: Self = Self(Form::Items(&[]));

    pub const fn is_empty(&self) -> bool {
        match self.0 {
            Form::Items(items) => items.is_empty(),
            Form::Octets(octets) => octets.is_empty(),
        }
    }
}

impl<'a, T: Packed<'a>> List<'a, T> {
    pub const fn new(items: &'a [T]) -> Self {
        Self(Form::Items(items))
    }

    /// None unless the octets are a list of such things, to their end.
    pub(crate) fn read(octets: &'a [u8]) -> Option<Self> {
        let mut from = Octets::new(octets);
        while !from.is_empty() {
            T::read(&mut from)?;
        }
        Some(Self(Form::Octets(octets)))
    }

    /// Octets that have been read before.
    pub(crate) const fn kept(octets: &'a [u8]) -> Self {
        Self(Form::Octets(octets))
    }

    /// Its octets, without their length. `room` is told how many
    /// there are before memory is taken for them.
    pub(crate) fn packed<E>(
        &self,
        room: impl FnOnce(usize) -> Result<(), E>,
    ) -> Result<Box<[u8]>, E> {
        if let Form::Octets(octets) = self.0 {
            room(octets.len())?;
            return Ok(octets.into());
        }
        let mut one = Vec::new();
        let len = self.iter().map(|item| {
            one.clear();
            item.write(&mut one);
            one.len()
        });
        let len = len.sum();
        room(len)?;
        let mut octets = Vec::with_capacity(len);
        self.iter().for_each(|item| item.write(&mut octets));
        Ok(octets.into_boxed_slice())
    }

    pub const fn iter(&self) -> Items<'a, T> {
        Items(match self.0 {
            Form::Items(items) => Left::Items(items),
            Form::Octets(octets) => Left::Octets(Octets::new(octets)),
        })
    }
}

impl<'a, T: Packed<'a>> From<&'a [T]> for List<'a, T> {
    fn from(items: &'a [T]) -> Self {
        Self::new(items)
    }
}

impl<'a, T: Packed<'a>> IntoIterator for List<'a, T> {
    type Item = T;
    type IntoIter = Items<'a, T>;

    fn into_iter(self) -> Items<'a, T> {
        self.iter()
    }
}

/// Two are the same when their items are, whatever their form.
impl<'a, T: Packed<'a> + PartialEq> PartialEq for List<'a, T> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl<'a, T: Packed<'a> + fmt::Debug> fmt::Debug for List<'a, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// The items of a [`List`], in order.
#[derive(Clone)]
pub struct Items<'a, T>(Left<'a, T>);

#[derive(Clone)]
enum Left<'a, T> {
    Items(&'a [T]),
    Octets(Octets<'a>),
}

impl<'a, T: Packed<'a>> Iterator for Items<'a, T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        match &mut self.0 {
            Left::Items(items) => {
                let (first, rest) = items.split_first()?;
                *items = rest;
                Some(*first)
            }
            Left::Octets(octets) => T::read(octets),
        }
    }
}
