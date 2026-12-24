// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The question that takes most of a policy decision point: 60 people in 128
//! groups, a thing with 64 folders above it, and as many values as a request
//! may have, each 7 objects deep.
//!
//! `programs/test-entry` includes this file beside [`who`](super::who), and
//! asks it. So it writes the request without a heap. That nothing larger is
//! taken `std-programs/pdp-check/tests/slow.rs` checks.

#![allow(dead_code)] // Whoever includes it uses its own part of it.

use core::fmt::{Result, Write};

use aspis_object_id::ObjectId;

use super::who::{object, person};

/// The thing's type, that of its folders, and the action.
pub const THING: &str = "a.thing";
pub const FOLDER: &str = "a.dir";
pub const LOOK: &str = "a.b/1/look";

/// The people whom the thing names. The first of them asks.
pub const PEOPLE: u64 = 60;
/// The folders above the thing.
pub const FOLDERS: u64 = 64;
/// The objects in its attribute `more`. A request with another one has too many
/// values.
pub const MORE: usize = 295;
/// How deep the number is in each.
pub const DEEP: usize = 7;

/// The thing that is asked about.
pub const ASKED: ObjectId = object(0);

/// The folder that is so many levels above the thing, from 1 to [`FOLDERS`].
pub const fn folder(level: u64) -> ObjectId {
    object(level)
}

/// What a question has. All of them ask whether person 1 may [`LOOK`] at
/// [`ASKED`], from this node.
#[derive(Clone, Copy, Debug)]
pub struct Question {
    pub people: u64,
    pub more: usize,
    /// Whether the thing is in its folder.
    pub inside: bool,
    /// The oldest tree that will do. 0: any.
    pub from: u64,
}

pub const LARGEST: Question = Question {
    people: PEOPLE,
    more: MORE,
    inside: true,
    from: 0,
};

pub const SMALL: Question = Question {
    people: 0,
    more: 0,
    inside: false,
    from: 0,
};

impl Question {
    /// Writes the request.
    pub fn write(&self, to: &mut impl Write) -> Result {
        to.write_str("{\"subject\":")?;
        entity(to, "aspis.principal", &person(1))?;
        write!(
            to,
            ",\"action\":{{\"name\":\"{LOOK}\"}},\"resource\":{{\"type\":\"{THING}\",\"id\":\"{ASKED}\",\"properties\":{{"
        )?;
        if self.inside {
            to.write_str("\"@parents\":[")?;
            entity(to, FOLDER, &folder(1))?;
            to.write_str("],")?;
        }
        to.write_str("\"people\":[")?;
        for n in 1..=self.people {
            comma(to, n > 1)?;
            entity(to, "aspis.principal", &person(n))?;
        }
        to.write_str("]")?;
        if self.more > 0 {
            to.write_str(",\"more\":[")?;
            for n in 0..self.more {
                comma(to, n > 0)?;
                (0..DEEP).try_for_each(|_| to.write_str("{\"a\":"))?;
                write!(to, "{n}")?;
                (0..DEEP).try_for_each(|_| to.write_str("}"))?;
            }
            to.write_str("]")?;
        }
        to.write_str("}},\"context\":{\"aspis\":{\"channel\":\"local\"")?;
        if self.from > 0 {
            write!(to, ",\"min_epoch\":\"{}\"", self.from)?;
        }
        to.write_str("}}}")
    }
}

fn comma(to: &mut impl Write, needed: bool) -> Result {
    if needed { to.write_str(",") } else { Ok(()) }
}

fn entity(to: &mut impl Write, kind: &str, id: &ObjectId) -> Result {
    write!(to, "{{\"type\":\"{kind}\",\"id\":\"{id}\"}}")
}
