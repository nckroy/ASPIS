// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Who and what is in the stand-in's realm, and what its epochs change.
//!
//! Others include this file: the clients in `programs/test-entry`, which ask
//! about these people and things, and the test build of the policy decision
//! point, which knows the clients' roles by these numbers. So it uses nothing
//! but `aspis-object-id`.
//!
//! | Epoch | What it changes |
//! |---|---|
//! | 1 | The realm begins. Ann may read [`BOOK`] as a member of [`READERS`], who are in [`STAFF`], which has a grant. Bob has a grant of his own on [`BOX`]. A static policy lets [`CROWD`] read [`SHELF`] |
//! | 2, [`WHOLE`] | The people in [`CROWD`]: one set of changes has room for 64 |
//! | [`TAKEN`] | [`STAFF`]'s grant is gone |
//! | [`GIVEN`] | Bob gets a grant on [`BOOK`] |
//! | [`ENDED`] | That grant is gone again |

#![allow(dead_code)] // Whoever includes it uses its own part of it.

use aspis_object_id::{Class, ObjectId, Random, Uuid};

const fn id(sequence: u64, class: Class) -> ObjectId {
    let authority = Uuid::v8_from_hash(b"the stand-in's 1");
    let random = Random::from_octets([5, 4, 3, 2, 1]);
    ObjectId::from_parts(authority, sequence, 1, class, random)
}

pub const REALM: ObjectId = id(0x1_0000, Class::REALM);

pub const fn person(n: u64) -> ObjectId {
    id(0x20_0000 + n, Class::PRINCIPAL)
}

pub const fn group(n: u64) -> ObjectId {
    id(0x30_0000 + n, Class::GROUP)
}

pub const fn object(n: u64) -> ObjectId {
    id(0x10_0000 + n, Class::GENERAL)
}

pub const ANN: ObjectId = person(1);
pub const BOB: ObjectId = person(2);
/// Nobody knows her.
pub const EVE: ObjectId = person(3);

/// How many people are in [`CROWD`]: more than a page of a search has.
pub const MANY: u64 = 70;

/// One of them, from 0 on.
pub const fn one_of_many(n: u64) -> ObjectId {
    person(0x100 + n)
}

pub const READERS: ObjectId = group(1);
pub const STAFF: ObjectId = group(2);
pub const CROWD: ObjectId = group(3);

pub const BOOK: ObjectId = object(1);
pub const BOX: ObjectId = object(2);
/// It has no grants, and a policy names it.
pub const SHELF: ObjectId = object(3);

/// The type of all of them, and its ID.
pub const ITEM: &str = "org.example.box.item";
pub const ITEM_TYPE: ObjectId = id(0x40_0001, Class::TYPE);
/// Another type of the same schema.
pub const CASE: &str = "org.example.box";
pub const CASE_TYPE: ObjectId = id(0x40_0002, Class::TYPE);
/// The types of the largest question's thing and of its folders.
pub const THING_TYPE: ObjectId = id(0x40_0003, Class::TYPE);
pub const FOLDER_TYPE: ObjectId = id(0x40_0004, Class::TYPE);

/// The interface that a fragment of the schema is kept under.
pub const fn interface(n: u64) -> ObjectId {
    id(0x50_0000 + n, Class::INTERFACE)
}

/// An action in the group [`READ`], and one that is in none.
pub const LOOK: &str = "org.example.shelf/1/look";
pub const SHAKE: &str = "org.example.shelf/1/shake";
pub const READ: &str = "org.example.shelf/1/@read";

/// The roles of the clients' grants on the policy decision point. None of
/// them ships (`aspis_policy::roles`).
pub const MAY_SEARCH: u32 = 60_001;
pub const MAY_NOT_SEARCH: u32 = 60_002;
/// Nothing knows this one.
pub const UNKNOWN_ROLE: u32 = 60_009;

/// The first epoch with everybody in it.
pub const WHOLE: u64 = 3;
/// The one that takes a grant away.
pub const TAKEN: u64 = 4;
/// The one that gives another.
pub const GIVEN: u64 = 5;
/// The one that takes that away. It is the last.
pub const ENDED: u64 = 6;

/// Whether this person may [`LOOK`] at this thing in the tree of an epoch from
/// [`WHOLE`] on, by the table above. Nobody may [`SHAKE`] anything.
pub fn may_look(person: &ObjectId, thing: &ObjectId, epoch: u64) -> bool {
    let is = |a: &ObjectId, b: ObjectId| *a == b;
    if is(thing, BOOK) {
        is(person, ANN) && epoch < TAKEN || is(person, BOB) && epoch == GIVEN
    } else if is(thing, BOX) {
        is(person, BOB)
    } else {
        is(thing, SHELF) && (0..MANY).any(|n| is(person, one_of_many(n)))
    }
}
