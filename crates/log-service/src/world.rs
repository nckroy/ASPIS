// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the log service is handed: the node with its time and its rings, and
//! the storage. The program gives the real ones, the tests simulated ones.

use aspis_log::Level;
use aspis_log::Words;
use aspis_object_id::{ObjectId, Uuid};

use crate::form::Page;

/// Who wrote a line of the kernel's log ring. The caller knows it from the
/// badge that the kernel put there. The log service never sees a badge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum From {
    /// The kernel.
    Kernel,
    /// The kernel's panic report of the last boot.
    LastReport,
    /// Why the root server had the node start again, of the last boot.
    LastWords,
    /// An entry, by its place in [`Node::entry`].
    Entry(usize),
    /// Somebody that no entry stands for.
    Nobody,
}

/// A line of the kernel's log ring.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KernelLine<'a> {
    pub from: From,
    /// Its number in the kernel's ring. It goes up, and stays the same if the
    /// ring is read again.
    pub number: u64,
    /// The node's count when it was written.
    pub at: u64,
    pub level: Level,
    /// How many lines were overwritten between it and the one before. They
    /// may have been anybody's.
    pub lost: u32,
    pub text: &'a str,
}

/// A server of the boot manifest, or the root server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub name: &'a str,
    /// It has a ring of its own, whether or not that is mapped yet. Its lines
    /// in the kernel's ring are copies then, and are skipped, but for those
    /// that say that they aren't ([`aspis_log::front::copied`]).
    pub has_ring: bool,
    /// Its lines never make a commit come sooner: storage's, its driver's
    /// and the log service's own. Else a warning about a slow commit would
    /// cause the next one.
    pub never_sooner: bool,
    /// It keeps the node's date, and is believed about it.
    pub gives_date: bool,
}

/// What the log service says of itself, for its own log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said<'a> {
    /// The node has no authority yet, so the log has no object.
    WaitsForIdentity,
    /// The disk has no room for the log.
    NoRoom,
    /// The log was made, or made anew because nobody could read it.
    Made { damaged: bool },
    /// The log keeps records for so many days, and has room for fewer.
    RoomFor { days: u32, room: u32 },
    /// The storage fails.
    StorageFails(Failed),
    /// How the last boot ended.
    LastBoot(&'a str),
    /// What this server has in its ring or its counters makes no sense.
    Nonsense { name: &'a str },
    /// A page of the log can't be read.
    BadPage { page: u32 },
    /// The date is so many days further on than the last boots' dates and the
    /// time since let expect. Nothing is erased by age until it has stood for
    /// a day.
    DateJumped { days: i64 },
}

/// The node, as the log service sees it.
pub trait Node {
    /// A server's ring, or the page of its counters.
    type Words: Words + ?Sized;

    /// The node's count.
    fn now(&self) -> u64;
    /// Whether the root server asked for a `stop`. A round looks after each
    /// of its parts, and ends early.
    fn stop_asked(&self) -> bool {
        false
    }
    /// The entries: number 0 is the root server, and then the manifest's, at
    /// most [`PLACES`](crate::form::PLACES).
    fn entry(&self, n: usize) -> Option<Entry<'_>>;
    /// An entry's ring, once it is mapped.
    fn ring(&self, n: usize) -> Option<&Self::Words>;
    /// An entry's page of counters, once it is mapped.
    fn counters(&self, n: usize) -> Option<&Self::Words>;
    /// The next line of the kernel's ring, from its oldest on. `None` if
    /// there is none now.
    fn kernel(&mut self) -> Option<KernelLine<'_>>;
    /// Starts the kernel's ring again from its oldest line.
    fn kernel_again(&mut self);
    /// What [`Node::remember`] was last given in this boot, by this run or
    /// one before. Anything else, such as zeros, makes a new boot.
    fn recall(&self) -> [u8; REMEMBERED];
    /// Keeps octets in memory that outlives the program, but not the boot.
    fn remember(&mut self, what: &[u8; REMEMBERED]);
    /// Puts a line into the log service's own log.
    fn say(&mut self, said: Said<'_>);
    /// There is something new to read.
    fn changed(&mut self);
}

/// The length of what is remembered over a restart.
pub const REMEMBERED: usize = 16;

/// Why a call on the storage failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    /// The volume can't reserve the space.
    NoRoom,
    /// It said no, and may say yes later. Nothing was done.
    Refused,
    /// The volume takes no change until it is mounted again, or the disk
    /// failed.
    Offline,
    /// **This page alone** can't be read: its block is damaged, or doesn't
    /// open. Only [`Storage::read`] says so, and then the page counts as one
    /// that makes no sense. The others may be fine.
    Unreadable,
    /// No answer came in time. It may have been done, or be done yet.
    NoAnswer,
}

/// The storage server, as `aspis.store/1` has it: an object is a row of
/// pages. A change of a page is seen at once, and is on the disk only once a
/// commit of the object is done.
pub trait Storage {
    /// The node's authorities, the newest first and then the one before. The
    /// newest is `None` on a disk that never had one.
    fn authorities(&mut self) -> Result<[Option<Uuid>; 2], Failed>;
    /// The volume's octets.
    fn volume(&mut self) -> Result<u64, Failed>;
    /// Opens an object, and gives its pages. `None` if there is none.
    fn open(&mut self, object: ObjectId) -> Result<Option<u32>, Failed>;
    /// Makes an object of zeros, and reserves all of its space.
    fn create(&mut self, object: ObjectId, pages: u32) -> Result<(), Failed>;
    /// Makes an open object longer, with zeros, and reserves the space. What
    /// is there stays. It is never made shorter.
    fn resize(&mut self, object: ObjectId, pages: u32) -> Result<(), Failed>;
    /// Deletes an object, if there is one. It is gone for good once
    /// [`Storage::gone`] says so, and until then no other of this name can be
    /// made.
    fn delete(&mut self, object: ObjectId) -> Result<(), Failed>;
    /// Makes an object's deletion durable, within so many milliseconds. It is
    /// no failure if there is no such object, not even a deleted one.
    fn gone(&mut self, object: ObjectId, within_ms: u32) -> Result<(), Failed>;
    /// Reads a page of an open object.
    fn read(&mut self, object: ObjectId, page: u32, into: &mut Page) -> Result<(), Failed>;
    /// Changes a page of an open object.
    fn write(&mut self, object: ObjectId, page: u32, from: &Page) -> Result<(), Failed>;
    /// Makes all changes of these objects durable, or none, within so many
    /// milliseconds. Each of them is there.
    fn commit(&mut self, objects: &[ObjectId], within_ms: u32) -> Result<(), Failed>;
}
