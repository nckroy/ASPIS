// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a replica needs from outside: the service it reads from
//! (`aspis.tree`), and the date. Its owner implements both, and the tests
//! model them.
//!
//! **Nothing that a source says is believed,** but where a comment says so.
//! Every call of it ends in the time that the implementation gives it, and a
//! call that wasn't answered is [`Refused::NotNow`].

use alloc::vec::Vec;

use aspis_interfaces::aspis::tree::v1::types::FileKind;
use aspis_tree::Path;

/// A time of the node's monotonic clock, in nanoseconds.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Time(pub u64);

/// A second, in nanoseconds.
pub const SECOND: u64 = 1_000_000_000;

impl Time {
    /// The time `nanos` later.
    pub const fn after(self, nanos: u64) -> Self {
        Self(self.0.saturating_add(nanos))
    }

    /// How long after `earlier` it is, or 0.
    pub const fn since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}

/// Why the source gave nothing (`aspis.tree`'s errors).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// It can't say at the moment, it doesn't let this program ask, or it
    /// didn't answer.
    NotNow,
    /// The newest epoch that it has stored is this one.
    Moved(u64),
    /// It no longer has what that epoch changed.
    Gone,
    /// There is no such record or file.
    Absent,
}

/// `newest`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Newest {
    /// The newest signed root's octets.
    pub root: Option<Vec<u8>>,
    /// Whether no later epoch waits for its signature.
    pub current: bool,
    /// The number of the newest CRL.
    pub crl_number: u64,
}

/// `trust`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Trust {
    /// The certificate of the key that signs the roots.
    pub certificate: Vec<u8>,
    /// The number of the root's CRL.
    pub crl_number: u64,
    /// Its length, for `file`.
    pub crl_length: u32,
}

/// A part of something, and how long the whole is.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Part {
    /// The octets.
    pub octets: Vec<u8>,
    /// How many there are in all.
    pub length: u32,
}

/// `list`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Page {
    /// Canonical `item`s of `aspis.tree/1`, one after another.
    pub items: Vec<u8>,
    /// Whether there may be more after them.
    pub more: bool,
}

/// `prove`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Proved {
    /// The epoch of the root that the proof is for.
    pub epoch: u64,
    /// The record, if there is one and it is short.
    pub record: Option<Vec<u8>>,
    /// The proof.
    pub proof: Vec<u8>,
}

/// The methods of `aspis.tree/1` that a replica calls. Each is one call.
pub trait Source {
    /// The newest signed root.
    fn newest(&mut self) -> Result<Newest, Refused>;

    /// The certificate of the key that signs, and which CRL there is.
    fn trust(&mut self) -> Result<Trust, Refused>;

    /// A public file of the realm, from octet `from` on.
    fn file(&mut self, which: FileKind, from: u32) -> Result<Part, Refused>;

    /// What an epoch changed: one `what` of `aspis.audit/1`, from octet
    /// `from` on.
    fn changes(&mut self, epoch: u64, from: u32) -> Result<Part, Refused>;

    /// The whole tree, after this place.
    fn list(&mut self, epoch: u64, after: Option<[u8; Path::LEN]>) -> Result<Page, Refused>;

    /// A record, from octet `from` on.
    fn record(&mut self, epoch: u64, path: &Path, from: u32) -> Result<Part, Refused>;

    /// What the newest signed root says of a path.
    fn prove(&mut self, path: &Path) -> Result<Proved, Refused>;
}

/// The node's date (`aspis.time`).
pub trait Clock {
    /// The date in seconds since 1970, or `None` if the node has none that it
    /// may rely on. It is asked for only when a certificate or a CRL is new.
    fn date(&mut self) -> Option<i64>;
}

/// All of it.
pub trait World: Source + Clock {}

impl<T: Source + Clock> World for T {}

/// A source and a date that come from two services, as one [`World`].
#[derive(Clone, Debug)]
pub struct Both<S, C> {
    /// The authorization service.
    pub source: S,
    /// The date.
    pub clock: C,
}

impl<S: Source, C> Source for Both<S, C> {
    fn newest(&mut self) -> Result<Newest, Refused> {
        self.source.newest()
    }

    fn trust(&mut self) -> Result<Trust, Refused> {
        self.source.trust()
    }

    fn file(&mut self, which: FileKind, from: u32) -> Result<Part, Refused> {
        self.source.file(which, from)
    }

    fn changes(&mut self, epoch: u64, from: u32) -> Result<Part, Refused> {
        self.source.changes(epoch, from)
    }

    fn list(&mut self, epoch: u64, after: Option<[u8; Path::LEN]>) -> Result<Page, Refused> {
        self.source.list(epoch, after)
    }

    fn record(&mut self, epoch: u64, path: &Path, from: u32) -> Result<Part, Refused> {
        self.source.record(epoch, path, from)
    }

    fn prove(&mut self, path: &Path) -> Result<Proved, Refused> {
        self.source.prove(path)
    }
}

impl<S, C: Clock> Clock for Both<S, C> {
    fn date(&mut self) -> Option<i64> {
        self.clock.date()
    }
}
