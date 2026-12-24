// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a [run](crate::run) needs from outside, as traits that its program
//! implements and its tests model. There is no type of the kernel's in it.
//!
//! **Every call that can wait gets the time by which it must return.** If
//! nobody has answered by then, or if the server is gone, the call says so
//! with `NoAnswer`. **That says nothing about whether it was done.** The run
//! finds out before it goes on.
//!
//! The other errors are the interfaces' own.

use alloc::{boxed::Box, vec::Vec};

use aspis_crypto::composite::{PREHASH_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use aspis_interfaces::aspis::{
    authz::v1::types as authz,
    keys::{manage::v1::types as manage, v1::types as keys},
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_time::Date;
use aspis_tree::Path;
use aspis_x509::RealmDomain;

use crate::{
    disk::RecoveryKey,
    genesis::{FileKind, Genesis},
    questions::{Purpose, Row},
};

/// The octets of a public key.
pub type PublicKey = [u8; PUBLIC_KEY_LEN];
/// The octets of a signature.
pub type Signature = [u8; SIGNATURE_LEN];
/// The SHA-512 digest of what is to be signed.
pub type Digest = [u8; PREHASH_LEN];

/// The longest piece of the root key's file in one call.
pub const PIECE: usize = 768;

/// A time of the monotonic clock, in nanoseconds.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Time(pub u64);

impl Time {
    /// The time `nanos` later.
    pub const fn after(self, nanos: u64) -> Self {
        Self(self.0.saturating_add(nanos))
    }

    /// How long after `earlier` it is.
    pub const fn since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}

/// A second, in nanoseconds.
pub const SECOND: u64 = 1_000_000_000;

/// The monotonic clock.
pub trait Clock {
    /// The time now. It never waits.
    fn now(&mut self) -> Time;
}

/// An eventcount that advances when a service would say something else.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Point {
    /// The key service's (`aspis.keys.manage`).
    Keys,
    /// The authorization service's (`aspis.authz`).
    Authz,
    /// The time service's (`aspis.time`).
    Time,
}

/// Waiting for a service.
pub trait Points {
    /// The eventcount now. It asks nobody. If it can't be read, as when its
    /// service is starting again, it is any number.
    fn count(&mut self, point: Point) -> u64;

    /// Returns once the eventcount is above `seen`, or at `until`. It may
    /// return earlier for no reason.
    fn wait(&mut self, point: Point, seen: u64, until: Time);
}

/// The log.
pub trait Log {
    /// Writes one line, which has no line break. **Everybody may read it.**
    fn line(&mut self, line: &str);
}

/// Whether an error says that nobody answered.
pub trait Lost {
    /// Whether it does.
    fn is_lost(&self) -> bool;
}

macro_rules! lost {
    ($($name:ident),*) => {
        $(impl Lost for $name {
            fn is_lost(&self) -> bool {
                *self == $name::NoAnswer
            }
        })*
    };
}
lost!(
    KeyError,
    RootError,
    SignError,
    NowError,
    ConfirmError,
    EntropyError,
    SequenceError,
    SetError,
    ReadError
);

/// Nobody answered a call that always has an answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NoAnswer;

impl Lost for NoAnswer {
    fn is_lost(&self) -> bool {
        true
    }
}

// ---- The key service ----------------------------------------------------

/// The key service's `status` (`aspis.keys.manage`), as far as a run needs
/// it.
#[derive(Clone, PartialEq, Debug)]
pub struct KeyStatus {
    /// What it is doing.
    pub phase: manage::Phase,
    /// Why it doesn't go on, or makes no more keys.
    pub problem: Option<manage::Problem>,
    /// What it can't go on without.
    pub waits_for: Option<keys::WaitsFor>,
    /// The node's authority, once it is stored.
    pub node: Option<Uuid>,
    /// The authority that the node had before.
    pub former: Option<Uuid>,
    /// The realm that the node's identity is certified for.
    pub realm: Option<RealmDomain>,
    /// Which emergency key is stored in the node's identity, if there is one.
    pub emergency: Option<EmergencyDigest>,
}

/// Why the key service didn't do something (`aspis.keys.manage`).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum KeyError {
    /// Nobody answered.
    NoAnswer,
    /// Not yet.
    NotNow(keys::WaitsFor),
    /// Not in this boot.
    Stopped,
    /// The purpose has this key.
    Exists(ObjectId),
    /// No key is ready, or there is no operational key yet.
    NoSpare,
    /// The key table is full.
    NoRoom,
    /// There is no such key, or no damaged row of that number.
    NoSuchKey,
    /// The key can't be opened.
    Damaged,
    /// The storage server didn't make the change.
    StorageOffline,
    /// Whether it did isn't known.
    Unfinished,
    /// The identity is certified for another realm.
    OtherRealm,
    /// It isn't a realm's domain name.
    BadRealm,
    /// It isn't a date that a certificate can have.
    BadDate,
    /// The key service doesn't have this emergency key. Nothing was signed or
    /// stored.
    NoEmergency,
}

/// Why a certificate authority's (CA's) key didn't sign (`aspis.keys`).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SignError {
    /// Nobody answered.
    NoAnswer,
    /// Not yet.
    NotNow(keys::WaitsFor),
    /// The key waits for a person to confirm it.
    Locked,
    /// There is no such key.
    NoKey,
    /// Not in this boot.
    Stopped,
}

/// The key service, for the keys that a node keeps.
pub trait KeyService {
    /// `status`.
    fn status(&mut self, until: Time) -> Result<KeyStatus, NoAnswer>;

    /// `list`: the rows that aren't empty.
    fn list(&mut self, until: Time) -> Result<Vec<Row>, NoAnswer>;

    /// `create`.
    fn create(&mut self, purpose: Purpose, until: Time) -> Result<ObjectId, KeyError>;

    /// `destroy`.
    fn destroy(&mut self, key: &ObjectId, until: Time) -> Result<(), KeyError>;

    /// `destroy_row`, for a row that is damaged.
    fn destroy_row(&mut self, row: u8, until: Time) -> Result<(), KeyError>;

    /// `public_key`: of `key`, or of the genesis key.
    fn public_key(
        &mut self,
        key: Option<&ObjectId>,
        until: Time,
    ) -> Result<Box<PublicKey>, KeyError>;

    /// `certify_node`: the node's certificate, in DER. With `emergency`, the
    /// node's identity gets that emergency key, which the key service must
    /// have in memory still.
    fn certify_node(
        &mut self,
        realm: &RealmDomain,
        at: Date,
        emergency: Option<&EmergencyDigest>,
        until: Time,
    ) -> Result<Vec<u8>, KeyError>;

    /// `sign` of `aspis.keys`, in a session for this key's purpose, which is
    /// one of the two CAs'. If the session is of another key, it is
    /// [`SignError::NoKey`].
    fn sign(
        &mut self,
        purpose: Purpose,
        key: &ObjectId,
        digest: &Digest,
        until: Time,
    ) -> Result<Box<Signature>, SignError>;
}

/// The SHA3-256 of an emergency public key, to which copies of crashed
/// servers' memory are encrypted (ADR 0098, rule 3).
pub type EmergencyDigest = [u8; 32];

/// What `make` and `open` of `aspis.keys.root` say of a root key.
pub struct RootPublic {
    /// The root's public key.
    pub public_key: Box<PublicKey>,
    /// The emergency key whose secret goes with it.
    pub emergency: EmergencyDigest,
}

/// Why something wasn't done with the root key (`aspis.keys.root`).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum RootError {
    /// Nobody answered.
    NoAnswer,
    /// Not yet.
    NotNow(keys::WaitsFor),
    /// Not in this boot.
    Stopped,
    /// No key is ready to become the root key.
    NoSpare,
    /// Another client has the root key.
    Busy,
    /// There is none, or it was erased.
    NoRoot,
    /// It wasn't encrypted, or its file is erased.
    NotSealed,
    /// It came from a file.
    AlreadySaved,
    /// The piece doesn't fit where the last one ended.
    OutOfOrder {
        /// The octets that are staged.
        filled: u16,
    },
    /// It isn't a file that this recovery key opens, or not this key's.
    BadFile,
    /// No copy of the key was read back.
    Unchecked,
    /// It has made as many signatures as it may.
    UsedUp,
}

/// The key service, for a realm's root key.
pub trait RootKey {
    /// `make`.
    fn make(
        &mut self,
        realm: &ObjectId,
        generation: u32,
        until: Time,
    ) -> Result<RootPublic, RootError>;

    /// `fill`, with at most [`PIECE`] octets.
    fn fill(&mut self, offset: u16, piece: &[u8], until: Time) -> Result<(), RootError>;

    /// `open`.
    fn open(
        &mut self,
        length: u16,
        recovery: &RecoveryKey,
        until: Time,
    ) -> Result<RootPublic, RootError>;

    /// `sign`, which counts.
    fn sign(&mut self, digest: &Digest, until: Time) -> Result<Box<Signature>, RootError>;

    /// `emergency`: the emergency public key whose digest `make` gave.
    fn emergency(&mut self, until: Time) -> Result<Vec<u8>, RootError>;

    /// `seal`.
    fn seal(&mut self, until: Time) -> Result<(), RootError>;

    /// `sealed`: the encrypted file.
    fn sealed(&mut self, until: Time) -> Result<Vec<u8>, RootError>;

    /// `recovery`: the key that the file is encrypted under. It goes from the
    /// message into a buffer that clears itself, and nowhere else. A message
    /// without one is [`RootError::NotSealed`].
    fn recovery(&mut self, until: Time) -> Result<RecoveryKey, RootError>;

    /// `check`.
    fn check(&mut self, length: u16, recovery: &RecoveryKey, until: Time) -> Result<(), RootError>;

    /// `end`.
    fn end(&mut self, until: Time) -> Result<(), RootError>;

    /// Closes the session, whatever state it is in. The key service then
    /// erases what is left of the root key. It waits for nobody.
    fn leave(&mut self);
}

// ---- The time service ---------------------------------------------------

/// Why the clock's last reading wasn't taken, or why there is no date
/// (`aspis.time.control`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Problem {
    /// It is before the floor.
    BeforeFloor,
    /// It is too far ahead of the floor.
    FarAhead,
    /// It has moved away from where it was.
    Jumped,
    /// Public time servers agree on another time than the node's or a
    /// person's.
    NetworkDiffers,
    /// Something that this version doesn't know.
    Other(u8),
}

/// What has become of asking public time servers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Network {
    /// Nobody has said that they ask. The node has no such program, or it
    /// hasn't started yet.
    Absent,
    /// The program was told to ask nobody.
    Off,
    /// It is asking.
    Trying,
    /// The node has no address that reaches them.
    NoAddress,
    /// The node knows no name server.
    NoNameServer,
    /// Too few of them answered.
    NoAnswer,
    /// Too few of those that answered agree.
    Disagree,
    /// They agreed, and their time was taken.
    Agreed,
    /// They agreed, and their time was refused.
    Refused,
}

/// The time service's `clock` (`aspis.time.control`).
///
/// `by_person` and `network` are fields of `clock` too, for the program that
/// asks public time servers. The ceremony's program hands both on as the time
/// service gave them, and makes up neither: [`Network::Absent`] is only for a
/// node on which nobody has said that they ask.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Shown {
    /// What the hardware clock says, corrected, if it was read.
    pub time: Option<Date>,
    /// The node's count at which it was that time, for `confirm`.
    pub at: u64,
    /// Whether somebody vouched for the hardware clock.
    pub trusted: bool,
    /// Why the last reading wasn't taken.
    pub problem: Option<Problem>,
    /// The last confirmation's number, 0 for none in this run.
    pub confirmed: u64,
    /// The last confirmation whose record is on the disk.
    pub durable: u64,
    /// Whether the record on the disk trusts the hardware clock.
    pub trust_stored: bool,
    /// The last confirmation that a person gave, 0 for none.
    pub by_person: u64,
    /// What has become of asking public time servers.
    pub network: Network,
}

/// Why there is no date (`aspis.time`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NowError {
    /// Nobody answered.
    NoAnswer,
    /// The node has none that it may rely on.
    NoTime,
}

/// Why a time wasn't taken (`aspis.time.control`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfirmError {
    /// Nobody answered.
    NoAnswer,
    /// It is before the image was built.
    BeforeBuild(Date),
    /// It is before a time that was confirmed earlier.
    BeforeFloor(Date),
    /// The count isn't one from the last hour.
    BadMoment,
    /// The service hasn't read its record yet.
    Loading,
    /// The machine stood still since that moment.
    ClockMoved,
}

/// The time service.
pub trait TimeService {
    /// The date, by `now` of `aspis.time`.
    fn date(&mut self, until: Time) -> Result<Date, NowError>;

    /// `clock`.
    fn clock(&mut self, until: Time) -> Result<Shown, NoAnswer>;

    /// `confirm`. It gives the confirmation's number.
    fn confirm(
        &mut self,
        time: Date,
        at: u64,
        go_back: bool,
        until: Time,
    ) -> Result<u64, ConfirmError>;
}

// ---- Random octets, and numbers for IDs ---------------------------------

/// Why the entropy service gave no octets (`aspis.entropy`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EntropyError {
    /// Nobody answered.
    NoAnswer,
    /// It has none yet.
    NotYet,
}

/// The entropy service.
///
/// **An answer may be older than a restore** that came while it was on its
/// way, and a copy of this machine then has the same octets (ADR 0076, rule
/// 8). Nothing here looks for that. A program that fills `out` with
/// `aspis_random::Random::fill` gives none from before a restore.
pub trait Entropy {
    /// Fills `out`, at most 512 octets.
    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), EntropyError>;
}

/// Why there are no numbers (`aspis.sequence`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SequenceError {
    /// Nobody answered. Numbers that were given and lost are a gap.
    NoAnswer,
    /// The volume has no counter for this authority.
    NoSuchAuthority,
    /// The authority has no number left.
    Exhausted,
    /// The volume has stopped.
    VolumeOffline,
}

/// The storage server's sequence numbers.
pub trait Sequence {
    /// `reserve`: the first and the last of the next `count` numbers.
    fn reserve(
        &mut self,
        authority: &Uuid,
        count: u32,
        until: Time,
    ) -> Result<(u64, u64), SequenceError>;
}

// ---- The authorization service ------------------------------------------

/// The authorization service's `status` (`aspis.authz`), as far as a run
/// needs it.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct AuthzStatus {
    /// What it is doing.
    pub phase: authz::Phase,
    /// The realm, if there is one and it is known.
    pub realm: Option<ObjectId>,
    /// The newest epoch that is stored, or 0.
    pub epoch: u64,
    /// The newest that is signed, or 0.
    pub signed_epoch: u64,
    /// The number of the newest revocation list (CRL), or 0.
    pub crl_number: u64,
}

/// Why the authorization service didn't change anything, or didn't finish
/// (`aspis.authz`).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SetError {
    /// Nobody answered.
    NoAnswer,
    /// Something is wrong with this change or file, or with the whole call.
    Invalid {
        /// What.
        why: authz::Why,
        /// The place of the change or the file, from 0.
        index: Option<u16>,
    },
    /// The tree or the volume is full.
    NoSpace,
    /// Too many places on the disk would change.
    Spread,
    /// The audit log is full.
    LogFull,
    /// There is a realm already.
    Sealed,
    /// The disk has no state under the authority that `settle` names.
    NoState,
    /// Nothing was changed, and another try may do.
    NotNow(authz::WaitsFor),
    /// It is stored as this epoch, and will be signed.
    Unsigned(u64),
    /// Nobody knows yet whether it was stored.
    Unfinished,
    /// An error that this call can't have.
    Other,
}

/// `newest` of `aspis.tree`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Newest {
    /// The signed root, if there is one that may be served.
    pub root: Option<Vec<u8>>,
    /// Whether no later epoch waits for its signature.
    pub current: bool,
    /// The number of the newest CRL.
    pub crl_number: u64,
}

/// A part of something, and the length of the whole.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Part {
    /// The octets, from the asked place on.
    pub part: Vec<u8>,
    /// The octets of the whole.
    pub length: u32,
}

/// Why nothing can be read (`aspis.tree`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReadError {
    /// Nobody answered.
    NoAnswer,
    /// Not at the moment.
    NotNow,
    /// The tree is at this epoch.
    Moved(u64),
    /// There is no such record, or no such file.
    NotThere,
    /// An error that this call can't have.
    Other,
}

/// The authorization service, in a session of the ceremony's.
pub trait Authz {
    /// `status`.
    fn authz_status(&mut self, until: Time) -> Result<AuthzStatus, NoAnswer>;

    /// `settle`: what a person says of a realm on this disk. `was` is the
    /// authority that the disk had then, or None if there never was one.
    fn settle(&mut self, node: &Uuid, was: Option<&Uuid>, until: Time) -> Result<(), SetError>;

    /// `found`, on behalf of `actor`. It gives the epoch.
    fn found(
        &mut self,
        realm: &ObjectId,
        genesis: &Genesis,
        actor: &ObjectId,
        until: Time,
    ) -> Result<u64, SetError>;

    /// `set_crl`. It gives the epoch.
    fn set_crl(&mut self, crl: &[u8], until: Time) -> Result<u64, SetError>;

    /// `newest` of `aspis.tree`.
    fn newest(&mut self, until: Time) -> Result<Newest, ReadError>;

    /// `list` of `aspis.tree`: canonical `item`s, one after another, and
    /// whether there may be more.
    fn items(
        &mut self,
        epoch: u64,
        under: &[u8],
        after: Option<&Path>,
        until: Time,
    ) -> Result<(Vec<u8>, bool), ReadError>;

    /// `record` of `aspis.tree`.
    fn record(
        &mut self,
        epoch: u64,
        path: &Path,
        from: u32,
        until: Time,
    ) -> Result<Part, ReadError>;

    /// `file` of `aspis.tree`.
    fn file(&mut self, kind: FileKind, from: u32, until: Time) -> Result<Part, ReadError>;
}

// ---- The ceremony's own disk --------------------------------------------

/// The disk failed, or didn't answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DriveError;

/// The ceremony's own disk.
///
/// **A disk that was taken out is gone.** Every call then fails until
/// [`open_again`](Drive::open_again), also if the same disk or another one is
/// in its place by then. So a run never takes one disk for another without a
/// look at what it holds.
pub trait Drive {
    /// Fills `to`, a whole number of sectors, from sector `first` on.
    fn read_sectors(&mut self, first: u32, to: &mut [u8], until: Time) -> Result<(), DriveError>;

    /// Writes `from`, a whole number of sectors, from sector `first` on.
    fn write_sectors(&mut self, first: u32, from: &[u8], until: Time) -> Result<(), DriveError>;

    /// Returns once everything that was written stays if the power goes.
    fn flush(&mut self, until: Time) -> Result<(), DriveError>;

    /// Opens the disk that is there now, so that what is read next comes from
    /// it, and from no buffer.
    fn open_again(&mut self, until: Time) -> Result<(), DriveError>;
}

/// All of it.
pub trait World:
    Clock + Points + Log + KeyService + RootKey + TimeService + Entropy + Sequence + Authz + Drive
{
}

impl<T> World for T where
    T: Clock
        + Points
        + Log
        + KeyService
        + RootKey
        + TimeService
        + Entropy
        + Sequence
        + Authz
        + Drive
{
}
