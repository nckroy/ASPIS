// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a run ends, and why it stops, in words for a person.

use alloc::vec::Vec;
use core::fmt::{self, Display, Formatter};

use aspis_interfaces::aspis::{
    authz::v1::types as authz,
    keys::{manage::v1::types as manage, v1::types as keys},
};
use aspis_object_id::ObjectId;
use aspis_time::Date;
use aspis_x509::fingerprint::Fingerprint;

use crate::{
    certificates,
    disk::DiskError,
    genesis, questions,
    questions::{Question, Row},
    world::{
        ConfirmError, DriveError, KeyError, Point, Problem, ReadError, RootError, SequenceError,
        SetError, SignError,
    },
};

/// A step of a run. A session that only renews the revocation list (CRL) has
/// fewer.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[repr(u8)]
pub enum Step {
    /// What is there?
    Look = 1,
    /// Every question, at once.
    Ask = 2,
    /// The time, confirmed and stored.
    Clock = 3,
    /// Leftover keys are destroyed.
    Clear = 4,
    /// The realm's IDs and its four keys, or the saved root key.
    Keys = 5,
    /// The certificates and the CRL.
    Sign = 6,
    /// The root key is saved, read back and erased.
    Save = 7,
    /// The founding node's certificate.
    Node = 8,
    /// The authorization service stores it.
    Commit = 9,
    /// The results.
    Tell = 10,
}

impl Display for Step {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let what = match self {
            Self::Look => "what is there",
            Self::Ask => "the questions",
            Self::Clock => "the clock",
            Self::Clear => "clear up",
            Self::Keys => "the keys",
            Self::Sign => "the certificates and the revocation list",
            Self::Save => "save the root key",
            Self::Node => "the node's certificate",
            Self::Commit => "the commit",
            Self::Tell => "the results",
        };
        write!(f, "step {}: {what}", *self as u8)
    }
}

/// How a run ended.
#[derive(Clone, PartialEq, Debug)]
pub enum End {
    /// There is no realm, and these questions are open. The log has them.
    Open(Vec<Question>),
    /// The realm was founded.
    Founded {
        /// The realm.
        realm: ObjectId,
        /// What a person compares to know it.
        fingerprint: Fingerprint,
    },
    /// The realm is there, its new CRL as well.
    Renewed {
        /// The realm.
        realm: ObjectId,
        /// The CRL's number.
        number: u64,
    },
    /// The realm was there already, and nothing was asked for. The questions
    /// are those of a session that renews its CRL.
    Stands {
        /// The realm.
        realm: ObjectId,
        /// What is open.
        questions: Vec<Question>,
    },
    /// **The realm exists,** and its newest epoch isn't signed yet. The
    /// authorization service goes on trying, and the next start writes the
    /// results.
    Unsigned {
        /// The realm.
        realm: ObjectId,
    },
    /// The run stopped.
    Stopped {
        /// In which step.
        step: Step,
        /// Why.
        why: Stop,
        /// What is known of a realm.
        realm: Known,
    },
}

/// What a run that stopped knows of a realm on the node's disk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Known {
    /// This run has made none. If it stopped in its first step, it doesn't
    /// know whether there is one.
    NotMade,
    /// There is this one.
    There(ObjectId),
    /// This one may be there: nobody said whether it was stored.
    InDoubt(ObjectId),
}

/// Whom a run asks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Service {
    /// The key service.
    Keys,
    /// The authorization service.
    Authz,
    /// The time service.
    Time,
    /// The entropy service.
    Entropy,
    /// The storage server's sequence numbers.
    Sequence,
    /// The ceremony's own disk.
    Disk,
}

impl Service {
    /// The eventcount to wait for when it is silent. For those without one
    /// it is another's, since only the time counts then.
    pub(super) const fn point(self) -> Point {
        match self {
            Self::Authz => Point::Authz,
            Self::Time => Point::Time,
            _ => Point::Keys,
        }
    }
}

/// What a run waited for until a limit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Awaited {
    /// The node's identity.
    Node,
    /// The authorization service, which was starting.
    Authz,
    /// The node's operational key.
    Operational,
    /// A key that is ready to be used.
    Spare,
    /// What became of a change in the key service.
    Change,
    /// The key service, to clear the rows of keys that were destroyed.
    Cleared,
    /// A date.
    Date,
    /// The time service, to store what was confirmed.
    Stored,
    /// The entropy service.
    Entropy,
}

/// What a disk has of a part of a saved root key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Saved {
    /// It is there.
    There,
    /// Its place is empty.
    Missing,
    /// Something is in its place, and isn't this part.
    Damaged,
}

/// Why a run stopped. **Nothing in it is a secret.**
#[derive(Clone, PartialEq, Debug)]
pub enum Stop {
    /// The run took 3 hours.
    Deadline,
    /// It wasn't there in time.
    Late(Awaited),
    /// The same, and this is what the key service said it can't go on
    /// without.
    KeysLate(Awaited, keys::WaitsFor),
    /// Nobody answered.
    Silent(Service),
    /// The questions can't be asked.
    Questions(questions::Stop),
    /// The answers on the disk aren't the record that they should be.
    Answers(DiskError<DriveError>),

    /// The key service doesn't go on in this boot.
    KeysStopped(Option<manage::Problem>),
    /// The key service refused.
    Keys(KeyError),
    /// The key service refused something of the root key.
    Root(RootError),
    /// The key service didn't sign.
    Sign(SignError),
    /// The node isn't the one that the answers were for.
    OtherNode,
    /// The key table isn't as question 6 showed it, or as this run left it.
    /// This row is another.
    Table(Option<Row>),
    /// This key, which the run didn't make, has a purpose of the realm's.
    Exists(ObjectId),
    /// The node's genesis key isn't the one that its authority comes from.
    Genesis,
    /// The emergency public key that the key service gave isn't the one whose
    /// digest it gave with the root key.
    EmergencyKey,
    /// The key service started again since it erased the root key, and has lost
    /// the emergency key that belongs to it.
    NoEmergency,
    /// The node has another emergency key than the root key's, or none.
    OtherEmergency,

    /// There is a realm, or it looks like one, and the service can't read it.
    Damaged,
    /// The disk was restored or copied, and its realm waits for a new key.
    Restored(Option<ObjectId>),
    /// The authorization service is in a phase that this version doesn't
    /// know, or in one that leaves open whether there is a realm.
    Phase(u8),
    /// It didn't take what a person said of an earlier realm.
    Settle(SetError),
    /// It refused the realm or the CRL.
    Refused(SetError),
    /// It didn't store it, in 3 tries.
    NotStored,
    /// It has another realm than this run's.
    OtherRealm(Option<ObjectId>),
    /// It can't be read.
    Read(ReadError),
    /// The signed root isn't what this run handed in.
    OtherRoot,

    /// The hardware clock was never read.
    NoClock,
    /// The clock's time, with what a person adds to it, isn't when the person
    /// said that it would be. It holds that sum.
    Outside(Option<Date>),
    /// The time service refused the time.
    Confirm(ConfirmError),
    /// The clock wasn't trusted afterwards, 3 times.
    NotTrusted(Option<Problem>),
    /// Somebody else confirmed a time meanwhile.
    SomebodyElse,
    /// Public time servers agree on another time.
    NetworkDiffers,

    /// The entropy service gave zeros.
    Zeros,
    /// There are no numbers for object IDs.
    Sequence(SequenceError),
    /// A certificate, a request or the CRL is wrong.
    Certificate(certificates::Error),
    /// The first tree can't be written.
    Tree(genesis::Error),
    /// The disk didn't give the root key back, 3 times.
    NotKept,
    /// The disk doesn't have both the root key's file and its recovery key.
    NotSaved {
        /// What it has of the file.
        file: Saved,
        /// What it has of the recovery key.
        recovery: Saved,
    },
    /// The disk isn't the one that the questions were about, or doesn't hold
    /// what this run wrote to it.
    OtherDisk,
    /// The saved root key isn't this realm's.
    OtherRootKey,
}

impl Display for End {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open(open) => {
                f.write_str("There is no realm, and nothing was changed. ")?;
                numbers(f, open)
            }
            Self::Founded { realm, fingerprint } => {
                write!(f, "The realm {realm} was founded. Its fingerprint is ")?;
                hexadecimal(f, fingerprint.as_octets())?;
                f.write_str(
                    ". The root key's file also has the emergency key for encrypted copies of \
                     crashed servers' memory. It counts from the node's next start",
                )
            }
            Self::Renewed { realm, number } => {
                write!(
                    f,
                    "The realm {realm} has a new revocation list, number {number}"
                )
            }
            Self::Stands { realm, questions } => {
                write!(
                    f,
                    "The realm {realm} exists, and nothing of it was changed. "
                )?;
                numbers(f, questions)
            }
            Self::Unsigned { realm } => write!(
                f,
                "The realm {realm} exists, and its newest epoch isn't signed yet. The next start \
                 writes the results"
            ),
            Self::Stopped { step, why, realm } => {
                write!(f, "Stopped in {step}. {why}. ")?;
                match realm {
                    Known::NotMade => f.write_str("This run made no realm"),
                    Known::There(realm) => write!(f, "The realm {realm} exists"),
                    Known::InDoubt(realm) => write!(
                        f,
                        "Nobody knows yet whether the realm {realm} exists. The next start says it"
                    ),
                }
            }
        }
    }
}

/// Which questions are open.
fn numbers(f: &mut Formatter<'_>, open: &[Question]) -> fmt::Result {
    f.write_str("Open questions:")?;
    for (i, question) in open.iter().enumerate() {
        f.write_str(if i == 0 { " " } else { ", " })?;
        write!(f, "{}", question.number as u8)?;
    }
    Ok(())
}

pub(super) fn hexadecimal(f: &mut Formatter<'_>, octets: &[u8]) -> fmt::Result {
    octets.iter().try_for_each(|octet| write!(f, "{octet:02x}"))
}

impl Display for Service {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Keys => "The key service",
            Self::Authz => "The authorization service",
            Self::Time => "The time service",
            Self::Entropy => "The entropy service",
            Self::Sequence => "The storage server",
            Self::Disk => "The ceremony's disk",
        })
    }
}

impl Display for Saved {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::There => "there",
            Self::Missing => "missing",
            Self::Damaged => "damaged",
        })
    }
}

impl Display for Awaited {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Node => "The node has no identity yet",
            Self::Authz => "The authorization service is still starting",
            Self::Operational => "The node has no operational key yet",
            Self::Spare => "The key service has no key ready",
            Self::Change => "Nobody knows yet what became of a change to the keys",
            Self::Cleared => "The rows of destroyed keys weren't cleared",
            Self::Date => "The node has no date that it may rely on",
            Self::Stored => "The confirmed time wasn't stored",
            Self::Entropy => "The entropy service has no random octets yet",
        })
    }
}

/// What the key service waits for.
pub(super) const fn waits_for(what: keys::WaitsFor) -> &'static str {
    use keys::WaitsFor as W;
    match what {
        W::DECIDING => "whether the disk is this machine's",
        W::RENEWING => "a new identity",
        W::RESEED => "a new seed of the entropy service",
        W::ENTROPY => "physical entropy",
        W::STORAGE => "the storage server",
        W::ROOT_KEY => "the end of a root key's session",
        _ => "something that this version doesn't know",
    }
}

impl Display for Stop {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deadline => f.write_str("The run took as long as it may, 3 hours"),
            Self::Late(what) => write!(f, "{what}, and the wait is over"),
            Self::KeysLate(what, waits) => write!(
                f,
                "{what}, and the wait is over. The key service waits for {}",
                waits_for(*waits)
            ),
            Self::Silent(service) => write!(f, "{service} didn't answer"),
            Self::Questions(stop) => write!(f, "{stop}"),
            Self::Answers(error) => write!(f, "The answers on the disk can't be read: {error:?}"),
            Self::KeysStopped(problem) => {
                f.write_str("The key service doesn't go on in this boot: ")?;
                f.write_str(match *problem {
                    Some(manage::Problem::NEW_MACHINE) => {
                        "the machine was restored or copied while it ran"
                    }
                    Some(manage::Problem::DAMAGED) => "the node's identity is damaged",
                    Some(manage::Problem::UNKNOWN_FORMAT) => {
                        "the node's identity has a format that it doesn't know"
                    }
                    Some(manage::Problem::NO_KEY_FOUND) => "eight searches found no key",
                    Some(manage::Problem::AUTHORITIES_FULL) => {
                        "the disk has no room for another identity"
                    }
                    _ => "it didn't say why",
                })
            }
            Self::Keys(KeyError::NotNow(waits))
            | Self::Root(RootError::NotNow(waits))
            | Self::Sign(SignError::NotNow(waits)) => {
                write!(f, "The key service waits for {}", waits_for(*waits))
            }
            Self::Keys(error) => write!(f, "The key service refused: {error:?}"),
            Self::Root(RootError::NoRoot) => {
                f.write_str("The root key is gone. The machine was resumed, or 3 hours have passed")
            }
            Self::Root(error) => write!(f, "The key service refused the root key: {error:?}"),
            Self::Sign(error) => write!(f, "The key service didn't sign: {error:?}"),
            Self::OtherNode => f.write_str("The node has another identity than at the start"),
            Self::Table(row) => {
                f.write_str("The key table has changed")?;
                match row {
                    Some(row) => write!(f, " in row {}", row.row),
                    None => Ok(()),
                }
            }
            Self::Exists(key) => write!(f, "Somebody else made a key for the realm: {key}"),
            Self::Genesis => f.write_str("The node's authority isn't its genesis key's"),
            Self::EmergencyKey => f.write_str(
                "The key service gave another emergency key than the one that goes with the root \
                 key",
            ),
            Self::NoEmergency => f.write_str(
                "The key service started again, and has lost the emergency key of this run's root \
                 key. The next run makes both again",
            ),
            Self::OtherEmergency => f.write_str(
                "The node's emergency key isn't the one whose secret was saved with the root key",
            ),
            Self::Damaged => f.write_str(
                "The authorization service can't read what it stored. There may be a realm",
            ),
            Self::Restored(_) => f.write_str(
                "The disk was restored or copied. Its realm needs a new key for its tree first",
            ),
            Self::Phase(phase) if *phase == authz::Phase::UNKNOWN.0 => {
                f.write_str("The authorization service doesn't know whether the disk has a realm")
            }
            Self::Phase(phase) => write!(f, "The authorization service is in phase {phase}"),
            Self::Settle(SetError::NoState) => {
                f.write_str("The disk has no realm of the authority that question 8's answer names")
            }
            Self::Settle(error) => write!(f, "Question 8's answer wasn't taken: {error:?}"),
            Self::Refused(error) => write!(f, "The authorization service refused: {error:?}"),
            Self::NotStored => f.write_str("The authorization service didn't store it"),
            Self::OtherRealm(Some(realm)) => write!(f, "The disk has another realm: {realm}"),
            Self::OtherRealm(None) => f.write_str("The disk may have another realm"),
            Self::Read(error) => write!(f, "The realm can't be read: {error:?}"),
            Self::OtherRoot => f.write_str("The signed root isn't that of the tree handed in"),
            Self::NoClock => f.write_str("The hardware clock has given no time"),
            Self::Outside(date) => {
                f.write_str("The clock, with the seconds to add, says ")?;
                match date {
                    Some(date) => write!(f, "{}", Moment(*date))?,
                    None => f.write_str("no date")?,
                }
                f.write_str(". That isn't between the times of question 3's answer")
            }
            Self::Confirm(ConfirmError::BeforeBuild(date)) => {
                write!(
                    f,
                    "The time is before this image was built: {}",
                    Moment(*date)
                )
            }
            Self::Confirm(ConfirmError::BeforeFloor(date)) => write!(
                f,
                "The time is before one that was confirmed earlier: {}",
                Moment(*date)
            ),
            Self::Confirm(error) => write!(f, "The time service refused the time: {error:?}"),
            Self::NotTrusted(problem) => {
                write!(
                    f,
                    "The clock isn't trusted after it was confirmed: {problem:?}"
                )
            }
            Self::SomebodyElse => f.write_str("Somebody else confirmed a time"),
            Self::NetworkDiffers => {
                f.write_str("Public time servers agree on another time than the node's")
            }
            Self::Zeros => f.write_str("The entropy service gave zeros"),
            Self::Sequence(error) => write!(f, "There are no numbers for object IDs: {error:?}"),
            Self::Certificate(error) => write!(f, "A certificate is wrong: {error:?}"),
            Self::Tree(error) => write!(f, "The first tree can't be written: {error:?}"),
            Self::NotKept => {
                f.write_str("The disk didn't give back the root key's file and its recovery key")
            }
            Self::NotSaved { file, recovery } => write!(
                f,
                "The disk doesn't have both parts of the saved root key: the root key's file is \
                 {file}, and its recovery key is {recovery}"
            ),
            Self::OtherDisk => f.write_str(
                "The ceremony's disk isn't as the questions showed it, or as this run left it. \
                 Another one may be in its place, so nothing more is written to it",
            ),
            Self::OtherRootKey => f.write_str("The saved root key isn't this realm's"),
        }
    }
}

/// A date in UTC, as in RFC 3339, with its seconds since 1970.
pub(super) struct Moment(pub Date);

impl Display for Moment {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        const DAY: i64 = 86_400;
        let seconds = self.0.seconds();
        let (days, rest) = (seconds.div_euclid(DAY), seconds.rem_euclid(DAY));
        // Days since 0000-03-01, in eras of 400 years. A year begins in March
        // here, so that a leap day is its last.
        let day = days + 719_468;
        let (era, day) = (day.div_euclid(146_097), day.rem_euclid(146_097));
        let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
        let day = day - (365 * year + year / 4 - year / 100);
        let month = (5 * day + 2) / 153;
        let day = day - (153 * month + 2) / 5 + 1;
        let month = if month < 10 { month + 3 } else { month - 9 };
        let year = year + era * 400 + i64::from(month <= 2);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z ({seconds})",
            rest / 3_600,
            rest / 60 % 60,
            rest % 60,
        )
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn moments_in_words() {
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00Z (0)"),
            (951_782_399, "2000-02-28T23:59:59Z (951782399)"),
            (951_782_400, "2000-02-29T00:00:00Z (951782400)"),
            (951_868_800, "2000-03-01T00:00:00Z (951868800)"),
            (1_798_761_600, "2027-01-01T00:00:00Z (1798761600)"),
            (4_107_542_400, "2100-03-01T00:00:00Z (4107542400)"),
            (253_402_300_799, "9999-12-31T23:59:59Z (253402300799)"),
        ] {
            let moment = Date::new(seconds, 0).map(|date| Moment(date).to_string());
            assert_eq!(moment.as_deref(), Ok(text));
        }
    }
}
