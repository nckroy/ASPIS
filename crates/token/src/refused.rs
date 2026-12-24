// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Why a token is refused (ADR 0099, rules 9 and 11).

use core::fmt;

/// One of the three tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// An access token, `at+jwt`: which person this is.
    Access,
    /// A workload identity token, `wit+jwt`: which program this is.
    Workload,
    /// A workload proof token, `wpt+jwt`: that the program holds its key.
    Proof,
}

/// What a check found wrong. It says nothing of what the token said: before
/// its signature holds, nobody vouches for its text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Reason {
    /// There is no date to check with, so nothing was checked.
    NoDate,
    /// Longer than any token of its kind. It wasn't read.
    TooLong,
    /// Not in the one form that the grammar gives.
    Form,
    /// Another `alg`, in the header or in a WIT's key.
    Algorithm,
    /// Another `typ`: it isn't a token of this kind.
    Type,
    /// `kid` names none of the realm's token keys.
    UnknownKey,
    /// Another realm's token.
    Issuer,
    /// Meant for another realm, object, interface or version.
    Audience,
    /// The ID of something that this token can't be about.
    Subject,
    /// Dates that contradict each other, or a life that is too long.
    Dates,
    /// It holds only later.
    NotYet,
    /// It has ended.
    Expired,
    /// A program's key that is one of the realm's token keys.
    KeyReuse,
    /// The signature is wrong.
    Signature,
    /// A WIT's key isn't a key.
    Key,
    /// The access token is bound to another key than the WIT's.
    OtherKey,
    /// The access token was issued to another program than the WIT's.
    OtherProgram,
    /// The proof was made for another WIT.
    OtherWorkloadToken,
    /// The proof was made for another access token, or for none, or for one
    /// that wasn't shown.
    OtherAccessToken,
}

/// A refusal: which token, and why. **It always means no.**
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Refused {
    /// The token that was refused.
    pub kind: Kind,
    /// Why.
    pub reason: Reason,
}

/// `token_problem` of `aspis.rpc/1`, with its numbers: what a manager
/// answers in `token_rejected`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Problem {
    /// Get a new token.
    Expired = 1,
    /// Make a new proof, for these tokens and this bind.
    BadProof = 2,
    /// Meant for something else.
    WrongAudience = 3,
    /// Not the realm's.
    UnknownIssuer = 4,
    /// Anything else.
    Other = 5,
}

impl Refused {
    /// What to answer the client (ADR 0099, rule 11).
    pub const fn problem(self) -> Problem {
        match (self.kind, self.reason) {
            (_, Reason::NoDate) => Problem::Other,
            (_, Reason::Expired) => Problem::Expired,
            (_, Reason::Audience) => Problem::WrongAudience,
            (_, Reason::Issuer | Reason::UnknownKey) => Problem::UnknownIssuer,
            (Kind::Proof, _) => Problem::BadProof,
            _ => Problem::Other,
        }
    }
}

impl Reason {
    /// This reason to refuse a token of this kind.
    pub(crate) const fn of(self, kind: Kind) -> Refused {
        Refused { kind, reason: self }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Access => "access token",
            Self::Workload => "workload identity token",
            Self::Proof => "workload proof token",
        })
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoDate => "no date to check with",
            Self::TooLong => "too long",
            Self::Form => "not in the one form",
            Self::Algorithm => "another algorithm",
            Self::Type => "another type",
            Self::UnknownKey => "not a token key of the realm",
            Self::Issuer => "another realm's",
            Self::Audience => "meant for something else",
            Self::Subject => "about something it can't be about",
            Self::Dates => "dates in no order, or too long a life",
            Self::NotYet => "holds only later",
            Self::Expired => "has ended",
            Self::KeyReuse => "holds a token key of the realm",
            Self::Signature => "wrong signature",
            Self::Key => "holds no key",
            Self::OtherKey => "bound to another key",
            Self::OtherProgram => "issued to another program",
            Self::OtherWorkloadToken => "made for another workload identity token",
            Self::OtherAccessToken => "made for another access token",
        })
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.reason)
    }
}

impl core::error::Error for Refused {}
