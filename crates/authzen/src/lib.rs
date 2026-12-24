// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! ASPIS's profile of the AuthZEN Authorization API 1.0 (ADR 0019; ADR
//! 0085, rules 6 to 8), for an object's manager: it writes what the manager
//! asks the policy decision point (PDP), and reads what the PDP answers.
//!
//! - [`evaluate`], [`evaluations`], [`search_subject`] and
//!   [`search_action`] write the four requests into the caller's buffer.
//!   Every string is escaped, so no value of an attribute or a token can
//!   add a member to a request. A request that doesn't fit, or that says
//!   something it can't, is a [`WriteError`], never a shorter request.
//! - [`decision`], [`decisions`], [`subjects`] and [`actions`] read the
//!   answers. What they refuse is a [`Refused`], and **every `Refused` means
//!   no**: a caller that gets one has no permit.
//!
//! `grammars/authzen.abnf` is the grammar of the requests, and of the
//! answers as a PDP writes them. The reader takes more: a JSON object's
//! members in any order, with whitespace and escapes.
//!
//! [`value`] walks a JSON text. The policy decision point's reader of
//! requests, `aspis-policy`, uses it too.
//!
//! The library makes no call, and knows nothing of `aspis.pdp/1`, whose
//! methods carry these texts, or of the HTTPS binding, which carries the
//! same ones. It is `no_std`, allocates nothing, and forbids `unsafe`,
//! because it reads input from across a trust boundary (ADR 0068, rule 2).

#![no_std]
#![forbid(unsafe_code)]

mod read;
#[cfg(feature = "testing")]
pub mod testing;
pub mod value;
mod write;

use core::num::NonZeroU64;

use aspis_object_id::ObjectId;

pub use read::{
    Actions, Asked, Decision, Decisions, Denial, Keys, Page, Permit, Refused, StepUp, Subjects,
    TreeKey, actions, decision, decisions, subjects,
};
pub use value::Text;
pub use write::{
    Attributes, EnumValue, Items, Resource, WriteError, evaluate, evaluations, search_action,
    search_subject,
};

/// The longest request or answer, in octets: `aspis.pdp/1`'s `max_request`
/// and `max_answer`.
pub const MAX_TEXT: usize = 65_536;
/// Most JSON values of one request, its objects and lists included. Each one
/// costs the policy engine memory, which bounds a text's octets much less.
pub const MAX_VALUES: usize = 2_560;
/// Most octets of one string of a request, as it is written there: a
/// character that is escaped counts as its escape. A policy may match a
/// pattern against it, which takes as long as the two multiplied.
pub const MAX_STRING: usize = 4_096;
/// Most questions in one batch.
pub const MAX_EVALUATIONS: usize = 64;
/// Most scopes a token may have.
pub const MAX_SCOPES: usize = 64;
/// Most direct parents an object may have.
pub const MAX_PARENTS: usize = 64;
/// Most members of a resource's `properties`: its attributes, and one more
/// for `@parents` when it has any. It is what a reader of I-JSON takes in
/// one object ([`idl_rt::json::EMBED_MEMBERS`]), and it bounds a struct's
/// fields too.
pub const MAX_ATTRIBUTES: usize = idl_rt::json::EMBED_MEMBERS;
/// How deep structs and sequences may nest inside one attribute.
pub const MAX_NESTING: usize = 8;
/// The longest page token, in octets.
pub const MAX_PAGE_TOKEN: usize = 1024;
/// Most policies that one answer may name.
pub const MAX_POLICIES: usize = 128;
/// Most other paths that one answer may rely on.
pub const MAX_DEPENDS: usize = 512;
/// Most results on one page of a search.
pub const MAX_RESULTS: usize = 256;

/// The type of every subject.
pub const PRINCIPAL: &str = "aspis.principal";
/// The `reason` of a denial that a stale tree caused, over HTTPS. Over RPC
/// a stale tree is a system error, and there is no answer to read (ADR
/// 0085, rule 10).
pub const TREE_TOO_STALE: &str = "tree_too_stale";

/// Who asks: always a principal, a person, a service, a node or an
/// external one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Principal(pub ObjectId);

/// An object and its type, such as a parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entity<'a> {
    /// Its object type's name, such as `aspis.directory`.
    pub kind: &'a str,
    pub id: ObjectId,
}

/// The verified claims of the token a session was bound with. The caller
/// has checked the token: this library only passes the claims on.
#[derive(Clone, Copy)]
pub struct Token<'a> {
    /// Who issued it.
    pub iss: &'a str,
    /// Its scopes, an upper bound on what it can do (ADR 0015, rule 3).
    pub scopes: &'a [&'a str],
    /// When it expires, in seconds since 1970.
    pub exp: u64,
    /// How its holder was authenticated, if it says.
    pub acr: Option<&'a str>,
    /// When its holder was authenticated, if it says.
    pub auth_time: Option<u64>,
}

/// Its claims are the holder's own business, so they never reach a log.
impl core::fmt::Debug for Token<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Token(..)")
    }
}

/// Where a session comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// This node.
    Local,
    /// Another node, by its principal's ID.
    Remote(ObjectId),
}

/// What a request's `context` says, in its one member `aspis`.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    /// Without a token, the realm's ceiling denies (ADR 0085, rule 9).
    pub token: Option<Token<'a>>,
    pub channel: Channel,
    /// The oldest tree the caller accepts an answer from.
    pub min_epoch: Option<NonZeroU64>,
}

impl Context<'_> {
    /// What the reader of the answer needs of the request.
    pub fn asked(&self) -> Asked {
        Asked {
            min_epoch: self.min_epoch,
        }
    }
}

/// How a batch is evaluated (AuthZEN 1.0, section 7.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Semantic {
    /// Every question is answered.
    ExecuteAll,
    /// The first denial ends the batch: all must be permitted.
    DenyOnFirstDeny,
    /// The first permit ends the batch: one is enough.
    PermitOnFirstPermit,
}

impl Semantic {
    /// Its name in `options.evaluations_semantic`.
    pub const fn name(self) -> &'static str {
        match self {
            Semantic::ExecuteAll => "execute_all",
            Semantic::DenyOnFirstDeny => "deny_on_first_deny",
            Semantic::PermitOnFirstPermit => "permit_on_first_permit",
        }
    }
}
