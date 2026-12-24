// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Why a call is refused: the errors of `aspis.policy/1`, and how what
//! `aspis-policy-load` finds becomes one of them.

use std::time::Duration;

use aspis_interfaces::aspis::policy::v1::{consts, types};
use aspis_policy::{No, grants::Moment};
use aspis_policy_load::{
    Refused,
    forms::Misuse,
    schema::{Fault, Invalid, NoSchema},
    templates::{Misfit, NoTemplate},
    tree::{Stopped, name_of},
};
use aspis_tree::Path;
use aspis_tree_replica::Damaged;
use idl_rt::wire::is_noncharacter;
pub use types::{
    EndFault, Excess, FragmentFault, GrantsLimit, Load, Lockout, Misfit as NoTemplates, Part,
    State, ValueFault, WaitsFor,
};

/// An error of `aspis.policy/1`, or `aspis.rpc`'s for a tree that is too old.
/// The interface says what each means.
#[expect(missing_docs, reason = "the interface has the words")]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Refusal {
    // The thirteen of ADR 0092, rule 8.
    NotValid {
        at: Option<Path>,
        why: String,
    },
    NotATemplate {
        misfit: NoTemplates,
        name: Option<String>,
    },
    OpenPermit,
    Protected,
    ExternalGrantee,
    LocksOut {
        how: Lockout,
        add: Option<String>,
    },
    Unusable {
        part: Part,
        state: State,
    },
    Exceeds(Excess),
    NotLoaded {
        what: Load,
        why: String,
    },
    UnknownAbove {
        left: String,
    },
    NoSuchValue {
        how: ValueFault,
        attribute: String,
        name: Option<String>,
    },
    TooManyGrants(GrantsLimit),
    BadEnd {
        how: EndFault,
        latest: Option<Moment>,
    },

    // What else can be wrong.
    NoPrincipal,
    Needed,
    Conflict {
        index: u16,
    },
    Covered,
    InUse {
        grant: Path,
    },
    BadFragment {
        index: u16,
        why: FragmentFault,
        name: Option<String>,
    },
    BadChange,
    UsedUp,
    NoSpace,
    NotNow(WaitsFor),
    Unsigned {
        epoch: u64,
    },
    Unfinished,
    Internal,
    /// `aspis.rpc`'s: the node's tree may not be decided on.
    TreeTooStale,
}

/// A refusal, with what stands beside it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Stop {
    /// Why.
    pub why: Refusal,
    /// When it is worth trying again.
    pub retry_after: Option<Duration>,
    /// What the kernel log is told, since the caller isn't or can't do
    /// anything about it.
    pub line: Option<String>,
}

impl From<Refusal> for Stop {
    fn from(why: Refusal) -> Self {
        Self {
            why,
            retry_after: None,
            line: None,
        }
    }
}

impl From<Damaged> for Stop {
    fn from(_: Damaged) -> Self {
        Self::fault("the tree in memory is damaged")
    }
}

impl Stop {
    /// A fault here, or in the authorization service: `internal`, and a line
    /// in the log.
    pub fn fault(what: impl Into<String>) -> Self {
        Self::from(Refusal::Internal).telling(what)
    }

    /// Not now, and when.
    pub fn later(waits_for: WaitsFor, retry_after: Duration) -> Self {
        Self {
            retry_after: Some(retry_after),
            ..Refusal::NotNow(waits_for).into()
        }
    }

    /// The same with a line for the log.
    pub fn telling(self, line: impl Into<String>) -> Self {
        Self {
            line: Some(line.into()),
            ..self
        }
    }

    /// If this is about the record at `at`, which the call didn't bring, the
    /// log names it. The interface has a place for it in `not_valid` alone.
    pub fn about(self, at: Option<&Path>) -> Self {
        match at {
            Some(at) if self.line.is_none() => {
                let line = format!("refused for what is at {} already", name_of(at));
                self.telling(line)
            }
            _ => self,
        }
    }
}

/// A result of this library's checks.
pub type Checked<T> = Result<T, Stop>;

/// The start of a text, at most as long as an error's reason may be.
pub fn reason(text: impl ToString) -> String {
    cut(text.to_string(), consts::MAX_REASON)
}

/// The start of a text, at most so many octets. A string of a policy may hold
/// what no text of an interface has (ADR 0062, rule 4), and an answer with
/// that in it couldn't be sent.
pub fn cut(mut text: String, most: u32) -> String {
    let odd = |c| c == '\0' || is_noncharacter(c);
    if text.contains(odd) {
        text = text.replace(odd, "\u{fffd}");
    }
    let most = usize::try_from(most).unwrap_or(usize::MAX);
    text.truncate(text.floor_char_boundary(most));
    text
}

/// No decision point would load it.
pub fn not_loaded(what: Load, why: impl ToString) -> Stop {
    let why = reason(why);
    Refusal::NotLoaded { what, why }.into()
}

/// Something is in the way that is in the tree already.
pub fn stored(why: impl ToString) -> Stop {
    not_loaded(Load::STORED, why)
}

/// `at` is where the text is, unless the call brought it.
pub fn refused(at: Option<&Path>, why: &Refused) -> Stop {
    let what = match why {
        Refused::Full(_) => Load::TOGETHER,
        _ if at.is_some() => Load::STORED,
        Refused::Unreadable(_) => Load::UNREADABLE,
        _ => Load::TEXT,
    };
    not_loaded(what, why).about(at)
}

/// What strict validation says.
pub fn invalid(at: Option<&Path>, why: &Invalid) -> Stop {
    match why {
        Invalid::Refused(why) => refused(at, why),
        why => {
            let (at, why) = (at.copied(), reason(why));
            Refusal::NotValid { at, why }.into()
        }
    }
}

/// What a decision point couldn't judge as it is meant.
pub fn misuse(at: Option<&Path>, why: &Misuse) -> Stop {
    let attribute = |of: &str| cut(of.into(), 63);
    let why = match why {
        Misuse::Refused(why) => return refused(at, why),
        Misuse::UnknownAbove(left) => Refusal::UnknownAbove { left: reason(left) },
        Misuse::NoSuchValue {
            attribute: of,
            name,
        } => Refusal::NoSuchValue {
            how: ValueFault::UNKNOWN,
            attribute: attribute(of),
            name: Some(reason(name)),
        },
        Misuse::ValueForm(of) => Refusal::NoSuchValue {
            how: ValueFault::FORM,
            attribute: attribute(of),
            name: None,
        },
        why @ Misuse::UnknownForm(_) => Refusal::NotValid {
            at: at.copied(),
            why: reason(why),
        },
    };
    Stop::from(why).about(at)
}

/// Why a text isn't a grant's.
pub fn no_template(at: Option<&Path>, why: &NoTemplate) -> Stop {
    let misfit = match why {
        NoTemplate::Refused(why) => return refused(at, why),
        NoTemplate::Misfit(Misfit::Effect) => NoTemplates::EFFECT,
        NoTemplate::Misfit(Misfit::Principal) => NoTemplates::PRINCIPAL,
        NoTemplate::Misfit(Misfit::Action) => NoTemplates::ACTION,
        NoTemplate::Misfit(Misfit::Resource) => NoTemplates::RESOURCE,
    };
    let name = None;
    Stop::from(Refusal::NotATemplate { misfit, name }).about(at)
}

/// What is wrong with a fragment of the call.
pub fn bad_text(why: &Fault) -> Stop {
    let what = match why {
        Fault::TooLong(_) | Fault::TooManyWords(_) => Load::TEXT,
        _ => Load::UNREADABLE,
    };
    not_loaded(what, why)
}

/// Why the tree's policies or fragments aren't taken whole. `ours` says
/// whether the call brought the record at a path.
pub fn stopped(why: &Stopped, ours: impl Fn(&Path) -> bool) -> Stop {
    match why {
        // A check reads one tree from its beginning to its end. So one that isn't
        // the same any more isn't what it was.
        Stopped::Damaged | Stopped::Changed => Damaged.into(),
        Stopped::TooMany => not_loaded(Load::POLICIES, why),
        Stopped::Record(at) => stored(why).about(Some(at)),
        Stopped::Policy(_, Refused::Full(_)) => not_loaded(Load::TOGETHER, why),
        Stopped::Policy(at, fault) => refused(Some(at).filter(|at| !ours(at)), fault),
        Stopped::Fragment(at, fault) if ours(at) => bad_text(fault),
        Stopped::Fragment(at, _) => stored(why).about(Some(at)),
        Stopped::Schema(NoSchema::Full(_)) => not_loaded(Load::TOGETHER, why),
        Stopped::Schema(_) => not_loaded(Load::UNJOINED, why),
    }
}

/// A question that `aspis-policy` has no answer to, of a tree that the call
/// doesn't make worse.
pub fn damaged(no: No) -> Option<Stop> {
    matches!(no, No::Damaged).then(|| Damaged.into())
}
