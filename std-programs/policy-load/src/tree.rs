// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The static policies and the schema of a realm's authorization tree, each
//! built whole.
//!
//! **Both policy programs use these functions.** The policy service gives them
//! the tree as a change would leave it, before it asks for the change, and the
//! policy decision point gives them its own copy afterward. So what the one
//! accepted always fits the other. Nothing that was loaded before has any part
//! in it: no old policy, and no template.

use std::fmt::{self, Write as _};
use std::ops::ControlFlow;

use aspis_policy::{
    Records,
    records::{Each, Place},
};
use aspis_tree::{
    Hash, Path, Prefix,
    key::Key,
    record::{Entry, check},
};
use cedar_policy::PolicySet;

use crate::{Kind, Policies, Refused, Schemas, Size, schema};

/// Static policies in one realm, those that ship with ASPIS among them. So the
/// emergency way can take all of them away in one set of changes.
pub const STATICS: usize = 48;

/// Why there is no set of static policies, or no schema. Then nothing is
/// permitted: what is missing might be a `forbid`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stopped {
    /// The tree in memory isn't what it was.
    Damaged,
    /// There are more than [`STATICS`].
    TooMany,
    /// The record at this path can't be read.
    Record(Path),
    /// The static policy at this path isn't taken.
    Policy(Path, Refused),
    /// The fragment at this path isn't taken.
    Fragment(Path, schema::Fault),
    /// The fragments aren't taken together.
    Schema(schema::NoSchema),
}

impl fmt::Display for Stopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Damaged => f.write_str("the tree in memory is damaged: read it anew"),
            Self::TooMany => write!(f, "more than {STATICS} static policies"),
            Self::Record(at) => write!(f, "the record at {} can't be read", name_of(at)),
            Self::Policy(at, why) => write!(f, "the static policy at {}: {why}", name_of(at)),
            Self::Fragment(at, why) => write!(f, "the schema fragment at {}: {why}", name_of(at)),
            Self::Schema(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for Stopped {}

/// A path as an answer has it: 66 lowercase hex digits (ADR 0085, rule 8). It
/// is the name of the policy, the template or the grant there.
pub fn name_of(path: &Path) -> String {
    let mut name = String::with_capacity(2 * Path::LEN);
    for octet in path.as_octets() {
        let _ = write!(name, "{octet:02x}");
    }
    name
}

/// The path that a name is of, for what Cedar says determined a decision.
pub fn path_of(name: &str) -> Option<Path> {
    let digits: &[u8; 2 * Path::LEN] = name.as_bytes().try_into().ok()?;
    let digit = |d: u8| match d {
        b'0'..=b'9' => Some(d - b'0'),
        b'a'..=b'f' => Some(d - b'a' + 10),
        _ => None,
    };
    let mut octets = [0; Path::LEN];
    for (octet, pair) in octets.iter_mut().zip(digits.as_chunks::<2>().0) {
        *octet = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Path::from_octets(octets)
}

/// All static policies of a tree.
#[derive(Debug)]
pub struct Statics(Policies);

impl Statics {
    /// Reads every static policy of a tree, in the order of their paths. The
    /// answer is all of them, or what stopped it.
    pub fn whole(records: &dyn Records) -> Result<Self, Stopped> {
        // Both kinds of key are a hash behind their first octets, and zeros
        // begin the order.
        let texts = beneath(records, &Key::Policy([0; 31]), STATICS, Stopped::TooMany)?;
        let mut all = Policies::new();
        for (path, octets) in texts {
            let Ok(Entry::Policy(policy)) = check(&path, octets) else {
                return Err(Stopped::Record(path));
            };
            all.load(Kind::Policy, &name_of(&path), &policy.text)
                .map_err(|why| Stopped::Policy(path, why))?;
        }
        Ok(Self(all))
    }

    /// For `Authorizer::is_authorized`. A policy's name is its path
    /// ([`path_of`]).
    pub fn set(&self) -> &PolicySet {
        self.0.set()
    }

    /// What they take of [`Size::WHOLE`].
    pub fn sizes(&self) -> Size {
        self.0.sizes()
    }
}

impl Schemas {
    /// Reads every schema fragment of a tree, and joins them.
    pub fn whole(records: &dyn Records) -> Result<Self, Stopped> {
        let full = Stopped::Schema(schema::NoSchema::Full(schema::AllOf::Fragments));
        let fragments = beneath(records, &Key::Schema([0; 31]), schema::FRAGMENTS, full)?;
        let mut texts = Vec::with_capacity(fragments.len());
        for (path, octets) in &fragments {
            let Ok(Entry::Schema(fragment)) = check(path, octets) else {
                return Err(Stopped::Record(*path));
            };
            texts.push(fragment.text);
        }
        Self::join(texts.iter().map(|text| &**text)).map_err(|why| match why {
            schema::NoSchema::Fragment(n, fault) => Stopped::Fragment(fragments[n].0, fault),
            why => Stopped::Schema(why),
        })
    }
}

/// Every record with this kind of key in tree 3, in order: at most `most`, or
/// `full`. The markers of revoked ones aren't among them.
fn beneath<'a>(
    records: &'a dyn Records,
    first: &Key,
    most: usize,
    full: Stopped,
) -> Result<Vec<(Path, &'a [u8])>, Stopped> {
    // The tree's number, and the octet that says which kind it is.
    let under = Prefix::new(&first.path(), 16).ok_or(Stopped::Damaged)?;
    let mut found = Vec::new();
    let each: Each<'_, 'a> = &mut |place| {
        if let Place::Record { path, octets } = place {
            found.push((path, octets));
        }
        if found.len() > most {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    };
    let walked = records.walk(under, None, each);
    walked.map_err(|_| Stopped::Damaged)?;
    if found.len() > most {
        return Err(full);
    }
    Ok(found)
}

/// The name of the template with this hash, which is that of its path.
pub fn template_name(of: &Hash) -> String {
    name_of(&Key::template(of).path())
}
