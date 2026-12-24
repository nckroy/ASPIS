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
    Hash, Path, Prefix, hash,
    key::Key,
    record::{Entry, check},
};
use aspis_tree_replica::{Bounds, tree::Held};
use cedar_policy::PolicySet;

use crate::{Kind, Policies, Refused, Schemas, Size, schema};

/// Static policies in one realm, those that ship with ASPIS among them. So the
/// emergency way can take all of them away in one set of changes.
pub const STATICS: usize = 48;

/// **The largest tree that the policy programs keep.** Each has a heap of 48
/// MiB, with room for two of these and for everything else at its limits:
/// `heap` in `aspis-pdp-check`'s tests measures it. The authorization service
/// takes no larger tree (`aspis_authz::limits`). If it did, one record too many
/// would leave the realm without decisions, and the same test compares the two.
pub const BOUNDS: Bounds = Bounds {
    nodes: 32_768,
    octets: 8 << 20,
};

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
    /// The tree isn't the one that a [`Building`] began with. Begin again.
    Changed,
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
            Self::Changed => f.write_str("the tree changed while its policies were read"),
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

/// Which records something was made from: their paths, in order, and their
/// hashes. **Two trees with the same ones give the same set,** so whoever has
/// it needn't build it again when another record of the tree changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sources(Vec<(Path, Hash)>);

impl Sources {
    fn of(records: &[(Path, &[u8])]) -> Self {
        let hashes = records.iter().map(|(at, r)| (*at, hash::record(r)));
        Self(hashes.collect())
    }

    /// How many records there are.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// All static policies of a tree.
#[derive(Debug)]
pub struct Statics(Policies);

/// The static policies of a tree, of which some are read. One text at its
/// limits takes Cedar a while, so a server that has others to answer reads one
/// between two calls. **What isn't whole yet can't be asked anything.**
#[derive(Debug)]
pub struct Building {
    all: Policies,
    sources: Sources,
    read: usize,
}

/// A step of a [`Building`].
#[derive(Debug)]
pub enum Step {
    /// There is more to read.
    More(Building),
    /// That was all.
    Whole(Statics),
}

impl Building {
    /// Finds every static policy of a tree. None is read yet.
    pub fn begin(records: &dyn Records) -> Result<Self, Stopped> {
        Ok(Self {
            all: Policies::new(),
            sources: Statics::sources(records)?,
            read: 0,
        })
    }

    /// Reads the next policy, in the order of their paths. `records` is the
    /// tree that it began with, or one with the same static policies: a policy
    /// that isn't what it was ends it, with [`Stopped::Changed`].
    pub fn step(mut self, records: &dyn Records) -> Result<Step, Stopped> {
        let Some((path, hash)) = self.sources.0.get(self.read).copied() else {
            return Ok(Step::Whole(Statics(self.all)));
        };
        let octets = match records.get(&path).map_err(|_| Stopped::Damaged)? {
            Held::Record(octets) if hash::record(octets) == hash => octets,
            _ => return Err(Stopped::Changed),
        };
        let Ok(Entry::Policy(policy)) = check(&path, octets) else {
            return Err(Stopped::Record(path));
        };
        (self.all)
            .load(Kind::Policy, &name_of(&path), &policy.text)
            .map_err(|why| Stopped::Policy(path, why))?;
        self.read += 1;
        Ok(if self.read < self.sources.len() {
            Step::More(self)
        } else {
            Step::Whole(Statics(self.all))
        })
    }

    /// What it began with, to compare with a newer tree's.
    pub fn sources(&self) -> &Sources {
        &self.sources
    }
}

impl Statics {
    /// Reads every static policy of a tree, in the order of their paths. The
    /// answer is all of them, or what stopped it. It is a [`Building`] that
    /// runs to its end.
    pub fn whole(records: &dyn Records) -> Result<Self, Stopped> {
        let mut building = Building::begin(records)?;
        // Each step reads one of at most `STATICS`.
        loop {
            building = match building.step(records)? {
                Step::More(building) => building,
                Step::Whole(all) => return Ok(all),
            };
        }
    }

    /// The records that a tree's set is made from.
    pub fn sources(records: &dyn Records) -> Result<Sources, Stopped> {
        // Both kinds of key are a hash behind their first octets, and zeros
        // begin the order.
        let found = beneath(records, &Key::Policy([0; 31]), STATICS, Stopped::TooMany)?;
        Ok(Sources::of(&found))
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
        let fragments = fragments(records)?;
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

    /// The records that a tree's schema is made from.
    pub fn sources(records: &dyn Records) -> Result<Sources, Stopped> {
        Ok(Sources::of(&fragments(records)?))
    }
}

fn fragments(records: &dyn Records) -> Result<Vec<(Path, &[u8])>, Stopped> {
    let full = Stopped::Schema(schema::NoSchema::Full(schema::AllOf::Fragments));
    beneath(records, &Key::Schema([0; 31]), schema::FRAGMENTS, full)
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
