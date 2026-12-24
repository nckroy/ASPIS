// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What questions are decided by: the realm's schema, its static policies, and
//! what was loaded of its templates.

use std::collections::BTreeMap;

use aspis_policy::{
    Records,
    grants::{Moment, TemplateAt, template},
};
use aspis_policy_load::{
    Refused, Schemas, Templates,
    templates::NoTemplate,
    tree::{Statics, name_of},
};
use aspis_tree::{Hash, Key};

use crate::{
    cost::PAIRS,
    decide::{End, Stop},
    look::{Over, Piece, Turn},
};

/// The schema and the static policies of one tree, each whole, and two caches.
///
/// **A new tree with other fragments or other static policies needs a new
/// one.** The caches stay good otherwise: a template is named by its record's
/// hash, so it never changes, and whether it still counts is asked of the tree
/// each time.
pub struct Rules {
    pub(crate) schemas: Schemas,
    pub(crate) statics: Statics,
    pub(crate) templates: Cache,
    pub(crate) pairs: Pairs,
    pub(crate) decided: Decisions,
}

/// How many questions were decided. A batch has several, and a search one for
/// each of its places.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Decisions {
    /// All of them.
    pub all: u64,
    /// Those that weren't permitted.
    pub denied: u64,
    /// The first moment at which something ends that a permit among them rests
    /// on: the token, or a grant with those above it.
    pub ends: Option<Moment>,
}

impl Decisions {
    /// One more, which rests on what ends then.
    pub(crate) fn add(&mut self, is_permit: bool, ends: Option<Moment>) {
        self.all += 1;
        self.denied += u64::from(!is_permit);
        self.ends = [self.ends, ends].into_iter().flatten().min();
    }
}

impl Rules {
    /// With nothing in its caches yet.
    pub fn new(schemas: Schemas, statics: Statics) -> Self {
        Self {
            schemas,
            statics,
            templates: Cache::default(),
            pairs: Pairs::default(),
            decided: Decisions::default(),
        }
    }

    /// The schema.
    pub fn schemas(&self) -> &Schemas {
        &self.schemas
    }

    /// The static policies.
    pub fn statics(&self) -> &Statics {
        &self.statics
    }

    /// What was decided since this was last asked.
    pub fn take_decisions(&mut self) -> Decisions {
        core::mem::take(&mut self.decided)
    }

    /// Drops all but the schema, for new static policies. The old ones and the
    /// templates are gone before the first new one is read, so that both sets
    /// are never in memory at once.
    pub fn into_schemas(self) -> Schemas {
        self.schemas
    }
}

/// The templates that were loaded. When the next one doesn't fit, it is emptied
/// first.
#[derive(Debug, Default)]
pub(crate) struct Cache(pub(crate) Templates);

impl Cache {
    /// Has the template with this hash there, and says under which name, if it can
    /// be read. The policy service writes none that can't.
    pub(crate) fn has(
        &mut self,
        records: &dyn Records,
        of: Hash,
        turn: &Turn<'_>,
    ) -> Result<Option<String>, Stop> {
        let name = name_of(&Key::template(&of).path());
        if self.0.contains(&name) {
            return Ok(Some(name));
        }
        turn.begin(Piece::Load)?;
        // It was there when the grants were read.
        let of = template(records, of).ok().flatten();
        let of = of.ok_or(Stop::End(End::Damaged))?;
        let mut loaded = self.0.load(&name, &of.record.text);
        if matches!(loaded, Err(NoTemplate::Refused(Refused::Full(_)))) {
            self.0.clear();
            turn.begin(Piece::Load)?;
            loaded = self.0.load(&name, &of.record.text);
        }
        Ok(loaded.is_ok().then_some(name))
    }
}

/// Which templates narrow which. Both never change, and the groups of an action
/// are the schema's, whose [`Rules`] this belongs to.
#[derive(Debug, Default)]
pub(crate) struct Pairs(BTreeMap<(Hash, Hash), bool>);

impl Pairs {
    /// Whether the lower template gives no more than the upper one. One that
    /// can't be read narrows nothing.
    pub(crate) fn narrows(
        &mut self,
        schemas: &Schemas,
        lower: &TemplateAt<'_>,
        upper: &TemplateAt<'_>,
        turn: &Turn<'_>,
    ) -> Result<bool, Over> {
        let pair = (lower.hash, upper.hash);
        if let Some(known) = self.0.get(&pair) {
            return Ok(*known);
        }
        turn.begin(Piece::Compare)?;
        let narrows = schemas.narrows(&lower.record.text, &upper.record.text);
        let narrows = narrows.unwrap_or(false);
        if self.0.len() >= PAIRS {
            self.0.clear();
        }
        self.0.insert(pair, narrows);
        Ok(narrows)
    }
}
