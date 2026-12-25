// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Schema fragments: what the interfaces of a realm let policies speak of.
//!
//! **A new minor may put a method into a group that was granted long ago**
//! (ADR 0085, rule 5). So an answer counts such methods, and the kernel log
//! names every one.
//!
//! **It may also bring the attribute that a stored rule was waiting for,** such
//! as an object's owner. From then on the rule changes once an owner is removed
//! (ADR 0085, rule 13), and the log names each such rule ([`Forgets`]).

use std::collections::BTreeSet;

use aspis_interfaces::aspis::policy::v1::{consts, types::Fragment};
use aspis_object_id::{ObjectId, well_known};
use aspis_policy::Records;
use aspis_policy_load::{
    Kind, Schemas,
    growth::{Changed, Joined, Lost, actions, widened},
    tree::Stopped,
};
use aspis_tree::{
    key::Key,
    record::{Entry, SchemaFragment, check},
};
use aspis_tree_replica::Damaged;
use idl_rt::view::{Seq, Str, Unknown};

use crate::{
    lockout::check_whole,
    look::{Look, Plan, all_of, hash_of, put},
    outside::Change,
    policies::sound,
    refusal::{Checked, FragmentFault, Refusal, Stop, bad_text, cut, stopped, stored},
};

/// What finds an object. The decision point's fragment has it, though it is
/// another interface's, since it lists every type of objects.
const DISCOVER: &str = "aspis.catalog/1/discover";
const DECISION_POINT: &str = "aspis.pdp";

/// A stored policy or template that changes once an owner is removed, and
/// didn't before the fragments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forgets {
    /// Which of the two it is.
    pub kind: Kind,
    /// Its name.
    pub name: String,
    /// The attributes of [`Schemas::forgets_the_revoked`] that are new.
    pub of: BTreeSet<String>,
}

/// The same while it is looked for: its name, its text, and all of its
/// attributes. The two are in the tree.
type Found<'a> = (Kind, Str<'a>, Str<'a>, BTreeSet<String>);

/// Writes fragments, which belong together. For each, in the order of the
/// call: that no other is of the same major; what is there now; whether it
/// loads (9); whether it is of its own interface alone; whether it is newer,
/// and takes nothing away. Then for all together: whether another interface has
/// the name of one; whether they join (9); whether each stored policy and template is still sound (1, 10, 11), and
/// whether an administrator is left (6).
///
/// The answer is every method that joined a group which was there before.
/// Beside the plan it gives what the log has to say of what is stored.
pub fn put_fragments(
    look: &Look<'_>,
    new: &Seq<'_, Fragment<'_>>,
) -> Checked<(Plan<Vec<Joined>>, Vec<Forgets>)> {
    let new: Vec<Fragment<'_>> = new.iter().collect();
    let octets: usize = new.iter().map(|fragment| fragment.text.len()).sum();
    if new.is_empty() || octets as u64 > u64::from(consts::MAX_FRAGMENT_TEXTS) {
        return Err(Refusal::BadChange.into());
    }
    let mut changes: Vec<Change> = Vec::with_capacity(new.len());
    let mut joined = Vec::new();
    for (n, fragment) in new.iter().enumerate() {
        let index = u16::try_from(n).unwrap_or(u16::MAX);
        let key = Key::schema(&ObjectId::from_octets(fragment.interface), fragment.major);
        let place = key.path();
        let is_twice = |c: &Change| matches!(c, Change::Put { path, .. } if *path == place);
        if changes.iter().any(is_twice) {
            return Err(bad(index, FragmentFault::TWICE, None));
        }
        let was = fragment.was.as_ref().map(hash_of).transpose()?;
        let there = look.standing(&key, was, index)?;
        if let Some(name) = stranger(fragment)? {
            return Err(bad(index, FragmentFault::OTHER_INTERFACE, Some(name)));
        }
        if let Some((_, octets)) = there {
            let Ok(Entry::Schema(old)) = check(&place, octets) else {
                return Err(stored("the fragment that is there can't be read"));
            };
            joined.extend(follows(fragment, &old, index)?);
        }
        let record = Entry::Schema(SchemaFragment {
            interface: fragment.interface,
            major: fragment.major,
            minor: fragment.minor,
            text: fragment.text.clone(),
            unknown_: Unknown::default(),
        });
        changes.push(put(&key, &record, was)?);
    }
    changes.sort_by_key(|change| change.over().place());

    let after = look.after(&changes)?;
    has_its_name_alone(&after, &new)?;
    let ours = |at: &aspis_tree::Path| {
        let is_it = |c: &Change| matches!(c, Change::Put { path, .. } if path == at);
        changes.iter().any(is_it)
    };
    let schemas = Schemas::whole(&after).map_err(|why| stopped(&why, ours))?;
    // What can't be read is refused with the whole set of policies, and a
    // template like that gives nobody anything.
    let mut found: Vec<Found<'_>> = Vec::new();
    for first in [Key::Policy([0; 31]), Key::Template([0; 31])] {
        all_of(look.tree, &first, |path, octets| {
            let (kind, name, text) = match check(&path, octets) {
                Ok(Entry::Policy(it)) => (Kind::Policy, it.name, it.text),
                Ok(Entry::Template(it)) => (Kind::Template, it.name, it.text),
                _ => return Ok(()),
            };
            let of = sound(&schemas, kind, &path, &text)?;
            if !of.is_empty() {
                found.push((kind, name, text, of));
            }
            Ok(())
        })?;
    }
    check_whole(look, &after, &schemas, None)?;
    // The new schema goes before the old one is read: each is large.
    drop(schemas);
    let forgets = newly(look, found)?;
    Ok((Plan::new(changes, joined), forgets))
}

/// Those that forget somebody whom they didn't under the schema that is there
/// now. **It is read only if there is one to ask about,** since that takes as
/// long as the join of the new one.
fn newly(look: &Look<'_>, found: Vec<Found<'_>>) -> Checked<Vec<Forgets>> {
    if found.is_empty() {
        return Ok(Vec::new());
    }
    let before = match Schemas::whole(look.tree) {
        Ok(before) => Some(before),
        Err(Stopped::Damaged | Stopped::Changed) => return Err(Damaged.into()),
        // The new fragments mend a schema that nobody could use. Then nobody
        // was told anything by it either.
        Err(_) => None,
    };
    let mut forgets = Vec::new();
    for (kind, name, text, mut of) in found {
        let was = before.as_ref();
        let was = was.and_then(|before| before.forgets_the_revoked(kind, &text).ok());
        of.retain(|way| !was.as_ref().is_some_and(|was| was.contains(way)));
        if !of.is_empty() {
            let name = name.to_string();
            forgets.push(Forgets { kind, name, of });
        }
    }
    Ok(forgets)
}

fn bad(index: u16, why: FragmentFault, name: Option<String>) -> Stop {
    let name = name.map(|name| cut(name, consts::MAX_ACTION));
    Refusal::BadFragment { index, why, name }.into()
}

/// The first method or group of a fragment that isn't of its interface and
/// major. **An interface with a well-known number has to have its own name,**
/// and no other may use that name. What another interface's ID stands for,
/// nobody can say before the realm has a catalog (C51), so all of its actions
/// only have to have one name.
fn stranger(fragment: &Fragment<'_>) -> Checked<Option<String>> {
    let names = actions(&fragment.text).map_err(|why| bad_text(&why))?;
    let id = ObjectId::from_octets(fragment.interface);
    let known = u16::try_from(id.sequence())
        .ok()
        .filter(|n| well_known::reserved(*n) == Some(id))
        .and_then(well_known::name_of);
    let mut own = known.map(str::to_string);
    for name in names {
        if name == DISCOVER && known == Some(DECISION_POINT) {
            continue;
        }
        let mut parts = name.rsplitn(3, '/').skip(1);
        let major = parts.next().unwrap_or_default();
        let interface = parts.next().unwrap_or_default();
        let is_known = known.is_none() && well_known::number_of(interface).is_some();
        let own = own.get_or_insert_with(|| interface.into());
        if is_known || *own != interface || major != fragment.major.to_string() {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

/// Refuses a fragment whose interface has its methods in another one too, under
/// another ID. **A method there could join a group here,** and the text that
/// the new one replaces wouldn't show it, so nobody would be told. An ID that
/// was typed wrong is enough for that.
///
/// With this, all methods of a major are in one record, and what [`widened`]
/// says of that record is all that a change gives anybody.
fn has_its_name_alone(after: &dyn Records, new: &[Fragment<'_>]) -> Checked<()> {
    // Each with its interface's name. One without actions has none.
    let mut ours = Vec::new();
    for (n, fragment) in new.iter().enumerate() {
        let names = actions(&fragment.text).map_err(|why| bad_text(&why))?;
        let first = names.into_iter().find(|name| name != DISCOVER);
        if let Some(name) = first {
            ours.push((u16::try_from(n).unwrap_or(u16::MAX), fragment, name));
        }
    }
    all_of(after, &Key::Schema([0; 31]), |path, octets| {
        // The join says what can't be read.
        let Ok(Entry::Schema(other)) = check(&path, octets) else {
            return Ok(());
        };
        for (index, fragment, name) in &ours {
            let own = interface_of(name);
            // Nothing in a string stands for another sign, so the names are in
            // the text as they are. Few have to be read again.
            let may_be = other.text.contains(&format!("\"{own}/"));
            if other.interface == fragment.interface || !may_be {
                continue;
            }
            let theirs = actions(&other.text).unwrap_or_default();
            if theirs
                .iter()
                .any(|t| t != DISCOVER && interface_of(t) == own)
            {
                let why = FragmentFault::OTHER_INTERFACE;
                let is_new = new.iter().any(|f| f.interface == other.interface);
                let at = (!is_new).then_some(&path);
                return Err(bad(*index, why, Some(name.clone())).about(at));
            }
        }
        Ok(())
    })
}

/// The interface of an action, without its major.
fn interface_of(action: &str) -> &str {
    action.rsplitn(3, '/').nth(2).unwrap_or_default()
}

fn kept(why: Changed) -> FragmentFault {
    match why.is_gone() {
        true => FragmentFault::LOST,
        false => FragmentFault::CHANGED,
    }
}

/// Whether a fragment can take the place of the one that is there, and which
/// methods join a group by it.
///
/// **The same minor is taken in one case:** if nothing differs but that its
/// methods apply to more types of objects. A new type of objects changes the
/// fragments of interfaces that got no new minor (ADR 0085, rule 1).
fn follows(new: &Fragment<'_>, old: &SchemaFragment<'_>, index: u16) -> Checked<Vec<Joined>> {
    if new.minor < old.minor {
        return Err(bad(index, FragmentFault::NOT_NEWER, None));
    }
    let growth = widened(&old.text, &new.text).map_err(|why| {
        let (fault, name) = match why {
            Lost::Before(why) => return stored(format!("the fragment that is there: {why}")),
            Lost::After(why) => return bad_text(&why),
            Lost::Attribute(at, why) => (kept(why), at),
            Lost::Action(name)
            | Lost::Type { method: name, .. }
            | Lost::Group(Joined { method: name, .. })
            | Lost::Kind(name)
            | Lost::Above { kind: name, .. } => (FragmentFault::LOST, name),
        };
        bad(index, fault, Some(name))
    })?;
    if new.minor == old.minor && !growth.only_types {
        return Err(bad(index, FragmentFault::NOT_NEWER, None));
    }
    Ok(growth.joined)
}
