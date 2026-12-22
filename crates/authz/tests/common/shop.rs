// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the realm's writers would have in the tree, and the sets by which
//! they get it there. Every set that comes from here may be made, unless it
//! says that it is broken.

use std::collections::{BTreeMap, BTreeSet};

use aspis_authz::Caller;
use aspis_tree::{Path, hash};

use super::{Rng, papers::MADE, records::*};

#[derive(Clone)]
struct Thing {
    head: Head,
    grants: BTreeMap<Place, GrantAt>,
    /// Revoked grants, none of them inside another.
    marks: BTreeSet<Place>,
}

/// The writers' own view.
#[derive(Clone, Default)]
pub struct Shop {
    things: Vec<Thing>,
    people: BTreeMap<u64, Vec<u8>>,
    policies: BTreeMap<u64, Vec<u8>>,
    certificates: BTreeMap<(u32, u64), Vec<u8>>,
    weeks: BTreeSet<u32>,
    /// Numbers are given once.
    last: u64,
}

/// The first of the weeks in which certificates expire. It ends in the first
/// days of a life.
const FIRST_WEEK: u32 = 2_976;

/// Many things expire within the year of a life, and some never.
fn some_day(rng: &mut Rng) -> Option<i64> {
    let day = MADE + rng.below(200) as i64 * 86_400;
    rng.percent(60).then_some(day)
}

/// A set, and what is expected of it.
pub struct Wish {
    pub set: Asks,
    pub caller: Caller<'static>,
    /// The writers' view once the set is made.
    pub then: Shop,
    /// It must be refused.
    pub broken: bool,
    /// It changes nothing.
    pub idle: bool,
}

/// Whether `inner` is this grant or one beneath it.
fn covers(place: &Place, inner: &Place) -> bool {
    let same = |a: u16, b: u16| a == 0 || a == b;
    place.0 == inner.0
        && place.1 == inner.1
        && same(place.2, inner.2)
        && (place.2 != 0 || place.3 == 0)
        && same(place.3, inner.3)
}

impl Shop {
    /// The service has deleted these, since they expired.
    pub fn collected(&mut self, paths: &[Path]) {
        for path in paths {
            for thing in &mut self.things {
                thing.grants.retain(|_, grant| grant.path() != *path);
            }
            self.certificates
                .retain(|(week, n), _| certificate_path(issuer(1), *week, *n) != *path);
        }
    }

    fn number(&mut self) -> u64 {
        self.last += 1;
        self.last
    }

    /// A set for the next epoch.
    pub fn wish(&self, rng: &mut Rng, epoch: u64) -> Wish {
        // Not every kind of set is always possible.
        let tries = (0..20).find_map(|_| self.try_one(rng, epoch));
        let mut wish = tries.unwrap_or_else(|| self.people_set(rng, 1));
        if !wish.idle && rng.percent(10) {
            wish.break_it(rng, epoch);
        }
        wish
    }

    fn done(self, changes: Vec<Ask>, caller: Caller<'static>) -> Wish {
        Wish {
            set: Asks::new(changes),
            caller,
            then: self,
            broken: false,
            idle: false,
        }
    }

    fn people_set(&self, rng: &mut Rng, most: u64) -> Wish {
        let mut then = self.clone();
        let mut changes = Vec::new();
        for _ in 0..=rng.below(most) {
            let n = then.number();
            let record = person_record(n, rng.percent(50));
            changes.push(Ask::put(person_path(n), record.clone(), None));
            then.people.insert(n, record);
        }
        then.done(changes, REGISTRY)
    }

    fn try_one(&self, rng: &mut Rng, epoch: u64) -> Option<Wish> {
        match rng.below(16) {
            0 | 1 => Some(self.new_thing(rng, epoch)),
            2 | 3 => self.new_grants(rng, epoch),
            4 | 5 => self.new_child(rng, epoch),
            6 => self.change_grant(rng),
            7 => self.delete_grant(rng),
            8 | 9 => self.revoke_grant(rng),
            10 => self.new_generation(rng, epoch),
            11 => Some(self.people_set(rng, 3)),
            12 => self.change_person(rng),
            13 => self.policy(rng),
            14 => self.certificate(rng),
            _ => Some(self.people_set(rng, 60)),
        }
    }

    fn new_thing(&self, rng: &mut Rng, epoch: u64) -> Wish {
        let mut then = self.clone();
        let object = object(then.number());
        let head = Head::new(object, 1, rng.below(4) as u32);
        let mut changes = vec![head.put(None)];
        let mut grants = BTreeMap::new();
        for n in 1..=head.highest {
            let mut grant = GrantAt::new(object, Place(1, n, 0, 0), epoch, rng.below(3) as u8);
            grant.expires = some_day(rng);
            changes.push(grant.put(None));
            grants.insert(grant.place, grant);
        }
        then.things.push(Thing {
            head,
            grants,
            marks: BTreeSet::new(),
        });
        let mut wish = then.done(changes, POLICY);
        wish.set = wish.set.next(epoch);
        wish
    }

    /// One of the objects, by its place in the list.
    fn some(&self, rng: &mut Rng) -> Option<usize> {
        (!self.things.is_empty()).then(|| rng.below(self.things.len() as u64) as usize)
    }

    fn some_grant(&self, rng: &mut Rng) -> Option<(usize, GrantAt)> {
        let i = self.some(rng)?;
        let grants: Vec<_> = self.things[i].grants.values().copied().collect();
        Some((i, *rng.pick(&grants)?))
    }

    fn new_grants(&self, rng: &mut Rng, epoch: u64) -> Option<Wish> {
        let i = self.some(rng)?;
        let mut then = self.clone();
        let thing = &mut then.things[i];
        let (old, generation) = (thing.head, thing.head.generation);
        // The generation may be revoked, and no new one begun.
        if thing.marks.contains(&Place(generation, 0, 0, 0)) {
            return None;
        }
        thing.head.highest += 1 + rng.below(3) as u32;
        let mut changes = vec![thing.head.put(Some(&old))];
        for n in old.highest + 1..=thing.head.highest {
            let place = Place(generation, n, 0, 0);
            let mut grant = GrantAt::new(old.object, place, epoch, rng.below(3) as u8);
            grant.expires = some_day(rng);
            changes.push(grant.put(None));
            thing.grants.insert(place, grant);
        }
        let mut wish = then.done(changes, POLICY);
        wish.set = wish.set.next(epoch);
        Some(wish)
    }

    fn new_child(&self, rng: &mut Rng, epoch: u64) -> Option<Wish> {
        let (i, above) = self.some_grant(rng)?;
        // The first level may have been told to stop sooner since.
        let mut passes = above.passes.checked_sub(1)?;
        if above.place.2 != 0 {
            let Place(generation, a, ..) = above.place;
            let first = &self.things[i].grants[&Place(generation, a, 0, 0)];
            passes = passes.min(first.passes.checked_sub(2)?);
        }
        let mut then = self.clone();
        let children = above.children + 1;
        let Place(generation, a, b, _) = above.place;
        let place = if b == 0 {
            Place(generation, a, children, 0)
        } else {
            Place(generation, a, b, children)
        };
        let mut grant = GrantAt::new(above.object, place, epoch, passes);
        grant.expires = some_day(rng);
        let raised = GrantAt { children, ..above };
        let grants = &mut then.things[i].grants;
        grants.insert(raised.place, raised);
        grants.insert(place, grant);
        let changes = vec![raised.put(Some(&above)), grant.put(None)];
        let mut wish = then.done(changes, POLICY);
        wish.set = wish.set.next(epoch);
        Some(wish)
    }

    fn change_grant(&self, rng: &mut Rng) -> Option<Wish> {
        let (i, old) = self.some_grant(rng)?;
        let mut then = self.clone();
        let new = GrantAt {
            passes: old.passes - rng.below(u64::from(old.passes) + 1) as u8,
            expires: some_day(rng),
            ..old
        };
        then.things[i].grants.insert(new.place, new);
        Some(then.done(vec![new.put(Some(&old))], POLICY))
    }

    fn delete_grant(&self, rng: &mut Rng) -> Option<Wish> {
        let (i, old) = self.some_grant(rng)?;
        let mut then = self.clone();
        let thing = &mut then.things[i];
        if thing.marks.iter().any(|m| covers(&old.place, m)) {
            return None;
        }
        // With all that are beneath it.
        let gone: Vec<_> = thing
            .grants
            .values()
            .filter(|g| covers(&old.place, &g.place))
            .copied()
            .collect();
        for grant in &gone {
            thing.grants.remove(&grant.place);
        }
        let changes = gone.iter().map(|g| Ask::delete(g.path(), &g.octets()));
        Some(then.done(changes.collect(), POLICY))
    }

    fn revoke_grant(&self, rng: &mut Rng) -> Option<Wish> {
        // One that is there, or one that is revoked already.
        if rng.percent(20) {
            let thing = &self.things[self.some(rng)?];
            let marks: Vec<_> = thing.marks.iter().filter(|m| m.1 != 0).collect();
            let branch = rng.pick(&marks)?.branch(&thing.head.object);
            let mut wish = self.clone().done(vec![Ask::Revoke(branch)], POLICY);
            wish.idle = true;
            return Some(wish);
        }
        let (i, old) = self.some_grant(rng)?;
        let mut then = self.clone();
        let thing = &mut then.things[i];
        thing.grants.retain(|place, _| !covers(&old.place, place));
        thing.marks.retain(|place| !covers(&old.place, place));
        thing.marks.insert(old.place);
        let branch = old.place.branch(&old.object);
        Some(then.done(vec![Ask::Revoke(branch)], POLICY))
    }

    fn new_generation(&self, rng: &mut Rng, epoch: u64) -> Option<Wish> {
        let i = self.some(rng)?;
        let mut then = self.clone();
        let thing = &mut then.things[i];
        let old = thing.head;
        let whole = Place(old.generation, 0, 0, 0);
        thing.grants.clear();
        thing.marks.retain(|m| m.0 != old.generation);
        let mark = Ask::Revoke(generation(&old.object, old.generation));
        // Sometimes the new generation comes in a set of its own.
        let was = self.things[i].marks.contains(&whole);
        thing.marks.insert(whole);
        if !was && rng.percent(30) {
            return Some(then.done(vec![mark], POLICY));
        }
        let first = rng.below(2) as u32;
        thing.head = Head::new(old.object, old.generation.checked_add(1)?, first);
        let mut changes = vec![thing.head.put(Some(&old))];
        if !was {
            changes.push(mark);
        }
        if first == 1 {
            let place = Place(thing.head.generation, 1, 0, 0);
            let grant = GrantAt::new(old.object, place, epoch, 2);
            changes.push(grant.put(None));
            thing.grants.insert(place, grant);
        }
        let mut wish = then.done(changes, POLICY);
        wish.set = wish.set.next(epoch);
        Some(wish)
    }

    fn change_person(&self, rng: &mut Rng) -> Option<Wish> {
        let people: Vec<_> = self.people.keys().copied().collect();
        let n = *rng.pick(&people)?;
        let mut then = self.clone();
        let old = self.people[&n].clone();
        let change = if rng.percent(50) {
            then.people.remove(&n);
            Ask::delete(person_path(n), &old)
        } else {
            let new = person_record(n, rng.percent(50));
            then.people.insert(n, new.clone());
            Ask::put(person_path(n), new, Some(old))
        };
        Some(then.done(vec![change], REGISTRY))
    }

    fn policy(&self, rng: &mut Rng) -> Option<Wish> {
        // A few names, so that they are changed often, and long texts.
        let n = rng.below(4);
        let name = format!("policy-{n}");
        let mut then = self.clone();
        let old = then.policies.remove(&n);
        let change = match old {
            Some(old) if rng.percent(30) => Ask::delete(policy_path(&name), &old),
            old => {
                let new = policy(&name, rng.below(6_000) as usize);
                then.policies.insert(n, new.clone());
                Ask::put(policy_path(&name), new, old)
            }
        };
        Some(then.done(vec![change], POLICY))
    }

    fn certificate(&self, rng: &mut Rng) -> Option<Wish> {
        let week = FIRST_WEEK + rng.below(12) as u32;
        if self.weeks.contains(&week) {
            return None;
        }
        let mut then = self.clone();
        let of_week = |c: &(u32, u64)| c.0 == week;
        let change = if self.certificates.keys().any(of_week) && rng.percent(10) {
            then.certificates.retain(|c, _| !of_week(c));
            then.weeks.insert(week);
            Ask::Revoke(self::week(issuer(1), week))
        } else {
            let n = then.number();
            let record = certificate(issuer(1), week, n);
            then.certificates.insert((week, n), record.clone());
            Ask::put(certificate_path(issuer(1), week, n), record, None)
        };
        Some(then.done(vec![change], CA))
    }
}

impl Wish {
    /// Makes it one that must be refused.
    fn break_it(&mut self, rng: &mut Rng, epoch: u64) {
        let i = rng.below(self.set.changes.len() as u64) as usize;
        let wrong = hash::record(b"nobody's").octets();
        match &mut self.set.changes[i] {
            Ask::Put { was, .. } if rng.percent(50) => *was = Some(wrong),
            Ask::Delete { was, .. } => *was = wrong,
            _ => self.set.next = Some(epoch + 1),
        }
        self.broken = true;
    }

    /// The paths of its puts.
    pub fn paths(&self) -> Vec<Path> {
        let path = |c: &Ask| match c {
            Ask::Put { path, .. } => Path::from_octets(*path),
            _ => None,
        };
        self.set.changes.iter().filter_map(path).collect()
    }
}
