// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **The policy decision point against an unmodified Cedar** (ADR 0068, rule
//! 9). Realms are made by chance. The library gets each as a real tree with a
//! signed root, which a replica read and checked, and questions as a manager
//! writes them. The oracle builds Cedar's objects from the model of the realm
//! and asks Cedar once, with everything.
//!
//! They agree on the decision, on what an answer names, on all that it rests
//! on, and on its end. With a clock that ends somewhere there is that answer or
//! none.
//!
//! Each change runs 1,000 fixed realms with 10 questions. `KSCHED_RUNS_SCALE`
//! multiplies that, for the nightly, and then the seed is the time, and is
//! printed. `PDP_CHECK_SEED` gives one.

mod common;
mod model;
#[expect(
    clippy::disallowed_methods,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "another workspace's helpers: they parse numbers, and print seeds"
)]
#[path = "../../../crates/tree-replica/tests/common/mod.rs"]
mod replica;

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use aspis_authzen::{
    Asked, Attributes, Channel, Context, Entity, MAX_TEXT, Principal, Resource, Semantic, Token,
};
use aspis_object_id::ObjectId;
use aspis_pdp::{At, End, Rules};
use aspis_policy::{
    grants::Moment,
    parents::{Directory, Table},
};
use aspis_policy_load::tree::{BOUNDS, Statics};
use aspis_tree::{Key, Prefix, record::PrincipalState};
use aspis_tree_replica::{Pins, Replica, Roots, Seen};
use aspis_x509::EnterpriseNumber;
use common::{BOX, Clock, ITEM, LIMIT, Permit, ROLE, Rng};
use model::{
    oracle::{self, Oracle, Question, Session},
    world::{Action, BOXES, Grant, Grantee, NODES, OBJECTS, PEOPLE, There, World},
};
use replica::{
    at,
    authz::{
        papers::{DOMAIN, ROOT_CER},
        records::{Ask, Asks, realm},
    },
    model::Model,
    papers::Papers,
    settle,
};

const REALMS: u64 = 1_000;
/// Signing a tree takes most of the time, so four realms are made at once.
const THREADS: u64 = 4;
/// Questions of one person, which are a batch too.
const TOGETHER: usize = 5;

/// An object as its manager describes it.
struct Its<'w> {
    world: &'w World,
    n: usize,
    /// What its manager says that it is.
    is_box: bool,
    parents: Vec<Entity<'static>>,
}

impl<'w> Its<'w> {
    fn new(world: &'w World, n: usize, lies: bool) -> Self {
        let is_box = (n < BOXES) != lies;
        let id = |n: &usize| world.object(*n);
        let parents = world.objects[n].parents.iter();
        let parents = parents
            .map(|n| Entity {
                kind: BOX,
                id: id(n),
            })
            .collect();
        Self {
            world,
            n,
            is_box,
            parents,
        }
    }
}

impl Resource for Its<'_> {
    fn kind(&self) -> &str {
        if self.is_box { BOX } else { ITEM }
    }

    fn id(&self) -> ObjectId {
        self.world.object(self.n)
    }

    fn parents(&self) -> &[Entity<'_>] {
        &self.parents
    }

    fn attributes(&self, w: &mut Attributes<'_, '_>) {
        let its = &self.world.objects[self.n];
        if let Some(owner) = its.owner {
            let id = self.world.person(owner);
            w.entity(
                "owner",
                Entity {
                    kind: "aspis.principal",
                    id,
                },
            );
        }
        if !self.is_box {
            return;
        }
        w.uint("tier", its.tier.into());
        w.string("title", its.title);
        w.seq("labels", |s| its.labels.iter().for_each(|l| s.string(l)));
        if let Some(teams) = &its.teams {
            w.seq("teams", |s| {
                for n in teams {
                    let id = self.world.group(*n);
                    s.entity(Entity {
                        kind: "aspis.group",
                        id,
                    });
                }
            });
        }
        // What no policy of these realms names.
        w.bool("open", true);
        w.uint("weight", 0);
        w.i64("balance", -1);
        w.u64("size", 7);
        w.uuid("serial", aspis_object_id::Uuid::MAX);
        w.id("maker", self.id());
        w.enumeration("color", aspis_authzen::EnumValue::Known("red"));
        w.flags("marks", &[], 0);
        w.record("place", |r| r.uint("row", 3));
        w.seq("stamps", |_| {});
    }
}

/// The signed trees, one after the other, in a replica.
struct Signed {
    model: Model,
    replica: Replica<Model>,
    seconds: u64,
}

impl Signed {
    fn new() -> Self {
        let model = Model::new(Papers::first());
        let pins = Pins {
            realm: realm(),
            domain: DOMAIN,
            root_certificate: ROOT_CER,
            seen: Seen::default(),
        };
        let number = Some(EnterpriseNumber::example());
        let roots = Roots::new(model.clone(), number, &pins, 1).unwrap();
        Self {
            model,
            replica: Replica::new(roots, BOUNDS, 1),
            seconds: 5,
        }
    }

    /// Signs a tree that has this realm in place of the one before.
    fn next(&mut self, world: &World) {
        let (records, revoked) = world.records();
        let now = self.model.at().plain().clone();
        let mut set = Vec::new();
        for (path, old) in &now.records {
            let is_ours = !matches!(Key::parse(path), Some(Key::Realm | Key::IssuerHead(_)));
            if is_ours && !records.contains_key(path) {
                set.push(Ask::delete(*path, old));
            }
        }
        for (path, new) in records {
            let old = now.records.get(&path);
            if old != Some(&new) {
                set.push(Ask::put(path, new, old.cloned()));
            }
        }
        for prefix in &revoked {
            let len = usize::from(prefix.bits() / 8);
            set.push(Ask::Revoke(prefix.as_octets()[..len].to_vec()));
        }
        // A set has 64 changes at most, and so many octets.
        let sets = Asks::new(set).changes;
        for some in sets.chunks(64) {
            self.model.at().make(&Asks::new(some.iter().cloned()));
        }
        self.seconds += 60;
        self.replica.changed();
        settle(&mut self.replica, at(self.seconds));
        let tree = self.replica.decide_on(at(self.seconds)).unwrap();
        assert_eq!(tree.epoch(), self.model.at().epoch());
        let has = |prefix: &Prefix| self.model.at().plain().markers.contains_key(prefix);
        assert!(revoked.iter().all(has));
    }
}

fn parents(world: &World) -> Table {
    let mut table = Table::new();
    for (n, one) in world.objects[..BOXES].iter().enumerate() {
        if one.is_known {
            let parent = one.parents.first().map(|n| world.object(*n));
            table.put(world.object(n), &Directory { kind: BOX, parent });
        }
    }
    table
}

fn session(rng: &mut Rng) -> Session {
    let token = (rng.below(10) < 7).then(|| {
        let scopes = [
            &[common::READ][..],
            &[common::READ, common::SHAKE],
            &[common::LOOK, "extra"],
            &["extra"],
            &[],
        ];
        let (day, _) = model::world::DATE;
        let exp = [1, 1, 1, 9, 9, 9, 9, 9, 9, 9, 9, 0, -1].map(|days| day + days);
        oracle::Token {
            scopes: scopes[[0, 0, 0, 1, 1, 1, 2, 3, 4][rng.below(9)]].to_vec(),
            exp: exp[rng.below(13)] as u64,
            acr: [None, Some("strong"), Some("weak")][rng.below(3)],
        }
    });
    let node = [
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(0),
        Some(0),
        Some(0),
    ];
    let node = if rng.below(20) == 0 {
        Some(1 + rng.below(2))
    } else {
        node[rng.below(10)]
    };
    assert!(node.is_none_or(|n| n < NODES));
    Session { node, token }
}

/// Questions of one person. Most are about an object that a grant for this
/// person is on, or one beneath it: else few would come to a grant at all.
fn questions(rng: &mut Rng, world: &World, oracle: &Oracle<'_>) -> Vec<Question> {
    let grants_of = |n: usize| {
        let its = oracle.groups_of(n);
        let is_for = move |g: &&Grant| match g.grantee {
            Grantee::Person(m) => m == n,
            Grantee::Group(m) => its.contains(&m),
        };
        world.grants.iter().filter(is_for).collect::<Vec<_>>()
    };
    let mut subject = rng.below(PEOPLE);
    let mut grants = grants_of(subject);
    for _ in 0..4 {
        if grants.len() < 2 {
            subject = rng.below(PEOPLE);
            grants = grants_of(subject);
        }
    }
    let one = |_| {
        let mut action = [Action::Look, Action::Look, Action::Shake][rng.below(3)];
        let mut object = rng.below(OBJECTS);
        if !grants.is_empty() && rng.below(5) > 0 {
            let mut grant = grants[rng.below(grants.len())];
            // Rather one that was passed on.
            for _ in 0..3 {
                if grant.levels.2 == 0 {
                    grant = grants[rng.below(grants.len())];
                }
            }
            object = grant.object;
            let template = &world.templates[grant.template];
            if template.beneath && rng.below(2) == 0 {
                let beneath: Vec<_> = (0..OBJECTS)
                    .filter(|n| oracle.above(*n).contains(&grant.object))
                    .collect();
                object = beneath.get(rng.below(OBJECTS)).copied().unwrap_or(object);
            }
            if !template.actions.iter().any(|a| a.covers(action)) {
                action = if action == Action::Look {
                    Action::Shake
                } else {
                    Action::Look
                };
            }
        }
        let lies = world.objects[object].generation.is_some() && rng.below(12) == 0;
        Question {
            subject,
            action,
            object,
            lies,
        }
    };
    (0..TOGETHER).map(one).collect()
}

/// Everything about one realm that a call takes.
struct Case<'a> {
    world: &'a World,
    records: &'a aspis_tree_replica::Tree,
    parents: &'a Table,
    clock: &'a Clock,
}

impl Case<'_> {
    fn at(&self) -> At<'_> {
        At {
            records: self.records,
            epoch: NonZeroU64::new(self.records.epoch()).unwrap(),
            parents: self.parents,
            date: self
                .world
                .date
                .map(|(seconds, nanos)| Moment { seconds, nanos }),
            role: &ROLE,
            look: self.clock,
        }
    }

    /// The answers to these questions, in one call, as the grammar and the
    /// manager's own reader take them.
    fn ask(
        &self,
        rules: &mut Rules,
        session: &Session,
        questions: &[Question],
        semantic: Option<Semantic>,
    ) -> Result<Vec<Option<Permit>>, End> {
        let mut buf = vec![0; MAX_TEXT];
        let subject = Principal(self.world.person(questions[0].subject));
        let epoch = self.records.epoch();
        with_context(session, epoch, |context| {
            let objects: Vec<_> = questions
                .iter()
                .map(|q| Its::new(self.world, q.object, q.lies))
                .collect();
            let asked = Asked {
                min_epoch: NonZeroU64::new(epoch),
            };
            let Some(semantic) = semantic else {
                let action = questions[0].action.name();
                let text = aspis_authzen::evaluate(&mut buf, subject, context, action, &objects[0]);
                let text = rules.evaluate(&self.at(), text.unwrap())?;
                assert!(
                    common::grammar::matches("authzen-decision", &text),
                    "{text}"
                );
                let answer = aspis_authzen::decision(&text, &asked).unwrap();
                return Ok(vec![common::one(&answer, epoch)]);
            };
            let all: Vec<(&str, &dyn Resource)> = questions
                .iter()
                .zip(&objects)
                .map(|(q, object)| (q.action.name(), object as &dyn Resource))
                .collect();
            let text = aspis_authzen::evaluations(&mut buf, subject, context, semantic, &all);
            let text = rules.evaluations(&self.at(), text.unwrap())?;
            assert!(
                common::grammar::matches("authzen-decisions", &text),
                "{text}"
            );
            let answers = aspis_authzen::decisions(&text, &asked, all.len(), semantic);
            Ok(answers.unwrap().map(|a| common::one(&a, epoch)).collect())
        })
    }
}

fn with_context<R>(session: &Session, epoch: u64, then: impl FnOnce(&Context<'_>) -> R) -> R {
    let token = session.token.as_ref();
    then(&Context {
        token: token.map(|t| Token {
            iss: "https://example.org",
            scopes: &t.scopes,
            exp: t.exp,
            acr: t.acr,
            auth_time: None,
        }),
        channel: session
            .node
            .map_or(Channel::Local, |n| Channel::Remote(World::node(n))),
        min_epoch: NonZeroU64::new(epoch),
    })
}

/// How often something was seen. **A test that never comes to a case shows
/// nothing about it,** so there is a least number for each.
#[derive(Default)]
struct Count(BTreeMap<&'static str, u64>);

impl Count {
    fn add(&mut self, what: &'static str, is_so: bool) {
        *self.0.entry(what).or_default() += u64::from(is_so);
    }
}

#[expect(clippy::disallowed_methods, reason = "it isn't Cedar's")]
fn number(text: &str) -> u64 {
    text.parse().expect("a number in the environment")
}

/// How many times the realms of a change's run.
fn scale() -> u64 {
    std::env::var("KSCHED_RUNS_SCALE")
        .map(|s| number(&s))
        .unwrap_or(1)
}

fn seed(scale: u64) -> u64 {
    match std::env::var("PDP_CHECK_SEED") {
        Ok(seed) => number(&seed),
        Err(_) if scale == 1 => 0xc32,
        Err(_) => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    }
}

#[test]
fn the_same_as_cedar() {
    let scale = scale();
    let seed = seed(scale);
    let mut seen = Count::default();
    thread::scope(|scope| {
        let parts: Vec<_> = (0..THREADS)
            .map(|part| scope.spawn(move || some_realms(seed, part, REALMS * scale)))
            .collect();
        for part in parts {
            for (what, n) in part.join().unwrap().0 {
                *seen.0.entry(what).or_default() += n;
            }
        }
    });
    show(&seen, seed);
    for (what, n) in &seen.0 {
        // There are few searches, and one policy fails for a whole realm.
        let least = match *what {
            "found" | "denied by an error alone" => 10,
            _ => 50,
        };
        assert!(*n >= least * scale, "{what}: {n}");
    }
}

/// Every realm whose number leaves this rest.
fn some_realms(seed: u64, part: u64, realms: u64) -> Count {
    let mut seen = Count::default();
    let none = Statics::whole(&common::Flat::default()).unwrap();
    let mut rules = Some(Rules::new(common::schemas(), none));
    let mut signed = Signed::new();
    for number in (part..realms).step_by(THREADS as usize) {
        // The markers of old realms stay, so a new tree now and then.
        if number / THREADS % 25 == 24 {
            signed = Signed::new();
        }
        let mut rng = Rng(seed ^ number.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let what = format!("PDP_CHECK_SEED={seed}, realm {number}");
        // Within the numbers that IDs have for each kind.
        let world = World::new(&mut rng, number % 10_000);
        signed.next(&world);
        let tree = signed.replica.decide_on(at(signed.seconds)).unwrap();
        let schemas = rules.take().unwrap();
        let statics = Statics::whole(tree).unwrap();
        let rules = rules.insert(Rules::new(schemas.into_schemas(), statics));
        let (parents, clock) = (parents(&world), Clock::default());
        let case = Case {
            world: &world,
            records: tree,
            parents: &parents,
            clock: &clock,
        };
        let oracle = Oracle::new(&world);
        for _ in 0..2 {
            let session = session(&mut rng);
            let questions = questions(&mut rng, &world, &oracle);
            let mut want = Vec::new();
            for question in &questions {
                let right = oracle.answer(&session, question);
                let one = std::slice::from_ref(question);
                // **A clock that ends somewhere:** the right answer or none. First
                // while nothing is loaded or compared yet, then once it is.
                let cut = |rules: &mut Rules, seen: &mut Count, piece| {
                    clock.anew();
                    clock.ends_in.set(Some(piece));
                    let got = case.ask(rules, &session, one, None);
                    let is_right = got == Ok(vec![right.clone()]) || got == Err(LIMIT);
                    assert!(is_right, "{what}: {session:?} {question:?}: {got:?}");
                    seen.add("cut off", got.is_err());
                    seen.add(
                        "cut off, and else permitted",
                        got.is_err() && right.is_some(),
                    );
                };
                let before = 2 + world.statics.len();
                cut(rules, &mut seen, before + rng.below(10));
                clock.anew();
                let got = case.ask(rules, &session, one, None);
                assert_eq!(
                    got,
                    Ok(vec![right.clone()]),
                    "{what}: {session:?} {question:?}"
                );
                let honest = Question {
                    lies: false,
                    ..question.clone()
                };
                seen.add("denied by an error alone", oracle.failed.get());
                seen.add(
                    "denied for what it is",
                    question.lies && oracle.answer(&session, &honest).is_some(),
                );
                seen.add(
                    "denied before",
                    oracle.may_ask(&session, question).is_none(),
                );
                // Somebody who may ask, about what a removed person owned, or
                // what a suspended one owns.
                let owner = world.objects[question.object].owner;
                let owner = owner.map(|n| &world.people[n]);
                let its = match owner {
                    Some(owner) if owner.there == There::Revoked => Some([
                        "a revoked owner's: by a grant",
                        "a revoked owner's: by a static policy",
                        "a revoked owner's: denied by the policies",
                    ]),
                    Some(owner) if owner.is_suspended() => Some([
                        "a suspended owner's: by a grant",
                        "a suspended owner's: by a static policy",
                        "a suspended owner's: denied by the policies",
                    ]),
                    _ => None,
                };
                if let Some([grant, policy, denied]) = its {
                    let judged = oracle.may_ask(&session, question).is_some();
                    let by_grant = right
                        .as_ref()
                        .is_some_and(|p| grant_of(&world, p).is_some());
                    seen.add(grant, by_grant);
                    seen.add(policy, right.is_some() && !by_grant);
                    seen.add(denied, judged && right.is_none());
                }
                count(&mut seen, &world, &right);

                let pieces = clock.begun.borrow().len();
                let piece = rng.below(pieces + pieces / 8 + 1);
                cut(rules, &mut seen, piece);
                want.push(right);
            }
            clock.anew();
            let (semantic, ends) = [
                (Semantic::ExecuteAll, None),
                (Semantic::DenyOnFirstDeny, Some(false)),
                (Semantic::PermitOnFirstPermit, Some(true)),
            ][rng.below(3)];
            let last = want.iter().position(|a| Some(a.is_some()) == ends);
            let whole = last.map_or(&want[..], |n| &want[..=n]);
            let got = case.ask(rules, &session, &questions, Some(semantic));
            assert_eq!(
                got.as_deref(),
                Ok(whole),
                "{what}: {session:?} {questions:?}"
            );
        }
        if number % 10 == 0 {
            searches(&case, rules, &oracle, &mut rng, &what, &mut seen);
        }
    }
    seen
}

/// Who may do something, and what somebody may do: the same as the questions
/// one by one.
fn searches(
    case: &Case<'_>,
    rules: &mut Rules,
    oracle: &Oracle<'_>,
    rng: &mut Rng,
    what: &str,
    seen: &mut Count,
) {
    case.clock.anew();
    let world = case.world;
    let session = session(rng);
    let object = rng.below(OBJECTS);
    let action = [Action::Look, Action::Shake][rng.below(2)];
    let lies = world.objects[object].generation.is_some() && rng.below(8) == 0;
    let its = Its::new(world, object, lies);
    let mut buf = vec![0; MAX_TEXT];
    let text = with_context(&session, 1, |context| {
        aspis_authzen::search_subject(&mut buf, context, action.name(), &its, None).unwrap()
    });
    let text = rules.search_subject(&case.at(), text).unwrap();
    assert!(common::grammar::matches("authzen-subjects", &text));
    let page = aspis_authzen::subjects(&text).unwrap();
    assert!(page.next.is_none());
    let found: BTreeSet<_> = page.results.map(|p| p.0).collect();
    let mut want = BTreeSet::new();
    for subject in 0..PEOPLE {
        let question = Question {
            subject,
            action,
            object,
            lies,
        };
        if oracle.answer(&session, &question).is_some() {
            want.insert(world.person(subject));
        }
    }
    // The realm's nodes are principals too, of whom the oracle isn't asked.
    let found: BTreeSet<_> = found
        .into_iter()
        .filter(|id| (0..NODES).all(|n| *id != World::node(n)))
        .collect();
    assert_eq!(found, want, "{what}: {session:?} {action:?} {object}");
    seen.add("found", !want.is_empty());

    let subject = rng.below(PEOPLE / 4);
    let mut buf = vec![0; MAX_TEXT];
    let text = with_context(&session, 1, |context| {
        let subject = Principal(world.person(subject));
        aspis_authzen::search_action(&mut buf, subject, context, &its, None).unwrap()
    });
    let text = rules.search_action(&case.at(), text).unwrap();
    assert!(common::grammar::matches("authzen-actions", &text));
    let page = aspis_authzen::actions(&text).unwrap();
    let found: Vec<_> = page.results.map(|a| a.to_string()).collect();
    let may = |action| {
        let question = Question {
            subject,
            action,
            object,
            lies,
        };
        oracle.answer(&session, &question).is_some()
    };
    let (look, shake, other) = (may(Action::Look), may(Action::Shake), may(Action::Other));
    let schemas = rules.schemas();
    let all = &schemas.object_type(its.kind()).unwrap().actions;
    assert!(all.contains(common::LOOK) && all.contains(common::SHAKE));
    let want: Vec<_> = all
        .iter()
        .map(ToString::to_string)
        .filter(|name| match &**name {
            common::LOOK => look,
            common::SHAKE => shake,
            _ => other,
        })
        .collect();
    assert_eq!(found, want, "{what}: {session:?} {subject} {object}");
}

/// The grant that a permit names, or none if it names static policies.
fn grant_of<'w>(world: &'w World, permit: &Permit) -> Option<&'w Grant> {
    let first = &permit.policies[0];
    world.grants.iter().find(|g| world.grant_path(g) == *first)
}

fn count(seen: &mut Count, world: &World, right: &Option<Permit>) {
    seen.add("denied", right.is_none());
    seen.add("asked", true);
    let Some(permit) = right else { return };
    let grant = grant_of(world, permit);
    seen.add("permitted by a static policy", grant.is_none());
    seen.add("by a grant", grant.is_some());
    let Some(grant) = grant else { return };
    seen.add("to a group", matches!(grant.grantee, Grantee::Group(_)));
    seen.add("passed on", grant.above.is_some());
    seen.add("passed on twice", grant.levels.2 != 0);
    let other = grant
        .above
        .is_some_and(|n| world.grants[n].template != grant.template);
    seen.add("by a narrower template", other);
    seen.add("with an end", permit.expires.is_some());
    seen.add("of a later generation", grant.generation > 1);
}

#[expect(clippy::print_stdout, reason = "the nightly's seed, and what was seen")]
fn show(seen: &Count, seed: u64) {
    println!("PDP_CHECK_SEED={seed}: {:?}", seen.0);
}

/// Every record that the model makes is one that a tree takes, and none is in a
/// branch that was revoked.
#[test]
fn a_realm_has_what_it_is_made_of() {
    for n in 0..100 {
        let world = World::new(&mut Rng(n), n);
        let (records, revoked) = world.records();
        let active =
            |p: &&model::world::Person| p.there == There::Yes && p.state == PrincipalState::ACTIVE;
        assert!(world.people.iter().filter(active).count() > PEOPLE / 2);
        assert!(records.len() > PEOPLE);
        // One that the tree wouldn't take would be left out, and mean nothing.
        for (path, record) in &records {
            assert!(aspis_tree::record::check(path, record).is_ok());
        }
        assert!(
            records
                .keys()
                .all(|path| revoked.iter().all(|p| !p.covers(path)))
        );
    }
}
