// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: a small realm, requests about it, a model of the
//! clock, and a reader that holds every answer to the grammar.

#![allow(dead_code)] // Each test file uses its own part of it.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    num::NonZeroU64,
    time::Duration,
};

use aspis_authzen::{Asked, Decision, Semantic};
use aspis_object_id::{Class, ObjectId};
use aspis_pdp::{At, End, Look, Piece, Rules, cost};
use aspis_policy::{
    Records,
    grants::Moment,
    parents::{Directory, Table},
    records::Each,
    request::Fault,
    roles::{Managed, Role},
};
use aspis_policy_load::{Schemas, tree::Statics};
use aspis_tree::{
    Hash, Key, Path, Prefix, hash,
    record::{Entry, SchemaFragment, Template, encode},
};
use aspis_tree_replica::{Damaged, tree::Held};
use idl_rt::view::{Array, Seq, Unknown};
use serde_json::{Value, json};

/// The grammar and its matcher, of `crates/authzen`'s own tests.
#[path = "../../../../crates/authzen/tests/common/mod.rs"]
pub mod grammar;
/// The schema and the tree in memory of `policy-load`'s and `crates/policy`'s.
#[path = "../../../policy-load/tests/common/mod.rs"]
pub mod shared;

#[allow(unused_imports)] // As above.
pub use shared::{
    LOOK, READ, SHAKE,
    realm::{
        At as Place, Flat, GrantAt, Rng, active, group, group_record, head, head_of, object,
        person, policy, principal,
    },
};

pub const ITEM: &str = "org.example.box.item";
pub const BOX: &str = "org.example.box";
pub const POLICY: &str = "aspis.policy";
/// A condition that ends in an error.
pub const OVERFLOWS: &str = "9223372036854775807 + 1 == 1";
pub const EPOCH: u64 = 4_127;
/// The date, in every test that has one.
pub const NOW: Moment = Moment {
    seconds: 1_000,
    nanos: 500,
};

const fn managed(name: &'static str, number: u64) -> Managed<'static> {
    let id = shared::realm::id(number, Class::TYPE);
    Managed { name, id: Some(id) }
}

/// The type of every object that doesn't say another ([`head`]).
pub const ITEMS: Managed<'static> = managed(ITEM, 0x40_0000);
pub const BOXES: Managed<'static> = managed(BOX, 0x40_0001);

/// The tests' own row. It doesn't ship.
pub static ROLE: Role<'static> = Role {
    number: 9,
    types: &[
        ITEMS,
        BOXES,
        managed(POLICY, 0x40_0002),
        managed("org.example.nothing", 0x40_0003),
    ],
    may_search: true,
};

/// The head of an object of this type.
pub fn head_as(object: ObjectId, of: &Managed<'_>, generation: u8) -> (Path, Vec<u8>) {
    head_of(object, of.id.unwrap(), generation)
}

/// A clock that moves by steps: with each piece by what that costs, and in one
/// piece, if a test says so, past every limit.
#[derive(Default)]
pub struct Clock {
    now: Cell<Duration>,
    pub costs: RefCell<BTreeMap<Piece, Duration>>,
    pub begun: RefCell<Vec<Piece>>,
    /// The number of the piece in which the time runs out.
    pub ends_in: Cell<Option<usize>>,
    pub deadline: Cell<Option<Duration>>,
}

impl Clock {
    pub fn costs(&self, piece: Piece, time: Duration) -> &Self {
        self.costs.borrow_mut().insert(piece, time);
        self
    }

    pub fn count(&self, piece: Piece) -> usize {
        self.begun.borrow().iter().filter(|p| **p == piece).count()
    }

    pub fn time(&self) -> Duration {
        self.now.get()
    }

    /// Forgets what was counted. The time goes on.
    pub fn anew(&self) {
        self.begun.borrow_mut().clear();
        self.ends_in.set(None);
        self.deadline.set(None);
    }
}

impl Look for Clock {
    fn now(&self) -> Duration {
        self.now.get()
    }

    fn deadline(&self) -> Option<Duration> {
        self.deadline.get()
    }

    fn begins(&self, piece: Piece) {
        let mut begun = self.begun.borrow_mut();
        // Every loop of a call ends, and a test's call long before this.
        assert!(begun.len() < 100_000, "it never ends");
        let costs = self.costs.borrow().get(&piece).copied();
        let mut now = self.now.get() + costs.unwrap_or_default();
        if self.ends_in.get() == Some(begun.len()) {
            now += Duration::from_secs(3_600);
        }
        self.now.set(now);
        begun.push(piece);
    }
}

/// A tree in memory that isn't what it was. Nothing may be read of it.
pub struct Broken;

impl Records for Broken {
    fn get(&self, _: &Path) -> Result<Held<'_>, Damaged> {
        Err(Damaged)
    }

    fn walk<'a>(&'a self, _: Prefix, _: Option<Path>, _: Each<'_, 'a>) -> Result<(), Damaged> {
        Err(Damaged)
    }
}

/// A realm, and the rules that were made from it.
pub struct Realm {
    pub tree: Flat,
    pub parents: Table,
    pub date: Option<Moment>,
    pub clock: Clock,
    pub rules: Rules,
}

pub fn schemas() -> Schemas {
    let texts = [shared::committed(), shared::fixtures()].concat();
    Schemas::join(texts.iter().map(|t| &**t)).unwrap()
}

/// A fragment under an interface's ID that is made from `n`.
pub fn fragment(n: usize, text: &str) -> (Path, Vec<u8>) {
    let interface = shared::realm::id(0x50_0000 + n as u64, Class::INTERFACE);
    let record = encode(&Entry::Schema(SchemaFragment {
        interface: interface.octets(),
        major: 1,
        minor: 0,
        text: text.into(),
        unknown_: Unknown::default(),
    }));
    (Key::schema(&interface, 1).path(), record.unwrap())
}

/// A static policy with this effect and condition.
pub fn text(effect: &str, condition: &str) -> String {
    format!("{effect} (principal, action, resource) when {{ {condition} }};")
}

impl Realm {
    /// Ann, person 1, is in group 1, which is in group 2. Bob, person 2, is in
    /// nothing.
    pub fn new(policies: &[(&str, &str)]) -> Self {
        let mut tree = Flat::default();
        tree.put(active(person(1), &[group(1)]))
            .put(active(person(2), &[]))
            .put(group_record(group(1), &[group(2)]))
            .put(group_record(group(2), &[]));
        for (name, text) in policies {
            tree.put(policy(name, text));
        }
        let rules = Rules::new(schemas(), Statics::whole(&tree).unwrap());
        Self {
            tree,
            parents: Table::new(),
            date: Some(NOW),
            clock: Clock::default(),
            rules,
        }
    }

    /// A template with these actions, this resource and this condition.
    pub fn template(
        &mut self,
        actions: &[&str],
        resource: &str,
        condition: &str,
        narrows: Option<Hash>,
    ) -> Hash {
        let list: Vec<_> = actions
            .iter()
            .map(|a| format!("aspis::Action::\"{a}\""))
            .collect();
        let text = format!(
            "permit (principal in ?principal, action in [{}], {resource}) when {{ {condition} }};",
            list.join(", ")
        );
        self.raw_template(actions, &text, narrows)
    }

    pub fn raw_template(&mut self, actions: &[&str], text: &str, narrows: Option<Hash>) -> Hash {
        let actions: Vec<_> = actions.iter().map(|a| (*a).into()).collect();
        let narrows = narrows.map(|h| h.octets());
        let record = encode(&Entry::Template(Template {
            name: "a-template".into(),
            actions: Seq::Slice(&actions),
            text: text.into(),
            narrows: narrows.as_ref().map(|h| Array(Seq::Slice(&h[..]))),
            unknown_: Unknown::default(),
        }))
        .unwrap();
        let hash = hash::record(&record);
        self.tree.put((Key::template(&hash).path(), record));
        hash
    }

    /// `resource == ?resource`, with no condition.
    pub fn reader(&mut self) -> Hash {
        self.template(&[READ], "resource == ?resource", "true", None)
    }

    /// Puts a grant on object 1 there, and says where it is.
    pub fn grant(&mut self, at: Place, grantee: ObjectId, template: Hash) -> Path {
        self.grant_that(at, grantee, template, 0, None)
    }

    pub fn grant_that(
        &mut self,
        at: Place,
        grantee: ObjectId,
        template: Hash,
        passes: u8,
        expires: Option<(i64, u32)>,
    ) -> Path {
        self.grant_on(object(1), at, grantee, template, passes, expires)
    }

    pub fn grant_on(
        &mut self,
        object: ObjectId,
        at: Place,
        grantee: ObjectId,
        template: Hash,
        passes: u8,
        expires: Option<(i64, u32)>,
    ) -> Path {
        let grant = GrantAt {
            object,
            at,
            grantee,
            template,
            passes,
            expires,
        };
        self.tree.put(head(object, at.0)).put(grant.record());
        at.path(&object)
    }

    /// Calls a method, with everything of this realm.
    pub fn call(&mut self, method: Method, request: &str) -> Result<String, End> {
        let at = At {
            records: &self.tree,
            epoch: NonZeroU64::new(EPOCH).unwrap(),
            parents: &self.parents,
            date: self.date,
            role: &ROLE,
            look: &self.clock,
        };
        method(&mut self.rules, &at, request)
    }

    /// One decision. **Every answer of these tests goes through [`one`],** so
    /// the grammar and `aspis-authzen` take each.
    pub fn ask(&mut self, request: &Value) -> Result<Answer, End> {
        let request = request.to_string();
        let text = self.call(Rules::evaluate, &request)?;
        assert!(grammar::matches("authzen-decision", &text), "{text}");
        let decision = aspis_authzen::decision(&text, &Asked { min_epoch: None });
        let answer = one(&decision.unwrap(), EPOCH);
        Ok(answer)
    }

    pub fn batch(&mut self, request: &Value) -> Result<Vec<Answer>, End> {
        let text = self.call(Rules::evaluations, &request.to_string())?;
        assert!(grammar::matches("authzen-decisions", &text), "{text}");
        let semantic = match request["options"]["evaluations_semantic"].as_str() {
            None | Some("execute_all") => Semantic::ExecuteAll,
            Some("deny_on_first_deny") => Semantic::DenyOnFirstDeny,
            Some("permit_on_first_permit") => Semantic::PermitOnFirstPermit,
            other => panic!("{other:?}"),
        };
        let questions = request["evaluations"].as_array().unwrap().len();
        let asked = Asked { min_epoch: None };
        let read = aspis_authzen::decisions(&text, &asked, questions, semantic);
        Ok(read.unwrap().map(|d| one(&d, EPOCH)).collect())
    }

    /// A page of principals, and the token of the next one.
    pub fn subjects(&mut self, request: &Value) -> Result<(Vec<ObjectId>, Option<String>), End> {
        let text = self.call(Rules::search_subject, &request.to_string())?;
        assert!(grammar::matches("authzen-subjects", &text), "{text}");
        let page = aspis_authzen::subjects(&text).unwrap();
        let next = page.next.map(|t| t.to_string());
        Ok((page.results.map(|p| p.0).collect(), next))
    }

    pub fn actions(&mut self, request: &Value) -> Result<(Vec<String>, Option<String>), End> {
        let text = self.call(Rules::search_action, &request.to_string())?;
        assert!(grammar::matches("authzen-actions", &text), "{text}");
        let page = aspis_authzen::actions(&text).unwrap();
        let next = page.next.map(|t| t.to_string());
        let names = page.results.map(|a| a.to_string());
        Ok((names.collect(), next))
    }

    pub fn permits(&mut self, request: &Value) -> bool {
        self.ask(request).unwrap().is_some()
    }

    pub fn put_directory(&mut self, id: ObjectId, kind: &str, parent: Option<ObjectId>) {
        self.parents.put(id, &Directory { kind, parent });
    }
}

pub type Method = fn(&mut Rules, &At<'_>, &str) -> Result<String, End>;

/// A permit, or none.
pub type Answer = Option<Permit>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permit {
    pub policies: Vec<Path>,
    pub depends: Vec<Path>,
    pub expires: Option<u64>,
}

/// What a manager takes from an answer from the tree of this epoch.
pub fn one(decision: &Decision<'_>, epoch: u64) -> Answer {
    let paths = |keys: &aspis_authzen::Keys<'_>| {
        let paths = keys.clone().map(|k| Path::from_octets(k.0).unwrap());
        paths.collect::<Vec<_>>()
    };
    match decision {
        Decision::Permit(p) => {
            assert_eq!(p.epoch.get(), epoch);
            let depends = paths(&p.depends);
            assert!(depends.is_sorted());
            Some(Permit {
                policies: paths(&p.policies),
                depends,
                expires: p.expires,
            })
        }
        Decision::Deny(d) => {
            // A denial says from which tree it is, and no more.
            assert_eq!(d.epoch.map(NonZeroU64::get), Some(epoch));
            assert!(d.step_up.is_none() && !d.stale);
            None
        }
    }
}

pub fn entity(kind: &str, id: ObjectId) -> Value {
    json!({ "type": kind, "id": id.to_string() })
}

/// Ann asks about item 1 from this node, without a token.
pub fn asked(action: &str) -> Value {
    json!({
        "subject": entity("aspis.principal", person(1)),
        "action": { "name": action },
        "resource": entity(ITEM, object(1)),
        "context": { "aspis": { "channel": "local" } },
    })
}

/// The same request, about an item that this principal owns.
pub fn owned_by(owner: ObjectId, mut request: Value) -> Value {
    let owner = entity("aspis.principal", owner);
    request["resource"]["properties"] = json!({ "owner": owner });
    request
}

/// The same, about other objects at once.
pub fn batch(about: &[ObjectId], semantic: &str) -> Value {
    let questions: Vec<_> = about
        .iter()
        .map(|id| json!({ "action": { "name": LOOK }, "resource": entity(ITEM, *id) }))
        .collect();
    json!({
        "subject": entity("aspis.principal", person(1)),
        "context": { "aspis": { "channel": "local" } },
        "evaluations": questions,
        "options": { "evaluations_semantic": semantic },
    })
}

/// Who may look at item 1?
pub fn who() -> Value {
    let mut request = asked(LOOK);
    request["subject"] = json!({ "type": "aspis.principal" });
    request
}

/// What may Ann do with item 1?
pub fn what() -> Value {
    let mut request = asked(LOOK);
    request.as_object_mut().unwrap().remove("action");
    request
}

pub fn token(exp: i64) -> Value {
    json!({ "iss": "https://example.org", "scopes": [READ], "exp": exp.to_string() })
}

pub fn path(id: ObjectId) -> Path {
    Key::Principal(id).path()
}

pub fn paths(all: &[Path]) -> Vec<Path> {
    let mut all = all.to_vec();
    all.sort();
    all
}

pub fn is_group(id: &ObjectId) -> bool {
    id.class() == Class::GROUP
}

pub const LIMIT: End = End::Bad(Fault::Limit);
pub const SHAPE: End = End::Bad(Fault::Shape);
/// The least that a clock can show.
pub const TICK: Duration = Duration::from_nanos(1);
pub const QUESTION: Duration = cost::QUESTION;
