// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the tests share: a realm, everything around the service in a few maps,
//! and a maker for each change.

#![allow(dead_code)] // Each test file uses its own part of it.

use std::{collections::VecDeque, time::Duration};

use aspis_ceremony::genesis::FRAGMENTS;
use aspis_interfaces::aspis::policy::v1::types::{
    Change as Asked, Fragment, NewGrant, NewPolicy, NewTemplate, OldPolicy, PassedGrant, WaitsFor,
    u1,
};
use aspis_object_id::{Class, ObjectId, well_known};
use aspis_policy::{
    grants::Moment,
    shipped::{SHIPPED, Shipped},
};
use aspis_policy_service::{
    Service,
    outside::{Authorization, Change, Clocks, Date, Epoch, Log, Made, NoTree, NotMade, Realm, Set},
    refusal::{Checked, Refusal, Stop},
};
use aspis_tree::{
    Hash, Key, Path, hash,
    key::ObjectKey,
    record::{Entry, PrincipalKind, PrincipalState, SchemaFragment, Template, check, encode},
};
use aspis_tree_replica::tree::Held;
use idl_rt::view::{Array, Seq, Str, Unknown};

/// The schema, IDs and records of `policy-load`'s own tests.
#[path = "../../../policy-load/tests/common/mod.rs"]
pub mod load;

pub use load::{
    LOOK, SHAKE,
    realm::{self, At, Flat, group, id, object, person},
};

/// The administrators' group.
pub const ADMINS: u64 = 1;
/// A group in [`OUTER`], with one person in it.
pub const INNER: u64 = 2;
pub const OUTER: u64 = 3;

/// Two administrators.
pub const ALICE: u64 = 1;
pub const BOB: u64 = 2;
/// In [`INNER`].
pub const CAROL: u64 = 3;
/// In no group.
pub const DAVE: u64 = 4;
pub const SUSPENDED: u64 = 5;
pub const EXTERNAL: u64 = 6;

/// 2027-01-01, and how far the date may be off.
pub const TODAY: i64 = 1_798_761_600;
pub const WITHIN: i64 = 30;

/// What becomes of the next set that is handed in.
#[derive(Clone, Debug)]
pub enum Fate {
    /// Another writer's changes come first.
    Second(Vec<Change>),
    /// It is stored, and not signed.
    Unsigned,
    /// The answer is lost, and it was stored or not.
    Lost {
        stored: bool,
    },
    NotNow(WaitsFor, Option<Duration>),
    NoSpace,
    Fault,
}

/// All that is around the service.
#[derive(Clone, Default, Debug)]
pub struct Model {
    /// The authorization service's tree, and its epoch.
    pub there: Flat,
    pub epoch: u64,
    /// The one that this node has read.
    pub seen: Flat,
    pub read: u64,
    /// This node reads no further than this epoch.
    pub stuck: Option<u64>,
    pub no_tree: Option<NoTree>,
    pub date: Option<Date>,
    pub now: Duration,
    pub fates: VecDeque<Fate>,
    /// Others' sets, one after the other, right after a lost answer.
    pub after_lost: Option<Vec<Change>>,
    pub and_then: Option<Vec<Change>>,
    pub lines: Vec<String>,
    /// Every set that was handed in, and those of them that were stored.
    pub sent: Vec<Set>,
    pub stored: Vec<Set>,
}

impl Model {
    /// The next epoch, with these changes. They have to be right.
    pub fn apply(&mut self, changes: &[Change]) {
        for change in changes {
            match change {
                Change::Put { path, record, was } => {
                    let there = self.there.records.get(path).map(|r| hash::record(r));
                    assert_eq!(there, *was, "a record that isn't there any more");
                    assert!(!matches!(self.held(path), Held::Revoked { .. }));
                    check(path, record).unwrap();
                    self.there.records.insert(*path, record.clone());
                }
                Change::Delete { path, was } => {
                    let there = self.there.records.remove(path).unwrap();
                    assert_eq!(hash::record(&there), *was);
                }
                Change::Revoke { prefix } => {
                    self.there.revoke(*prefix);
                }
            }
        }
        self.epoch += 1;
    }

    fn held(&self, path: &Path) -> Held<'_> {
        aspis_policy::Records::get(&self.there, path).unwrap()
    }

    /// The same, with what this node has read.
    pub fn change(&mut self, changes: &[Change]) {
        self.apply(changes);
        assert!(self.reach(self.epoch));
    }

    /// Puts a record there, whatever is there now.
    pub fn put(&mut self, at: (Path, Vec<u8>)) {
        let was = self.there.records.get(&at.0).map(|r| hash::record(r));
        let (path, record) = at;
        self.change(&[Change::Put { path, record, was }]);
    }

    /// Makes the sets of others that come after a lost answer.
    fn others(&mut self) {
        let others = [self.after_lost.take(), self.and_then.take()];
        for other in others.into_iter().flatten() {
            self.apply(&other);
        }
    }

    pub fn revoke_id(&mut self, of: ObjectId) {
        let prefix = aspis_tree::Prefix::whole(&Key::Principal(of).path());
        self.change(&[Change::Revoke { prefix }]);
    }
}

impl Realm for Model {
    fn tree(&self) -> Result<Epoch<'_>, NoTree> {
        match self.no_tree {
            Some(no) => Err(no),
            None => Ok(Epoch {
                records: &self.seen,
                epoch: self.read,
            }),
        }
    }

    fn reach(&mut self, epoch: u64) -> bool {
        // It is a whole tree, so it is all or nothing here.
        if self.stuck.is_none_or(|stuck| stuck >= self.epoch) {
            self.seen.clone_from(&self.there);
            self.read = self.epoch;
        }
        self.read >= epoch
    }
}

impl Authorization for Model {
    fn submit(&mut self, set: &Set) -> Result<Made, NotMade> {
        assert!(!set.changes().is_empty(), "an empty set");
        let places: Vec<_> = set.changes().iter().map(|c| c.over().place()).collect();
        assert!(places.is_sorted() && places.len() <= 64);
        self.sent.push(set.clone());
        let fate = self.fates.pop_front();
        match &fate {
            Some(Fate::Second(changes)) => self.apply(changes),
            Some(Fate::NotNow(waits_for, retry_after)) => {
                return Err(NotMade::NotNow {
                    waits_for: *waits_for,
                    retry_after: *retry_after,
                });
            }
            Some(Fate::NoSpace) => return Err(NotMade::NoSpace),
            Some(Fate::Fault) => return Err(NotMade::Fault("a fault".into())),
            Some(Fate::Lost { stored: false }) => {
                self.others();
                return Err(NotMade::Unfinished);
            }
            _ => {}
        }
        if set.next != self.epoch + 1 {
            return Err(NotMade::Moved(self.epoch + 1));
        }
        self.apply(set.changes());
        self.stored.push(set.clone());
        match fate {
            Some(Fate::Unsigned) => Err(NotMade::Unsigned(self.epoch)),
            Some(Fate::Lost { .. }) => {
                self.others();
                Err(NotMade::Unfinished)
            }
            _ => Ok(Made {
                epoch: self.epoch,
                changed: true,
            }),
        }
    }
}

impl Clocks for Model {
    fn date(&self) -> Option<Date> {
        self.date
    }

    fn now(&self) -> Duration {
        self.now
    }
}

impl Log for Model {
    fn line(&mut self, text: &str) {
        assert!(text.len() <= 512 && !text.contains('\n'), "{text:?}");
        self.lines.push(text.into());
    }
}

/// An ID of an interface that isn't well-known.
pub fn interface(n: u64) -> ObjectId {
    id(0x50_0000 + n, Class::INTERFACE)
}

/// The ID that a name of a committed fragment has.
pub fn known(name: &str) -> ObjectId {
    well_known::reserved(well_known::number_of(name).unwrap()).unwrap()
}

pub fn fragment_record(interface: ObjectId, minor: u16, text: &str) -> (Path, Vec<u8>) {
    let record = Entry::Schema(SchemaFragment {
        interface: interface.octets(),
        major: 1,
        minor,
        text: text.into(),
        unknown_: Unknown::default(),
    });
    (Key::schema(&interface, 1).path(), encode(&record).unwrap())
}

/// Every committed fragment, at its well-known ID, and the compiler's
/// fixtures.
pub fn fragments() -> Vec<(Path, Vec<u8>)> {
    let committed = FRAGMENTS
        .iter()
        .map(|f| fragment_record(known(f.interface), f.minor, f.text));
    let fixtures = load::fixtures();
    let fixtures = (0..).zip(&fixtures);
    committed
        .chain(fixtures.map(|(n, text)| fragment_record(interface(n), 1, text)))
        .collect()
}

pub fn template_record(
    name: &str,
    actions: &[&str],
    text: &str,
    narrows: Option<Hash>,
) -> (Path, Vec<u8>, Hash) {
    let actions: Vec<_> = actions.iter().map(|a| (*a).into()).collect();
    let record = Entry::Template(Template {
        name: name.into(),
        actions: Seq::Slice(&actions),
        text: text.into(),
        narrows: narrows.as_ref().map(hash_type),
        unknown_: Unknown::default(),
    });
    let record = encode(&record).unwrap();
    let hash = hash::record(&record);
    (Key::template(&hash).path(), record, hash)
}

/// What a grant's template says.
pub fn permits(actions: &[&str], when: &str) -> String {
    let actions: Vec<_> = actions
        .iter()
        .map(|a| format!("aspis::Action::\"{a}\""))
        .collect();
    let actions = actions.join(", ");
    format!("permit (principal in ?principal, action in [{actions}], resource == ?resource){when};")
}

/// The template that lets its grantee look.
pub fn looker() -> (Path, Vec<u8>, Hash) {
    template_record("looker", &[LOOK], &permits(&[LOOK], ""), None)
}

/// One that narrows it.
pub fn narrower() -> (Path, Vec<u8>, Hash) {
    let text = permits(&[LOOK], " when { resource has owner }");
    template_record("narrower", &[LOOK], &text, Some(looker().2))
}

/// Another one.
pub fn shaker() -> (Path, Vec<u8>, Hash) {
    template_record("shaker", &[SHAKE], &permits(&[SHAKE], ""), None)
}

pub fn two((path, record, _): (Path, Vec<u8>, Hash)) -> (Path, Vec<u8>) {
    (path, record)
}

/// The tree of a small realm.
pub fn tree() -> Flat {
    let mut tree = Flat::default();
    let of = |n, groups: &[u64]| {
        let groups: Vec<_> = groups.iter().map(|g| group(*g)).collect();
        realm::active(person(n), &groups)
    };
    let kind = |n, kind, state| realm::principal(person(n), kind, state, &[]);
    tree.put(realm::realm_record(id(0, Class::REALM)))
        .put(realm::group_record(group(ADMINS), &[]))
        .put(realm::group_record(group(INNER), &[group(OUTER)]))
        .put(realm::group_record(group(OUTER), &[]))
        .put(of(ALICE, &[ADMINS]))
        .put(of(BOB, &[ADMINS]))
        .put(of(CAROL, &[INNER]))
        .put(of(DAVE, &[]))
        .put(kind(
            SUSPENDED,
            PrincipalKind::PERSON,
            PrincipalState::SUSPENDED,
        ))
        .put(kind(
            EXTERNAL,
            PrincipalKind::EXTERNAL,
            PrincipalState::ACTIVE,
        ))
        .put(two(looker()))
        .put(two(narrower()))
        .put(two(shaker()));
    for shipped in &SHIPPED {
        tree.put(realm::shipped(shipped, group(ADMINS)));
    }
    for fragment in fragments() {
        tree.put(fragment);
    }
    tree
}

pub fn date() -> Date {
    Date {
        at: Moment {
            seconds: TODAY,
            nanos: 0,
        },
        within: Duration::from_secs(WITHIN as u64),
    }
}

/// A service over that tree, at epoch 1.
pub fn service() -> Service<Model> {
    service_over(tree())
}

pub fn service_over(tree: Flat) -> Service<Model> {
    Service::new(model(tree))
}

pub fn service_with(shipped: &'static [Shipped]) -> Service<Model> {
    Service::with(model(tree()), shipped)
}

fn model(tree: Flat) -> Model {
    Model {
        there: tree.clone(),
        seen: tree,
        epoch: 1,
        read: 1,
        date: Some(date()),
        ..Model::default()
    }
}

// ---- Changes ---------------------------------------------------------------

pub fn hash_type(of: &Hash) -> Array<'static, u8, 32> {
    Array(Seq::Owned(of.octets().to_vec()))
}

pub fn path_type(of: &Path) -> Array<'static, u8, 33> {
    Array(Seq::Owned(of.octets().to_vec()))
}

/// A change, or the one call that `check` doesn't take.
#[derive(Clone, PartialEq, Debug)]
pub enum Do {
    Change(Asked<'static>),
    PassOn(Option<ObjectId>, PassedGrant<'static>),
}

impl Do {
    /// Makes it, and gives its epoch.
    pub fn make(&self, service: &mut Service<Model>) -> Checked<u64> {
        let change = match self {
            Self::Change(change) => change,
            Self::PassOn(caller, new) => {
                return service.pass_on(caller.as_ref(), new).map(|d| d.epoch);
            }
        };
        match change {
            Asked::PutPolicy(new) => service.put_policy(new).map(|d| d.epoch),
            Asked::RemovePolicy(old) => service.remove_policy(old).map(|d| d.epoch),
            Asked::PutTemplate(new) => service.put_template(new).map(|d| d.epoch),
            Asked::RemoveTemplate(of) => {
                let of: Vec<u8> = of.iter().collect();
                let of = Hash::from_octets(of.try_into().unwrap());
                service.remove_template(&of).map(|d| d.epoch)
            }
            Asked::PutFragment(new) => service.put_fragments(new).map(|d| d.epoch),
            Asked::Grant(new) => service.grant(new).map(|d| d.epoch),
            Asked::Revoke(paths) => service.revoke(paths).map(|d| d.epoch),
            Asked::StartOver(object) => service
                .start_over(&ObjectId::from_octets(*object))
                .map(|d| d.epoch),
            Asked::Unknown_ { .. } => panic!("a change that nobody knows"),
        }
    }

    /// The method that makes it.
    pub fn method(&self) -> &'static str {
        match self {
            Self::PassOn(..) => "pass_on",
            Self::Change(Asked::PutPolicy(_)) => "put_policy",
            Self::Change(Asked::RemovePolicy(_)) => "remove_policy",
            Self::Change(Asked::PutTemplate(_)) => "put_template",
            Self::Change(Asked::RemoveTemplate(_)) => "remove_template",
            Self::Change(Asked::PutFragment(_)) => "put_fragment",
            Self::Change(Asked::Grant(_)) => "grant",
            Self::Change(Asked::Revoke(_)) => "revoke",
            Self::Change(Asked::StartOver(_)) => "start_over",
            Self::Change(Asked::Unknown_ { .. }) => "check",
        }
    }

    /// What `check` says of it, or of a grant that is passed on: nothing.
    pub fn check(&self, service: &mut Service<Model>) -> Option<Checked<()>> {
        match self {
            Self::Change(change) => Some(service.check(change).map(|_| ())),
            Self::PassOn(..) => None,
        }
    }
}

const IDL: &str = include_str!("../../../product/interfaces/aspis/policy/v1.idl");

/// Whether the interface lets a method answer with an error, by their names in
/// its IDL.
pub fn may_answer(method: &str, error: &str) -> bool {
    let from = IDL.find(&format!(" {method}(")).unwrap();
    let list = IDL[from..].split_once("error(").unwrap().1;
    let list = list.split_once(')').unwrap().0;
    list.split(',').any(|name| name.trim() == error)
}

/// `NotValid { .. }` as the IDL has it, `not_valid`.
pub fn snake(why: &Refusal) -> String {
    let why = format!("{why:?}");
    let name = why.split([' ', '(', '{']).next().unwrap();
    let snake = name.chars().flat_map(|c| {
        let under = c.is_ascii_uppercase().then_some('_');
        under.into_iter().chain([c.to_ascii_lowercase()])
    });
    snake.skip(1).collect()
}

/// Asks for a change that has to be refused. `check` says the same, and
/// nothing is written.
#[track_caller]
pub fn refused(service: &mut Service<Model>, change: &Do) -> Refusal {
    // It reads up to its own last set before it looks at anything.
    let newest = service.outside().epoch;
    service.outside_mut().reach(newest);
    let before = service.outside().clone();
    let stop = change.make(service).expect_err("it was made");
    let error = snake(&stop.why);
    assert!(may_answer(change.method(), &error), "{change:?}: {error}");
    if let Some(checked) = change.check(service) {
        assert_eq!(checked, Err(stop.clone()), "`check` says something else");
        assert!(may_answer("check", &error), "{error}");
    }
    let after = service.outside();
    assert_eq!(after.there, before.there, "the tree is another one");
    assert_eq!((after.epoch, after.read), (before.epoch, before.read));
    assert_eq!(after.sent, before.sent, "a set was handed in");
    stop.why
}

/// Asks for a change that has to be made. `check` allows it, and writes
/// nothing.
#[track_caller]
pub fn made(service: &mut Service<Model>, change: &Do) -> u64 {
    let before = (service.outside().epoch, service.outside().sent.len());
    if let Some(checked) = change.check(service) {
        assert_eq!(checked, Ok(()));
    }
    let after = (service.outside().epoch, service.outside().sent.len());
    assert_eq!(after, before, "`check` wrote something");
    let epoch = change.make(service).expect("it was refused");
    assert_eq!(epoch, service.outside().epoch);
    epoch
}

fn text(of: &str) -> Str<'static> {
    Str::Owned(of.into())
}

pub fn new_policy(name: &str, of: &str, was: Option<Hash>) -> NewPolicy<'static> {
    NewPolicy {
        name: text(name),
        text: text(of),
        was: was.as_ref().map(hash_type),
        unknown_: Unknown::default(),
    }
}

/// Writes a policy that isn't there.
pub fn put_policy(name: &str, of: &str) -> Do {
    Do::Change(Asked::PutPolicy(new_policy(name, of, None)))
}

/// Writes one in place of the one that is there.
pub fn put_again(service: &Service<Model>, name: &str, of: &str) -> Do {
    let was = Some(hash_at(service, &Key::policy(name).path()));
    Do::Change(Asked::PutPolicy(new_policy(name, of, was)))
}

pub fn hash_at(service: &Service<Model>, path: &Path) -> Hash {
    hash::record(&service.outside().there.records[path])
}

pub fn remove_policy(service: &Service<Model>, name: &str, needed: bool) -> Do {
    let was = hash_at(service, &Key::policy(name).path());
    Do::Change(Asked::RemovePolicy(OldPolicy {
        name: text(name),
        was: hash_type(&was),
        needed,
        unknown_: Unknown::default(),
    }))
}

pub fn put_template(name: &str, actions: &[&str], of: &str, narrows: Option<Hash>) -> Do {
    Do::Change(Asked::PutTemplate(NewTemplate {
        name: text(name),
        actions: Seq::Owned(actions.iter().map(|a| text(a)).collect()),
        text: text(of),
        narrows: narrows.as_ref().map(hash_type),
        unknown_: Unknown::default(),
    }))
}

pub fn remove_template(of: &Hash) -> Do {
    Do::Change(Asked::RemoveTemplate(hash_type(of)))
}

/// Writes fragments: each interface, its minor and text, in place of what is
/// there.
pub fn put_fragments(service: &Service<Model>, new: &[(ObjectId, u16, &str)]) -> Do {
    let one = |(interface, minor, of): &(ObjectId, u16, &str)| {
        let path = Key::schema(interface, 1).path();
        let there = service.outside().there.records.get(&path);
        Fragment {
            interface: interface.octets(),
            major: 1,
            minor: *minor,
            text: text(of),
            was: there.map(|r| hash_type(&hash::record(r))),
            unknown_: Unknown::default(),
        }
    };
    let new = new.iter().map(one).collect();
    Do::Change(Asked::PutFragment(Seq::Owned(new)))
}

/// A grant's fields, for tests to change.
#[derive(Clone, Copy, Debug)]
pub struct Give {
    pub object: ObjectId,
    pub object_type: ObjectId,
    pub grantee: ObjectId,
    pub template: Hash,
    pub passes: u8,
    pub expires: Option<(i64, u32)>,
}

impl Give {
    /// Lets somebody look at an object, for good.
    pub fn to(grantee: ObjectId) -> Self {
        Self {
            object: object(1),
            object_type: id(0x40_0000, Class::TYPE),
            grantee,
            template: looker().2,
            passes: 0,
            expires: None,
        }
    }

    fn expires(&self) -> Option<u1::Date> {
        let (seconds, nanos) = self.expires?;
        Some(u1::Date { seconds, nanos })
    }

    pub fn asked(&self) -> NewGrant<'static> {
        NewGrant {
            object: self.object.octets(),
            object_type: self.object_type.octets(),
            grantee: self.grantee.octets(),
            template: hash_type(&self.template),
            may_pass_on: self.passes,
            expires: self.expires(),
            unknown_: Unknown::default(),
        }
    }

    pub fn grant(&self) -> Do {
        Do::Change(Asked::Grant(self.asked()))
    }

    /// Passes on the grant at `above`, as `caller`.
    pub fn pass_on(&self, caller: Option<ObjectId>, above: &Path) -> Do {
        let new = PassedGrant {
            above: path_type(above),
            grantee: self.grantee.octets(),
            template: hash_type(&self.template),
            may_pass_on: self.passes,
            expires: self.expires(),
            unknown_: Unknown::default(),
        };
        Do::PassOn(caller, new)
    }

    /// Where the grant is on this object.
    pub fn at(&self, at: At) -> Path {
        at.path(&self.object)
    }
}

pub fn revoke(paths: &[Path]) -> Do {
    let paths = paths.iter().map(path_type).collect();
    Do::Change(Asked::Revoke(Seq::Owned(paths)))
}

pub fn start_over(object: ObjectId) -> Do {
    Do::Change(Asked::StartOver(object.octets()))
}

pub fn head_path(object: ObjectId) -> Path {
    Key::Head(ObjectKey::of(&object)).path()
}

/// Grants, and says where.
#[track_caller]
pub fn give(service: &mut Service<Model>, give: &Give) -> Path {
    service.grant(&give.asked()).unwrap().answer
}

/// Passes on, and says where.
#[track_caller]
pub fn pass(service: &mut Service<Model>, by: ObjectId, above: &Path, give: &Give) -> Path {
    let Do::PassOn(_, new) = give.pass_on(None, above) else {
        unreachable!()
    };
    service.pass_on(Some(&by), &new).unwrap().answer
}

pub fn stop(why: Refusal) -> Stop {
    why.into()
}

// ---- Asking as a decision point does ---------------------------------------

/// Every kind of token that an administrator could come with, from here and
/// from another node.
pub fn tokens() -> Vec<aspis_policy::request::Context> {
    use aspis_authzen::Channel;
    use aspis_policy::request::{Context, Token};
    let scopes = vec![
        "aspis.catalog/1/discover".to_string(),
        "aspis.policy/1/@administer".to_string(),
    ];
    let mut all = Vec::new();
    for (acr, auth_time) in [
        (None, None),
        (Some("mfa"), None),
        (None, Some(0)),
        (Some("password"), Some(TODAY)),
    ] {
        for exp in [0, TODAY + 60, i64::MAX] {
            for channel in [Channel::Local, Channel::Remote(realm::node(1))] {
                let token = Some(Token {
                    iss: "https://id.example.org".into(),
                    scopes: scopes.clone(),
                    exp,
                    acr: acr.map(str::to_string),
                    auth_time,
                });
                all.push(Context {
                    token,
                    channel,
                    min_epoch: None,
                });
            }
        }
    }
    all
}

/// A tree's record of another node, for [`tokens`].
pub fn other_node() -> (Path, Vec<u8>) {
    let (kind, state) = (PrincipalKind::NODE, PrincipalState::ACTIVE);
    realm::principal(realm::node(1), kind, state, &[])
}

/// Whether the static policies of a tree let somebody make any call to the
/// policy service with this token. An error in one is a no.
pub fn may_change(
    tree: &dyn aspis_policy::Records,
    who: ObjectId,
    context: &aspis_policy::request::Context,
) -> bool {
    use aspis_policy::{
        People,
        parents::Table,
        request::{Named, Question, Resource},
    };
    let schemas = aspis_policy_load::Schemas::whole(tree).unwrap();
    let statics = aspis_policy_load::tree::Statics::whole(tree).unwrap();
    let methods = [
        "aspis.catalog/1/discover",
        "aspis.policy/1/check",
        "aspis.policy/1/put_policy",
        "aspis.policy/1/remove_policy",
        "aspis.policy/1/put_template",
        "aspis.policy/1/remove_template",
        "aspis.policy/1/put_fragment",
        "aspis.policy/1/grant",
        "aspis.policy/1/revoke",
        "aspis.policy/1/start_over",
        "aspis.policy/1/passed_on",
    ];
    methods.iter().all(|method| {
        let asked = Question {
            action: (*method).into(),
            resource: Resource {
                object: Named {
                    kind: "aspis.policy".into(),
                    id: aspis_policy_service::look::nobody(),
                },
                parents: Vec::new(),
                attributes: Vec::new(),
            },
        };
        let (mut people, parents) = (People::new(tree), Table::new());
        let question = schemas.question(&mut people, &who, context, &asked, &parents);
        question.is_ok_and(|q| {
            let (decision, errors) = load::decide(&q.request, statics.set(), &q.entities);
            decision == cedar_policy::Decision::Allow && errors == 0
        })
    })
}
