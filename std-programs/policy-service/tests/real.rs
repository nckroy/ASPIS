// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The policy service with the real authorization service and a real replica
//! of its tree, on a model of a machine. **So what the service makes passes
//! C30a's own checks,** and what a node reads afterward is what was asked for.
//!
//! And the emergency way (ADR 0092, rule 11): one set, made without Cedar,
//! that repairs a realm which its own policies locked.

mod common;

/// The realm, its papers and its machine, of the authorization service's own
/// tests.
#[path = "../../product/crates/authz/tests/common/mod.rs"]
#[expect(
    clippy::disallowed_methods,
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a test's own numbers, and what a run of theirs prints"
)]
mod authz;

use std::{cell::RefCell, rc::Rc, time::Duration};

use aspis_authz::{Caller, Composite, SetError, error::ReadError};
use aspis_ceremony::genesis::FRAGMENTS;
use aspis_interfaces::aspis::{policy::v1::types::Lockout, tree::v1::types::FileKind};
use aspis_object_id::ObjectId;
use aspis_policy::{
    Records, administrators,
    grants::Moment,
    records::Place,
    shipped::{ADMINISTRATORS_CHANGE, SHIPPED, Shipped},
};
use aspis_policy_load::tree::{BOUNDS, STATICS};
use aspis_policy_service::{
    Service,
    outside::{Authorization, Change, Clocks, Date, Epoch, Log, Made, NoTree, NotMade, Realm, Set},
    refusal::{Checked, Refusal, WaitsFor},
};
use aspis_tree::{
    Hash, Item, Key, Path, Prefix, hash,
    record::{Entry, check},
    root::SignedRoot,
};
use aspis_tree_replica::{
    Next, Pins, Replica, Roots, Seen, Time, Tree,
    source::{self, Newest, Page, Part, Proved, Refused, Source, Trust},
    tree::Held,
};
use aspis_x509::EnterpriseNumber;
use authz::{
    Bound,
    model::{Life, real},
    papers::{DOMAIN, NEXT, ROOT_CER, TREE, crl, tree},
    records::{Ask, Asks, POLICY, REGISTRY, REPLICA, issuer_head, issuer_path, realm_record},
};
use common::{
    ADMINS, ALICE, At, BOB, CAROL, DAVE, Do, Give, INNER, LOOK, OUTER, fragment_record, group,
    head_path, interface, known, load, may_change, object, permits, person, put_template,
    realm as makers, tokens,
};

const DAY: i64 = 86_400;

/// The authorization service on its machine, which the policy service and the
/// replica both call.
#[derive(Clone)]
struct Shared(Rc<RefCell<Life<Composite>>>);

impl Shared {
    fn now(&self) -> Time {
        Time(self.0.borrow().machine.look().now)
    }

    fn read<T>(
        &self,
        act: impl FnOnce(
            &mut aspis_authz::Authz<authz::sim::Machine, Composite>,
            &Caller<'_>,
        ) -> Result<T, ReadError>,
    ) -> Result<T, Refused> {
        let done = self.0.borrow_mut().turn(|s| act(s, &REPLICA)).well();
        done.map_err(|e| match e {
            ReadError::Moved(newest) => Refused::Moved(newest),
            ReadError::Gone => Refused::Gone,
            ReadError::NotNow | ReadError::NotYours => Refused::NotNow,
            _ => Refused::Absent,
        })
    }
}

fn part(answer: aspis_authz::service::Answer) -> Part {
    Part {
        octets: answer.part,
        length: answer.length,
    }
}

impl Source for Shared {
    fn newest(&mut self) -> Result<Newest, Refused> {
        self.read(|s, caller| {
            let newest = s.newest(caller)?;
            Ok(Newest {
                root: newest.root.map(<[u8]>::to_vec),
                current: newest.current,
                crl_number: newest.crl_number,
            })
        })
    }

    fn trust(&mut self) -> Result<Trust, Refused> {
        self.read(|s, caller| {
            let trust = s.trust(caller)?;
            Ok(Trust {
                certificate: trust.certificate,
                crl_number: trust.crl_number,
                crl_length: trust.crl_length,
            })
        })
    }

    fn file(&mut self, which: FileKind, from: u32) -> Result<Part, Refused> {
        self.read(|s, caller| s.file(caller, which, from).map(part))
    }

    fn changes(&mut self, epoch: u64, from: u32) -> Result<Part, Refused> {
        self.read(|s, caller| s.changes(caller, epoch, from).map(part))
    }

    fn list(&mut self, epoch: u64, after: Option<[u8; Path::LEN]>) -> Result<Page, Refused> {
        let (items, more) = self.read(|s, caller| s.list(caller, epoch, &[], after))?;
        Ok(Page { items, more })
    }

    fn record(&mut self, epoch: u64, path: &Path, from: u32) -> Result<Part, Refused> {
        self.read(|s, caller| s.record(caller, epoch, path.octets(), from).map(part))
    }

    fn prove(&mut self, path: &Path) -> Result<Proved, Refused> {
        self.read(|s, caller| {
            let proved = s.prove(caller, path.octets())?;
            Ok(Proved {
                epoch: proved.epoch,
                record: proved.record,
                proof: proved.proof,
            })
        })
    }
}

impl source::Clock for Shared {
    fn date(&mut self) -> Option<i64> {
        self.0.borrow().machine.look().today()
    }
}

/// All of it, as the program would have it around the library.
struct Real {
    life: Shared,
    replica: Replica<Shared>,
    lines: Vec<String>,
    /// Another writer's set, right before the next one of this service.
    second: Vec<Asks>,
}

fn asks(set: &Set) -> Asks {
    let changes = set.changes().iter().map(ask);
    let mut asks = Asks::new(changes);
    (asks.next, asks.actor) = (Some(set.next), Some(set.actor));
    asks
}

fn ask(change: &Change) -> Ask {
    match change {
        Change::Put { path, record, was } => Ask::Put {
            path: path.octets(),
            record: record.clone(),
            was: was.as_ref().map(Hash::octets),
        },
        Change::Delete { path, was } => Ask::Delete {
            path: path.octets(),
            was: was.octets(),
        },
        Change::Revoke { prefix } => {
            Ask::Revoke(prefix.as_octets()[..usize::from(prefix.bits() / 8)].to_vec())
        }
    }
}

impl Realm for Real {
    fn tree(&self) -> Result<Epoch<'_>, NoTree> {
        match self.replica.decide_on(self.life.now()) {
            Ok(tree) => Ok(Epoch {
                records: tree,
                epoch: tree.epoch(),
            }),
            Err(stale) => Err(NoTree::TooOld {
                retry_after: Duration::from_millis(stale.retry_after_ms.into()),
            }),
        }
    }

    fn reach(&mut self, epoch: u64) -> bool {
        self.replica.changed();
        let mut bound = Bound::new(1_000, 60);
        loop {
            bound.step();
            let now = self.life.now();
            if let Ok(tree) = self.replica.decide_on(now)
                && tree.epoch() >= epoch
            {
                return true;
            }
            match self.replica.next(now) {
                Next::At(then) if then > now => {
                    self.life.0.borrow().machine.sim().now = then.0;
                }
                _ => {
                    self.replica.step(now);
                }
            }
        }
    }
}

impl Authorization for Real {
    fn submit(&mut self, set: &Set) -> Result<Made, NotMade> {
        let life = &mut *self.life.0.borrow_mut();
        if let Some(second) = self.second.pop() {
            life.make(&REGISTRY, &second);
        }
        let asks = asks(set);
        life.machine.sim().now += asks.takes();
        let done = life.turn(|s| {
            set.request(|request| {
                // The audit log says who it was.
                assert_eq!(request.actor, Some(set.actor.octets()));
                s.submit(&POLICY, request)
            })
        });
        match done.well() {
            Ok((epoch, changed)) => {
                assert!(changed, "a set that changes nothing");
                life.stored(&asks);
                Ok(Made { epoch, changed })
            }
            Err(SetError::Moved(epoch)) => Err(NotMade::Moved(epoch)),
            Err(SetError::Unsigned(epoch)) => Err(NotMade::Unsigned(epoch)),
            Err(SetError::Unfinished) => Err(NotMade::Unfinished),
            Err(e) => Err(NotMade::Fault(format!("{e:?}"))),
        }
    }
}

impl Clocks for Real {
    fn date(&self) -> Option<Date> {
        let seconds = self.life.0.borrow().machine.look().today()?;
        let (at, within) = (Moment { seconds, nanos: 0 }, Duration::from_secs(1));
        Some(Date { at, within })
    }

    fn now(&self) -> Duration {
        Duration::from_nanos(self.life.now().0)
    }
}

impl Log for Real {
    fn line(&mut self, text: &str) {
        self.lines.push(text.into());
    }
}

impl Real {
    /// What the replica has, and that it is all that the disk has.
    fn read(&mut self) -> &Tree {
        let epoch = self.life.0.borrow().epoch;
        assert!(self.reach(epoch));
        let tree = self.replica.decide_on(self.life.now()).unwrap();
        assert_eq!(tree.epoch(), epoch);
        let mut life = self.life.0.borrow_mut();
        life.check();
        let plain = &life.plain;
        let mut items = (0, 0);
        for item in tree.items(Prefix::from_octets(0, [0; 33]).unwrap(), None) {
            match item.unwrap() {
                (Item::Leaf { path, .. }, Some(record)) => {
                    assert_eq!(plain.records[&path], record);
                    items.0 += 1;
                }
                (Item::Marker { prefix, epoch }, _) => {
                    assert_eq!(plain.markers[&prefix], epoch);
                    items.1 += 1;
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(items, (plain.records.len(), plain.markers.len()));
        tree
    }
}

/// The first tree, much as the ceremony writes it: the realm's record, the
/// administrators, the shipped policies and every committed fragment.
fn genesis() -> Asks {
    let realm = authz::records::realm();
    let put = |(path, record): (Path, Vec<u8>)| Ask::put(path, record, None);
    let mut all = vec![
        Ask::put(Key::Realm.path(), realm_record(realm, 365), None),
        Ask::put(issuer_path(realm), issuer_head(realm), None),
        put(makers::group_record(group(ADMINS), &[])),
        put(makers::active(person(ALICE), &[group(ADMINS)])),
        put(makers::active(person(BOB), &[group(ADMINS)])),
    ];
    all.extend(
        SHIPPED
            .iter()
            .map(|s| put(makers::shipped(s, group(ADMINS)))),
    );
    let fragments = FRAGMENTS
        .iter()
        .map(|f| fragment_record(known(f.interface), f.minor, f.text));
    all.extend(fragments.map(put));
    Asks::new(all)
}

/// A service in a realm that has just been founded, with persons, groups and
/// the compiler's fixtures.
fn founded(seed: u64) -> Service<Real> {
    let mut life = Life::<Composite>::new(seed, real(TREE));
    let set = genesis();
    let done = life.turn(|s| set.found(s)).well();
    assert_eq!(done, Ok(1), "the first tree");
    life.stored(&set);
    let put = |(path, record): (Path, Vec<u8>)| Ask::put(path, record, None);
    let people = [
        put(makers::group_record(group(INNER), &[group(OUTER)])),
        put(makers::group_record(group(OUTER), &[])),
        put(makers::active(person(CAROL), &[group(INNER)])),
        put(makers::active(person(DAVE), &[])),
        put(common::other_node()),
    ];
    life.make(&REGISTRY, &Asks::new(people));
    let life = Shared(Rc::new(RefCell::new(life)));
    let pins = Pins {
        realm: authz::records::realm(),
        domain: DOMAIN,
        root_certificate: ROOT_CER,
        seen: Seen::default(),
    };
    let number = Some(EnterpriseNumber::example());
    let roots = Roots::new(life.clone(), number, &pins, seed).unwrap();
    let mut service = Service::new(Real {
        life,
        replica: Replica::new(roots, BOUNDS, seed),
        lines: Vec::new(),
        second: Vec::new(),
    });
    assert!(service.outside_mut().reach(2));
    let new = load::fixtures();
    let new: Vec<_> = (0..).zip(&new).map(|(n, text)| (n, 1, &**text)).collect();
    fragments(&mut service, &new).unwrap();
    service
}

/// Writes fragments of made-up interfaces: which, their minor and text.
fn fragments(service: &mut Service<Real>, new: &[(u64, u16, &str)]) -> Checked<u64> {
    use aspis_interfaces::aspis::policy::v1::types::Fragment;
    let tree = service.outside_mut().read();
    let new = new.iter().map(|(n, minor, text)| {
        let was = tree.get(&Key::schema(&interface(*n), 1).path()).unwrap();
        Fragment {
            interface: interface(*n).octets(),
            major: 1,
            minor: *minor,
            text: idl_rt::view::Str::Owned(text.to_string()),
            was: match was {
                Held::Record(octets) => Some(common::hash_type(&hash::record(octets))),
                _ => None,
            },
            unknown_: Default::default(),
        }
    });
    let new = idl_rt::view::Seq::Owned(new.collect());
    service.put_fragments(&new).map(|done| done.epoch)
}

/// The hash of what is at a path, as the replica has it.
fn hash_of(service: &mut Service<Real>, path: &Path) -> Hash {
    match service.outside_mut().read().get(path).unwrap() {
        Held::Record(octets) => hash::record(octets),
        other => panic!("{other:?}"),
    }
}

fn policy(service: &mut Service<Real>, name: &str, text: &str) -> Checked<u64> {
    let was = match service.outside_mut().read().get(&Key::policy(name).path()) {
        Ok(Held::Record(octets)) => Some(hash::record(octets)),
        _ => None,
    };
    let new = common::new_policy(name, text, was);
    service.put_policy(&new).map(|done| done.epoch)
}

/// **Every kind of change is one that the authorization service takes,** and
/// the replica has it afterward.
#[test]
fn each_kind_of_change_is_stored_signed_and_read() {
    use aspis_interfaces::aspis::policy::v1::types::Change as Asked;
    let mut s = founded(1);
    let started = s.outside().life.0.borrow().epoch;

    // Templates, one of which narrows the other.
    let mut templates = Vec::new();
    for (name, when) in [("wide", ""), ("narrow", " when { resource has owner }")] {
        let above = templates.first().copied();
        let change = put_template(name, &[LOOK], &permits(&[LOOK], when), above);
        let Do::Change(Asked::PutTemplate(new)) = change else {
            panic!()
        };
        let hash = s.put_template(&new).unwrap().answer;
        let at = hash_of(&mut s, &Key::template(&hash).path());
        assert_eq!(at, hash);
        templates.push(hash);
    }

    // Three grants in a chain, with ends, by who holds the one above.
    let today = s.outside().date().unwrap().at.seconds;
    let end = Some((today + 9 * DAY, 5));
    let wide = Give {
        passes: 2,
        template: templates[0],
        expires: end,
        ..Give::to(group(OUTER))
    };
    let first = s.grant(&wide.asked()).unwrap().answer;
    let mut chain = vec![first];
    for (n, (by, to)) in [(CAROL, DAVE), (DAVE, ALICE)].into_iter().enumerate() {
        let give = Give {
            passes: 1 - n as u8,
            template: templates[1],
            expires: end,
            ..Give::to(person(to))
        };
        let Do::PassOn(_, new) = give.pass_on(None, chain.last().unwrap()) else {
            panic!()
        };
        chain.push(s.pass_on(Some(&person(by)), &new).unwrap().answer);
        // C30a holds the issuer and the epoch to the entry of the change.
        let tree = s.outside_mut().read();
        let Held::Record(octets) = tree.get(&chain[n + 1]).unwrap() else {
            panic!()
        };
        let Ok(Entry::Grant(grant)) = check(&chain[n + 1], octets) else {
            panic!()
        };
        assert_eq!(
            (grant.issuer, grant.epoch),
            (person(by).octets(), tree.epoch())
        );
    }
    assert_eq!(chain[2], At(1, 1, 1, 1).path(&object(1)));
    let page = s.passed_on(&person(DAVE), None).unwrap();
    assert!(page.rows.len() == 1 && page.rows[0].grant.iter().eq(chain[2].octets()));

    // Ended from the third on, then all, then the object starts over.
    for at in [chain[2], chain[0]] {
        let paths = [common::path_type(&at)];
        let done = s.revoke(&idl_rt::view::Seq::Slice(&paths)).unwrap();
        assert!(done.changed);
        assert!(matches!(
            s.outside_mut().read().get(&at),
            Ok(Held::Revoked { .. })
        ));
    }
    s.start_over(&object(1)).unwrap();
    let Give { object, .. } = wide;
    let again = s.grant(&wide.asked()).unwrap().answer;
    assert_eq!(again, At(2, 1, 0, 0).path(&object));
    hash_of(&mut s, &head_path(object));
    s.start_over(&object).unwrap();

    // Nothing uses the second template any more. The first is still named by
    // it, which no rule minds: a grant by the second then gives nothing.
    s.remove_template(&templates[1]).unwrap();
    assert_eq!(
        s.outside_mut()
            .read()
            .get(&Key::template(&templates[1]).path()),
        Ok(Held::Absent)
    );

    // A policy, another in its place, and none.
    let text = "permit (principal in aspis::group::\"g\", action, resource is org::example::box);";
    policy(&mut s, "p", text).unwrap();
    let longer = format!("{text}{}", " ".repeat(aspis_policy_load::TEXT - text.len()));
    policy(&mut s, "p", &longer).unwrap();
    let was = hash_of(&mut s, &Key::policy("p").path());
    let old = aspis_interfaces::aspis::policy::v1::types::OldPolicy {
        name: "p".into(),
        was: common::hash_type(&was),
        needed: false,
        unknown_: Default::default(),
    };
    s.remove_policy(&old).unwrap();

    // Two fragments, together as long as one call may bring.
    let pile = include_str!("../../policy-load/tests/data/pile.cedarschema");
    let long = |of: &str| format!("{of}//{}", "x".repeat(49_152 - of.len() - 2));
    let tub = "namespace org::example {\n  entity tub in [org::example::pile];\n}\n";
    let (pile, tub) = (long(pile), long(tub));
    fragments(&mut s, &[(100, 0, &pile), (101, 0, &tub)]).unwrap();

    let epoch = s.outside_mut().read().epoch();
    assert_eq!(epoch, started + 15, "each change was one epoch");
    assert_eq!(s.outside().lines, Vec::<String>::new());
    // The last root is signed by the key that the realm's root certified.
    let mut life = s.outside().life.0.borrow_mut();
    let newest = life.turn(|s| s.newest(&REPLICA).map(|n| n.root.unwrap().to_vec()));
    let root = SignedRoot::decode(&newest.well().unwrap()).unwrap();
    assert_eq!(root.body().epoch().get(), epoch);
}

/// The registry is the second writer: at the first try it takes the last other
/// administrator away, or somebody else.
#[test]
fn another_writer_comes_first() {
    let mut s = founded(2);
    let gone = |who| {
        let path = Key::Principal(person(who)).path();
        Asks::new([Ask::Revoke(path.octets().to_vec())])
    };
    let text = "permit (principal in aspis::group::\"g\", action, resource is org::example::box);";
    s.outside_mut().second = vec![gone(ALICE)];
    let before = s.outside().life.0.borrow().epoch;
    assert_eq!(policy(&mut s, "p", text), Ok(before + 2));
    s.outside_mut().second = vec![gone(BOB)];
    let why = policy(&mut s, "q", text).unwrap_err().why;
    let (how, add) = (Lockout::NOBODY, None);
    assert_eq!(why, Refusal::LocksOut { how, add });
    assert_eq!(s.outside_mut().read().epoch(), before + 3);

    // One that always is in the way.
    let mut s = founded(3);
    let (path, record) = makers::active(person(1_000), &[]);
    s.outside_mut().second = (0..4)
        .map(|n| match n % 2 {
            0 => Asks::new([Ask::delete(path, &record)]),
            _ => Asks::new([Ask::put(path, record.clone(), None)]),
        })
        .collect();
    let why = policy(&mut s, "p", text).unwrap_err().why;
    assert_eq!(why, Refusal::NotNow(WaitsFor::OTHERS));
    policy(&mut s, "p", text).unwrap();
}

/// **What M6's tool will do, without Cedar** (ADR 0092, rule 11): it reads the
/// tree and nothing else, deletes every static policy that doesn't ship,
/// writes the shipped ones, and adds an administrator. If the administrators'
/// group was revoked, or nobody can say which it is, there is a new one.
fn emergency(tree: &dyn Records, new_group: ObjectId, new_person: ObjectId) -> Vec<Change> {
    let mut changes = Vec::new();
    let mut texts = Vec::new();
    let under = Prefix::new(&Key::Policy([0; 31]).path(), 16).unwrap();
    let walked = tree.walk(under, None, &mut |place| {
        if let Place::Record { path, octets } = place {
            texts.push((path, octets));
        }
        std::ops::ControlFlow::Continue(())
    });
    walked.unwrap();

    let named = |name: &str| Key::policy(name).path();
    let change = named(ADMINISTRATORS_CHANGE.name);
    let group = texts.iter().find(|(path, _)| *path == change);
    let group = group.and_then(|(path, octets)| match check(path, octets) {
        Ok(Entry::Policy(policy)) => ADMINISTRATORS_CHANGE.same(&policy.text),
        _ => None,
    });
    let group = group.and_then(|same| same.administrators);
    let is_there = |group: &ObjectId| {
        let path = Key::Principal(*group).path();
        matches!(tree.get(&path), Ok(Held::Record(_)))
    };
    let group = group.filter(is_there).unwrap_or_else(|| {
        let (path, record) = makers::group_record(new_group, &[]);
        let was = None;
        changes.push(Change::Put { path, record, was });
        new_group
    });
    let (path, record) = makers::active(new_person, &[group]);
    let was = None;
    changes.push(Change::Put { path, record, was });

    let is_shipped = |path: &Path| SHIPPED.iter().any(|s| named(s.name) == *path);
    for (path, octets) in texts.iter().filter(|(path, _)| !is_shipped(path)) {
        let (path, was) = (*path, hash::record(octets));
        changes.push(Change::Delete { path, was });
    }
    for shipped in &SHIPPED {
        let (path, record) = makers::shipped(shipped, group);
        let there = texts.iter().find(|(at, _)| *at == path);
        if there.is_some_and(|(_, octets)| *octets == record) {
            continue;
        }
        let was = there.map(|(_, octets)| hash::record(octets));
        changes.push(Change::Put { path, record, was });
    }
    changes
}

/// Locks a realm past every check, then repairs it by one `replace_key`.
fn locked_and_repaired(seed: u64, more: usize, group_is_revoked: bool) {
    let mut s = founded(seed);
    // Which could do nothing by itself, and is the owner's.
    let harmless =
        "permit (principal in aspis::group::\"g\", action, resource is org::example::box);";
    let put = |name: &str, text: &str| {
        let (path, record) = makers::policy(name, text);
        Ask::put(path, record, None)
    };
    let mut bad: Vec<_> = (0..more).map(|n| put(&format!("p{n}"), harmless)).collect();
    bad.push(put("forbid", "forbid (principal, action, resource);"));
    let revoked = Key::Principal(group(ADMINS)).path().octets().to_vec();
    {
        let mut life = s.outside().life.0.borrow_mut();
        life.make(&POLICY, &Asks::new(bad));
        if group_is_revoked {
            life.make(&REGISTRY, &Asks::new([Ask::Revoke(revoked)]));
        }
    }
    let nobody_gets_in = |tree: &Tree| {
        let all = [ALICE, BOB].map(person);
        all.iter().all(|who| !may_change(tree, *who, &tokens()[0]))
    };
    assert!(nobody_gets_in(s.outside_mut().read()));
    // The service can't help: it would take a change, but nobody can send one.
    // And with the group gone it takes none.
    assert!(policy(&mut s, "p", harmless).is_err());

    let (new_group, new_person) = (group(50), person(50));
    let changes = emergency(s.outside_mut().read(), new_group, new_person);
    let set = Asks::new(changes.iter().map(ask));
    let octets: usize = set.records().len();
    assert!(set.changes.len() <= 64 && octets <= 65_536);
    // The new person, the forbid, and what more there is. With a new group
    // that is its record and the policies that name it.
    let names_them =
        |s: &&Shipped| s.text(&makers::names(new_group)) != s.text(&makers::names(group(ADMINS)));
    let naming = SHIPPED.iter().filter(names_them).count();
    assert_eq!(naming, 7);
    let new = if group_is_revoked { 1 + naming } else { 0 };
    assert_eq!(set.changes.len(), 2 + more + new);
    {
        let mut life = s.outside().life.0.borrow_mut();
        life.machine.sim().signer = real(NEXT);
        let next = life.next();
        assert_eq!(life.new_key(&set, tree(2, NEXT), crl(2)), Ok(next));
    }

    let tree = s.outside_mut().read();
    for token in tokens() {
        assert!(may_change(tree, new_person, &token), "{token:?}");
        assert_eq!(may_change(tree, person(ALICE), &token), !group_is_revoked);
    }
    let admins = if group_is_revoked {
        new_group
    } else {
        group(ADMINS)
    };
    assert_eq!(administrators::group(tree), Ok(admins));
    // And the service goes on, under the new key.
    policy(&mut s, "p", harmless).unwrap();
    s.outside_mut().read();
}

#[test]
fn the_emergency_way_repairs_a_locked_realm() {
    locked_and_repaired(4, 1, false);
}

#[test]
fn the_emergency_way_without_the_administrators_group() {
    locked_and_repaired(5, 1, true);
}

/// As many static policies as there may be, all of which have to go but for
/// the shipped ones.
#[test]
fn the_emergency_way_with_every_policy_there_may_be() {
    let more = STATICS - SHIPPED.len() - 1;
    locked_and_repaired(6, more, false);
    locked_and_repaired(7, more, true);
}
