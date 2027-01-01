// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! **Who may do what with a node** (`aspis.node/1`, C39a): the node manager
//! with its real check, the real policy decision point, and the first tree
//! that the ceremony writes, on the model of the kernel. People show real
//! tokens. The servers behind the node manager are those of its own tests,
//! which also have all that isn't about who somebody is.

mod common;
#[allow(dead_code)] // Its own tests use all of it.
#[path = "../../../crates/node-manager/tests/common/mod.rs"]
mod others;
mod site;

use std::{cell::RefCell, rc::Rc};

use aspis_enforce::{Config, Enforcer, Node as TheNode, client};
use aspis_interfaces::aspis::node::v1::{self as node, methods as m, types as t};
use aspis_node_manager::{Own, serve::BOUNDS};
use aspis_object_id::ObjectId;
use aspis_session::{
    Buffer, Caller, Kernel as _, Long, Session, Space, TokenBinder, Until, Want,
    shown::{BODY_LEN, Bound, NotShown},
    testing::Thread,
};
use aspis_test_tree::{
    founded::{self, ADMINISTRATOR, BEGUN, DISMISSED, GUEST, PEOPLED, SHELL},
    papers::{DOMAIN, Keys},
    tokens::{Program, Signer},
};
use aspis_token::Now;
use common::*;
use idl_rt::{
    error::{CallError, ErrorKind},
    view::Str,
};
use others::{ASK, World, this_node, u};
use site::{Copied, Site, T, ready};

const S: u64 = 1_000;
/// How long a person's token holds, in seconds: as long as one may.
const LIFE: u64 = 600;
const PAGES: usize = BODY_LEN.div_ceil(4_096);
/// The grant with the node manager's role ([`site::GRANTS`]).
const GRANT: usize = 7;

fn date(count: u64) -> u64 {
    others::START as u64 + count / S
}

/// The tree of this epoch.
fn tree(epoch: u64) -> Flat {
    let epochs = founded::epochs(&Keys::committed().unwrap()).unwrap();
    let mut tree = Flat::default();
    for record in &epochs[epoch as usize - 1].records {
        tree.put((*record.0, record.1.clone()));
    }
    tree
}

/// The node, whose date goes on with its count.
struct Dated {
    k: Thread,
    drawn: u8,
}

impl TheNode for Dated {
    fn now(&self) -> u64 {
        self.k.now()
    }

    fn date(&mut self) -> Option<Now> {
        Now::new(date(self.k.now()), 1)
    }

    fn random(&mut self) -> Option<[u8; 16]> {
        self.drawn += 1;
        Some([self.drawn; 16])
    }
}

type Client = node::Client<Session<'static, Thread>>;

/// The node, with a program that people use.
struct Place {
    site: Site,
    copied: Rc<RefCell<Copied>>,
    world: World,
    shell: Caller<'static, Thread>,
    slots: u64,
}

impl Place {
    fn new(epoch: u64) -> Self {
        let (site, copied) = ready(tree(epoch), epoch);
        let manager = site.large_manager(GRANT);
        let to_pdp = client::Client::new(manager.caller(), manager.grant(), manager.long());
        let caller = manager.caller();
        let k = caller.kernel.clone();
        let guard = |own: &Own| {
            let config = Config {
                timing: T,
                node: this_node(),
                trusted: Vec::new(),
                bounds: BOUNDS,
            };
            let own = Own {
                node: own.node,
                who: own.who.clone(),
            };
            Enforcer::new(config, Dated { k, drawn: 0 }, to_pdp, own).unwrap()
        };
        let mut world = World::on(site.node.clone(), caller, 40, guard);
        let k = site.node.process();
        let space = Box::leak(Box::new(Space::new(&mut k.many_slots())));
        let shell = Caller {
            kernel: k,
            space,
            prefix: || Some(*b"theshell"),
            timing: T,
        };
        world.grants_all(&shell.kernel, 1);
        Self {
            site,
            copied,
            world,
            shell,
            slots: 10,
        }
    }

    /// New tokens for this person, or for the program alone.
    fn tokens(&mut self, person: Option<ObjectId>) -> Program {
        self.slots += 1;
        let signer = Signer::committed(DOMAIN).unwrap();
        let mut signer = signer.with_scopes(&founded::SCOPES);
        signer.count_from(self.slots << 32);
        let now = date(self.shell.kernel.now());
        Program::new(signer, SHELL, person, now, LIFE).unwrap()
    }

    fn once(
        &mut self,
        person: Option<ObjectId>,
        groups: &[&'static str],
    ) -> Result<Client, NotShown> {
        let mut by = self.tokens(person);
        let k = &self.shell.kernel;
        let at = k.slot(self.slots);
        k.memory(at, PAGES);
        let window = k.map(at, 0, PAGES as u64, true).unwrap();
        let long = Long {
            copier: k.copier(PAGES as u64 + 1),
            answer: &mut [],
            out: Some(Buffer::new(k, self.shell.space, at, window).unwrap()),
        };
        let mut binder = TokenBinder::new(&self.shell, k.slot(1), long);
        let groups: Vec<Str<'_>> = groups.iter().map(|g| (*g).into()).collect();
        let want = Want {
            object: Some(this_node().octets()),
            groups: Some(&groups),
            ..Want::all(&node::META, "the shell")
        };
        let until = Until::At(k.now() + 20 * S);
        let Bound { session, .. } = binder.bind(&want, &mut by, until)?;
        Ok(node::Client { channel: session })
    }

    /// Binds the node for this person, coming again as long as it is told to.
    fn binds(
        &mut self,
        person: Option<ObjectId>,
        groups: &[&'static str],
    ) -> Result<Client, &'static str> {
        for _ in 0..20 {
            match self.once(person, groups) {
                Ok(client) => return Ok(client),
                Err(NotShown::Call {
                    retry_after: Some(ns),
                    ..
                }) => self.site.node.pass(ns.div_ceil(1_000_000)),
                Err(NotShown::Call { error, .. }) => return Err(error),
                Err(other) => panic!("{other:?}"),
            }
        }
        panic!("it is never the time");
    }

    /// The decision point has this epoch's tree, and the node manager has heard
    /// of it.
    fn comes(&mut self, epoch: u64) {
        self.copied.borrow_mut().coming = Some((tree(epoch), epoch));
        self.site.settle();
        for _ in 0..100 {
            let now = self.site.node.now();
            match (self.world.tend)() {
                Some(due) if due < now + 2 * S => {
                    self.site.node.pass(due.saturating_sub(now).max(1))
                }
                _ => return,
            }
        }
        panic!("the node manager's check never has nothing to do");
    }
}

/// How a call ended: with an answer, or with the name of its error.
fn end<R, E: std::fmt::Debug>(r: Result<R, CallError<'_, E>>) -> Result<(), String> {
    r.map(drop).map_err(|e| match &e.kind {
        ErrorKind::Rpc(rpc) => rpc.name().unwrap_or("?").to_string(),
        other => format!("{other:?}"),
    })
}

type Calls = fn(&mut Client) -> Result<(), String>;

/// Every group, and what each of its methods says.
const METHODS: [(&str, Calls); 9] = [
    ("time", |c| {
        end(c.time(&ASK, m::time::Request { unknown_: u() }))
    }),
    ("set_time", |c| {
        end(c.clock(&ASK, m::clock::Request { unknown_: u() }))
    }),
    ("set_time", |c| {
        let time = t::Date {
            seconds: others::START,
            nanos: 0,
        };
        let request = m::set_time::Request {
            time,
            at: 1,
            go_back: false,
            unknown_: u(),
        };
        end(c.set_time(&ASK, request))
    }),
    ("network", |c| {
        end(c.network(&ASK, m::network::Request { unknown_: u() }))
    }),
    ("servers", |c| {
        let request = m::servers::Request {
            from: 0,
            unknown_: u(),
        };
        end(c.servers(&ASK, request))
    }),
    ("logs", |c| {
        let request = m::logs::Request {
            last: 5,
            writer: None,
            level: None,
            since: None,
            from: None,
            unknown_: u(),
        };
        end(c.logs(&ASK, request))
    }),
    ("shutdown", |c| {
        let request = m::shutdown::Request {
            kind: t::Kind::Off,
            unknown_: u(),
        };
        end(c.shutdown(&ASK, request))
    }),
    ("fonts", |c| {
        let request = m::fonts::Request {
            from: 0,
            unknown_: u(),
        };
        end(c.fonts(&ASK, request))
    }),
    ("set_fonts", |c| {
        let request = m::load_font::Request {
            file: "a.ttf".into(),
            unknown_: u(),
        };
        end(c.load_font(&ASK, request))
    }),
];

const LOOKS: [&str; 4] = ["time", "network", "servers", "fonts"];

/// **Each method answers whoever may use its group, and nobody else.**
#[test]
fn every_group_for_everybody() {
    let groups: Vec<_> = METHODS.iter().map(|(group, _)| *group).collect();
    for group in node::META.groups {
        assert!(groups.contains(group), "{group}");
    }
    for (group, call) in METHODS {
        let mut place = Place::new(PEOPLED);
        let mut session = place.binds(Some(ADMINISTRATOR), &[group]).unwrap();
        assert_eq!(call(&mut session), Ok(()), "{group}");
        // The other methods aren't in what this session was given.
        for (other, call) in METHODS.iter().filter(|(other, _)| *other != group) {
            let refused = Err("method_not_granted".to_string());
            assert_eq!(call(&mut session), refused, "{group}: {other}");
        }
        place.world.came();
        place.world.told();

        let guest = place.binds(Some(GUEST), &[group]);
        if LOOKS.contains(&group) {
            assert_eq!(call(&mut guest.unwrap()), Ok(()), "{group}");
        } else {
            assert_eq!(guest.err(), Some("bind_refused"), "{group}");
        }
        for (who, person) in [("nobody", None), ("a stranger", Some(common::person(77)))] {
            assert_eq!(
                place.binds(person, &[group]).err(),
                Some("no_such_object"),
                "{who}"
            );
        }
        if !LOOKS.contains(&group) {
            assert!(place.world.came().is_empty() && place.world.told().is_empty());
        }
    }
}

/// Whoever may only read the time sets no clock, however they ask, and the time
/// service hears nothing of it.
#[test]
fn a_reader_of_the_time_sets_no_clock() {
    let mut place = Place::new(PEOPLED);
    let [_, clock, set_time, ..] = METHODS.map(|(_, call)| call);
    let mut guest = place.binds(Some(GUEST), &["time"]).unwrap();
    for call in [clock, set_time] {
        assert_eq!(call(&mut guest), Err("method_not_granted".into()));
    }
    for groups in [&["set_time"][..], &["time", "set_time"], node::META.groups] {
        let refused = place.binds(Some(GUEST), groups).err();
        assert_eq!(refused, Some("bind_refused"), "{groups:?}");
    }
    assert!(place.world.came().is_empty() && place.world.told().is_empty());
}

/// The log says who did it, by their token.
#[test]
fn the_log_says_which_person_it_was() {
    let mut place = Place::new(PEOPLED);
    let [_, _, set_time, _, _, _, shutdown, ..] = METHODS.map(|(_, call)| call);
    let mut session = place.binds(Some(ADMINISTRATOR), node::META.groups).unwrap();
    // Somebody else uses the node manager in between.
    let mut guest = place.binds(Some(GUEST), &["time"]).unwrap();
    for call in [set_time, shutdown] {
        assert_eq!(METHODS[0].1(&mut guest), Ok(()));
        assert_eq!(call(&mut session), Ok(()));
        let told = place.world.told();
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!(told[0].who, Some(ADMINISTRATOR));
    }
}

/// An administrator who is none any more shuts no node down with the session
/// that they have, and gets no new one.
#[test]
fn a_right_that_is_gone() {
    let mut place = Place::new(PEOPLED);
    let [time, .., shutdown, _, _] = METHODS.map(|(_, call)| call);
    let mut session = place.binds(Some(ADMINISTRATOR), node::META.groups).unwrap();
    assert_eq!(time(&mut session), Ok(()));
    place.comes(DISMISSED);
    place.world.came();
    assert_eq!(shutdown(&mut session), Err("session_ended".into()));
    let refused = place.binds(Some(ADMINISTRATOR), &["shutdown"]).err();
    assert_eq!(refused, Some("bind_refused"));
    assert!(place.world.came().is_empty() && place.world.told().is_empty());
    let mut session = place.binds(Some(ADMINISTRATOR), &LOOKS).unwrap();
    assert_eq!(time(&mut session), Ok(()));
}

/// **One person can't keep all others out.** Everybody comes through the same
/// program, with one grant, whose sessions are bounded together. A guest who
/// asks for the time again and again and closes nothing ends their own oldest
/// sessions, and an administrator still shuts the node down.
#[test]
fn a_person_who_leaves_sessions_open() {
    let mut place = Place::new(PEOPLED);
    let [time, .., shutdown, _, _] = METHODS.map(|(_, call)| call);
    let mut all = Vec::new();
    for _ in 0..40 {
        all.push(place.binds(Some(GUEST), &["time"]).unwrap());
        // The program does what is due between any two requests.
        (place.world.tend)();
    }
    let mut session = place.binds(Some(ADMINISTRATOR), &["shutdown"]).unwrap();
    assert_eq!(shutdown(&mut session), Ok(()));
    let of_guest: Vec<_> = all.iter_mut().map(time).collect();
    let (old, new) = of_guest.split_at(40 - BOUNDS.sessions_of_one);
    assert!(new.iter().all(|r| *r == Ok(())), "{of_guest:?}");
    let ended = Err("session_ended".to_string());
    assert!(old.iter().all(|r| *r == ended), "{of_guest:?}");
}

/// The tree as the ceremony leaves it has a key for tokens, and doesn't know the
/// program that these name. So nobody gets in with them.
#[test]
fn before_there_is_a_provider() {
    let mut place = Place::new(BEGUN);
    for group in node::META.groups {
        let refused = place.binds(Some(ADMINISTRATOR), &[group]).err();
        assert_eq!(refused, Some("bind_refused"), "{group}");
    }
}
