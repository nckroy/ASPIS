// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A time service on the fake kernel, small and scripted, with a client's
//! process beside it. It has a true time, which its tests compare answers
//! with. A count is a millisecond here.

use std::{
    cell::{RefCell, RefMut},
    collections::{BTreeSet, VecDeque},
    rc::Rc,
};

use aspis_call::{
    header::{Answer, Info, Message, Request, ResponseHead},
    limits::Timing,
};
use aspis_interfaces::aspis::{
    bind::v1::methods::bind,
    time::v1::{
        self as time,
        errors::{Error as TimeError, detail::NoTime},
        methods::{now, wait_points},
        types::{State, u1::Date as Wire},
    },
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Caller, Kernel, Space,
    testing::{Node, Op, Thread},
};
use aspis_time::{Date, SECOND};
use idl_rt::{
    cap::{CapArg, Positions, Rights},
    envelope,
    error::{Disposition, ErrorKey, Outcome, RpcError},
    rpc::v1::{errors::detail, types::SessionEnd},
    view::Unknown,
    wire::{DecodeCx, EncodeCx, Mode, Reader, Writer},
};

pub const HZ: u64 = 1_000;
/// A count, in nanoseconds.
pub const COUNT: u64 = SECOND / HZ;
/// A bind in the lists of what was called. Its own number is `now`'s too.
pub const BIND: u16 = 0xB1;
pub const NOW: u16 = now::NUMBER;
pub const POINTS: u16 = wait_points::NUMBER;
pub const CLOSE: u16 = 0xFF04;

/// The true time at count 0, in nanoseconds since 1970.
const START: i128 = 1_800_000_000 * SECOND as i128;
/// The slot of the client's grant.
const GRANT: u64 = 9;
/// The service's endpoint, its reply object and its eventcount.
const ENDPOINT: u64 = 1;
const REPLY: u64 = 2;
const CHANGED: u64 = 3;
/// Where requests' capabilities come, and where a reply's are made.
const RECEIVE: [u64; 3] = [4, 5, 6];
const OUT: u64 = 7;
/// Where badges are minted, one slot for each.
const BADGES: u64 = 20;

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// The true time at a count, in nanoseconds since 1970.
pub fn truth(count: u64) -> i128 {
    START + i128::from(count) * i128::from(COUNT)
}

/// What the service does, until told otherwise.
pub struct Script {
    /// How long before the clock is looked at, and after it, for each answer
    /// to `now`. Without one it takes no time.
    pub takes: VecDeque<(u64, u64)>,
    /// None: it has the time.
    pub state: Option<State>,
    pub uncertainty: u64,
    pub hops: u8,
    /// This date instead of the true one.
    pub says: Option<Wire>,
    /// Refuses each bind.
    pub no_binds: bool,
    /// Every session ends before its first call.
    pub ends_all: bool,
    /// Advances `changed` in each answer to `now`, whatever for.
    pub restless: bool,
    /// The methods that were asked for, in order.
    pub asked: Vec<u16>,
    /// The groups that each bind asked for.
    pub groups: Vec<Vec<String>>,
}

pub struct World {
    pub node: Node,
    k: Thread,
    pub client: Thread,
    pub space: Space,
    free: u64,
    pub grant: CSlot,
    script: Rc<RefCell<Script>>,
    open: Rc<RefCell<BTreeSet<u64>>>,
}

impl World {
    pub fn new() -> World {
        let node = Node::new();
        let (k, client) = (node.process(), node.process());
        k.endpoint(k.slot(ENDPOINT));
        k.reply_object(k.slot(REPLY));
        k.eventcount(k.slot(CHANGED));
        let grant = client.slot(GRANT);
        // A grant is a session's capability of the endpoint, with a badge
        // that isn't one of its sessions'.
        let from = (&k, k.slot(ENDPOINT));
        node.give(from, (&client, grant), Rights(14), 7);
        let space = Space::new(&mut client.slots());
        let w = World {
            free: space.available(),
            node,
            k,
            client,
            space,
            grant,
            script: Rc::new(RefCell::new(Script {
                takes: VecDeque::new(),
                state: None,
                uncertainty: 0,
                hops: 0,
                says: None,
                no_binds: false,
                ends_all: false,
                restless: false,
                asked: Vec::new(),
                groups: Vec::new(),
            })),
            open: Rc::default(),
        };
        w.start();
        w
    }

    pub fn start(&self) {
        let (k, script, open) = (self.k.clone(), self.script.clone(), self.open.clone());
        let mut badge = 100;
        let turn = move || turn(&k, &script, &open, &mut badge);
        self.node.serve(&self.k, self.k.slot(ENDPOINT), turn);
    }

    /// The service receives nothing from now on.
    pub fn stop(&self) {
        self.node.stop(&self.k, self.k.slot(ENDPOINT));
    }

    pub fn script(&self) -> RefMut<'_, Script> {
        self.script.borrow_mut()
    }

    /// Something that changes the service at a count, and tells of it.
    pub fn at(&self, count: u64, f: impl FnOnce(&mut Script) + 'static) {
        let (k, script) = (self.k.clone(), self.script.clone());
        self.node.at(count, move || {
            f(&mut script.borrow_mut());
            assert!(k.advance(k.slot(CHANGED)));
        });
    }

    /// Has the service start again at a count: its sessions are gone, and
    /// its eventcount with every copy of it. The grant is as good as before.
    pub fn restart_at(&self, count: u64) {
        let (k, open) = (self.k.clone(), self.open.clone());
        self.node.at(count, move || restart(&k, &open));
    }

    pub fn restart(&self) {
        restart(&self.k, &self.open);
    }

    /// Only the eventcount is made anew.
    pub fn lose_changed(&self) {
        renew(&self.k);
    }

    pub fn caller(&self) -> Caller<'_, Thread> {
        Caller {
            kernel: self.client.clone(),
            space: &self.space,
            prefix: || Some(*b"client01"),
            timing: Timing::at(HZ),
        }
    }

    /// The methods of the client's calls since the last time.
    pub fn called(&self) -> Vec<u16> {
        let ops = self.client.take_ops().into_iter();
        ops.filter_map(|op| match op {
            Op::Call(s) if s.on == self.grant.address => {
                assert_eq!(s.method(), bind::NUMBER, "a grant is only bound on");
                Some(BIND)
            }
            Op::Call(s) => Some(s.method()),
            _ => None,
        })
        .collect()
    }

    /// How many sessions are open at the service.
    pub fn open(&self) -> usize {
        self.open.borrow().len()
    }

    /// The client has its grant, and nothing else.
    pub fn check(&self) {
        assert_eq!(self.client.full(), [self.grant.address]);
        assert_eq!(self.space.available(), self.free, "a slot is lost");
        assert_eq!(self.node.lost(), 0, "a capability was dropped");
    }
}

fn renew(k: &Thread) {
    let at = k.slot(CHANGED);
    assert!(k.revoke(at) && k.delete(at));
    k.eventcount(at);
}

fn restart(k: &Thread, open: &RefCell<BTreeSet<u64>>) {
    open.borrow_mut().clear();
    renew(k);
}

/// Receives one message and answers it.
fn turn(k: &Thread, script: &RefCell<Script>, open: &RefCell<BTreeSet<u64>>, badge: &mut u64) {
    let receive = RECEIVE.map(|i| k.slot(i));
    let Ok(d) = k.recv(k.slot(ENDPOINT), k.slot(REPLY), &receive, None) else {
        return;
    };
    let message = Message::decode(d.data.as_slice()).expect("a message");
    // A cancel is a one-way message.
    if let Message::Request(r) = message {
        let mut buf = [0; 960];
        let mut w = Writer::new(&mut buf);
        let out = answer(k, script, open, badge, d.badge, &r, &mut w);
        let n = w.len();
        // The caller may have given up.
        let _ = k.reply(k.slot(REPLY), &buf[..n], &[out, None, None]);
        out.iter().for_each(|c| assert!(k.delete(*c)));
    }
    receive.iter().for_each(|c| assert!(k.delete(*c)));
}

fn answer(
    k: &Thread,
    script: &RefCell<Script>,
    open: &RefCell<BTreeSet<u64>>,
    badge: &mut u64,
    from: u64,
    r: &Request<'_>,
    w: &mut Writer<'_>,
) -> Option<CSlot> {
    let method = r.head.method;
    let asked = if from == 7 { BIND } else { method };
    script.borrow_mut().asked.push(asked);
    let mut cx = DecodeCx::new(0, Mode::Strict, 0);
    let mut body = Reader::new(r.body.inline());
    let ok = |w: &mut Writer<'_>| {
        let answer = Answer::Reply { stream: false };
        head(w, answer, method);
    };
    let out = k.slot(OUT);
    if from == 7 {
        let q = bind::Request::decode(&mut body, &mut cx).expect("a bind");
        assert_eq!((q.interface, q.major), (time::ID, 1));
        let groups = q.groups.expect("it names its groups");
        let groups = groups.iter().map(|g| (*g).to_owned()).collect();
        script.borrow_mut().groups.push(groups);
        if script.borrow().no_binds {
            let e = RpcError::BindRefused(detail::BindRefused {
                acr_values: None,
                max_age: None,
                unknown_: u(),
            });
            rpc_error(w, method, &e);
            return None;
        }
        *badge += 1;
        let kept = k.slot(BADGES + *badge - 100);
        k.mint(k.slot(ENDPOINT), kept, *badge).unwrap();
        k.copy(kept, out, Rights(14)).unwrap();
        open.borrow_mut().insert(*badge);
        ok(w);
        let rep = bind::Reply {
            session: CapArg::Move(out),
            minor: 0,
            unknown_: u(),
        };
        let mut sink = Positions::new();
        rep.encode(w, &EncodeCx::ANY, &mut sink).unwrap();
        return Some(out);
    }
    if script.borrow().ends_all && method != CLOSE {
        open.borrow_mut().remove(&from);
    }
    if !open.borrow().contains(&from) {
        let e = RpcError::SessionEnded(detail::SessionEnded {
            reason: SessionEnd::UNKNOWN,
            unknown_: u(),
        });
        rpc_error(w, method, &e);
        return None;
    }
    match method {
        CLOSE => {
            open.borrow_mut().remove(&from);
            ok(w);
            None
        }
        POINTS => {
            wait_points::Request::decode(&mut body, &mut cx).expect("a request");
            k.copy(k.slot(CHANGED), out, Rights::READ).unwrap();
            ok(w);
            let rep = wait_points::Reply {
                changed: CapArg::Move(out),
                unknown_: u(),
            };
            let mut sink = Positions::new();
            rep.encode(w, &EncodeCx::ANY, &mut sink).unwrap();
            Some(out)
        }
        NOW => {
            now::Request::decode(&mut body, &mut cx).expect("a request");
            let (before, after) = script.borrow_mut().takes.pop_front().unwrap_or((0, 0));
            k.node().pass(before);
            let s = script.borrow();
            let at = Date::from_nanos(truth(k.now())).unwrap();
            if s.restless {
                assert!(k.advance(k.slot(CHANGED)));
            }
            match s.state {
                Some(state) => no_time(w, method, state),
                None => {
                    ok(w);
                    let rep = now::Reply {
                        time: s.says.clone().unwrap_or(at.into()),
                        uncertainty: s.uncertainty,
                        hops: s.hops,
                        unknown_: u(),
                    };
                    rep.encode(w, &EncodeCx::ANY).unwrap();
                }
            }
            drop(s);
            k.node().pass(after);
            None
        }
        _ => panic!("the client has no use for method {method}"),
    }
}

fn head(w: &mut Writer<'_>, answer: Answer, method: u16) {
    let head = ResponseHead {
        answer,
        info: Info::NONE,
        method,
    };
    head.encode(w, None).unwrap();
}

fn fields(key: ErrorKey) -> envelope::Fields<'static> {
    envelope::Fields {
        outcome: Outcome::Refused,
        disposition: Disposition::NONE,
        key,
        cause: None,
        retry_after: None,
    }
}

fn rpc_error(w: &mut Writer<'_>, method: u16, e: &RpcError<'_>) {
    head(w, Answer::Error, method);
    let f = fields(e.key());
    envelope::encode(w, &f, &mut |w| e.encode_detail(w, &EncodeCx::ANY)).unwrap();
}

fn no_time(w: &mut Writer<'_>, method: u16, state: State) {
    head(w, Answer::Error, method);
    let detail = NoTime {
        state,
        unknown_: u(),
    };
    let key = ErrorKey {
        interface: time::ID,
        major: time::MAJOR,
        code: TimeError::NoTime(detail.clone()).code(),
    };
    envelope::encode(w, &fields(key), &mut |w| detail.encode(w, &EncodeCx::ANY)).unwrap();
}
