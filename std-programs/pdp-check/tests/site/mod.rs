// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server's process on `aspis-session`'s fake kernel, with a model of what
//! its program brings: a tree that comes with a step, a date, and a clock that
//! moves only when a test says what something costs. A count is a millisecond.
//!
//! Its clients are processes of their own. Each has a grant with a role, which
//! was minted as the root server mints them.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    num::NonZeroU64,
    rc::Rc,
};

use aspis_call::{
    grants::Groups,
    header::{Answer, Message},
    limits::{Bound, Limits, Table, Timing},
    loans::Loan,
    server::Issue,
    session::Object,
};
use aspis_interfaces::aspis::{
    bind::grants::v1::{self as grants, methods as minting},
    lifecycle::v1::{self as lifecycle, methods as living},
    pdp::v1::{self as pdp, methods as asking},
};
use aspis_pdp::{
    Pdp, Piece,
    life::{KEY, Life, Machine},
    serve::{ByRole, Ended, LIFECYCLE, Newest, Node as Program, SERVED, Task, Trees},
};
use aspis_policy::{
    grants::Moment,
    roles::{Managed, Role, Roles},
};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Buffer, Caller, Kernel, Long, LongParts, NotBound, Parts, Server, Session, Space,
    Until, Want,
    testing::{Node, Op, Thread},
};
use aspis_tree::Hash;
use aspis_tree_replica::{Next, Stale, Time};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, Channel},
    envelope,
    error::{CallError, ErrorKind, RpcError},
    view::{Str, Unknown},
};

use crate::common::{Broken, NOW, ROLE, shared::realm::Flat};

pub const T: Timing = Timing::at(1_000);
/// The longest body of the interface, and a header.
const LONG: usize = 65_544 + 128;
const PAGES: usize = 17;

/// Roles of the tests' own. None ships.
pub static ROLES: &[Role<'static>] = &[
    ROLE,
    Role {
        number: 10,
        types: ROLE.types,
        may_search: false,
    },
    Role {
        number: 11,
        types: &[Managed {
            name: "org.example.other",
            id: None,
        }],
        may_search: true,
    },
];
/// What the clients' grants have, in this order.
pub const GRANTS: [Option<u32>; 7] = [
    Some(9),
    Some(10),
    Some(11),
    Some(77),
    None,
    Some(10),
    Some(10),
];

const LIMITS: Limits = Limits {
    slots: 100,
    runtime_slots: 16,
    grants: GRANTS.len() as u8,
    // The minter, and the root server's session.
    issued: 2,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 28,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 24,
        floor: 2,
        max: 8,
    },
    badges_per_session: 5,
    cells_per_badge: 6,
    marks_per_badge: 5,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};
const SHARES: Table = Table {
    total: 20,
    floor: 2,
    max: 2,
};

type Pdps<R> = Pdp<'static, Thread, Model, R, Count>;
type Serving = Server<'static, Thread, ByRole<'static>, 7, 10, 70, 1, 28, 24>;

/// How often the machine was restored.
#[derive(Clone)]
pub struct Count(pub Rc<Cell<Option<u64>>>);

impl Machine for Count {
    fn restores(&mut self) -> Option<u64> {
        self.0.get()
    }

    fn draw(&mut self, key: &mut [u8; KEY]) -> bool {
        key.fill(7);
        true
    }
}

/// Something that happens when a piece or a task begins.
type Event = (usize, Box<dyn FnOnce()>);

/// What the node does and what that costs, in milliseconds.
pub struct Says {
    /// The date, for each time that it is asked for.
    pub date: Option<Moment>,
    pub costs: BTreeMap<Piece, u64>,
    pub tasks: BTreeMap<Task, u64>,
    pub begun: Vec<Piece>,
    pub works: Vec<Task>,
    /// Happens in the piece with this number, or in the task.
    pub in_piece: Option<Event>,
    pub in_task: Option<Event>,
}

/// The date and the costs, as the server sees them.
pub struct Model {
    node: Node,
    says: Rc<RefCell<Says>>,
}

fn due(event: &mut Option<Event>, number: usize) -> Option<Box<dyn FnOnce()>> {
    event
        .take_if(|(n, _)| *n == number)
        .map(|(_, happens)| happens)
}

impl Program for Model {
    fn date(&mut self) -> Option<Moment> {
        self.says.borrow().date
    }

    fn begins(&self, piece: Piece) {
        let mut says = self.says.borrow_mut();
        assert!(says.begun.len() < 1_000_000, "it never ends");
        let number = says.begun.len();
        says.begun.push(piece);
        let cost = says.costs.get(&piece).copied().unwrap_or(0);
        let event = due(&mut says.in_piece, number);
        drop(says);
        self.node.pass(cost);
        event.into_iter().for_each(|happens| happens());
    }

    fn works(&self, task: Task) {
        let mut says = self.says.borrow_mut();
        let number = says.works.len();
        says.works.push(task);
        let cost = says.tasks.get(&task).copied().unwrap_or(0);
        let event = due(&mut says.in_task, number);
        drop(says);
        self.node.pass(cost);
        event.into_iter().for_each(|happens| happens());
    }
}

/// The node's copy of a tree, which the test moves.
pub struct Copied {
    /// The tree that the next step brings, and its epoch.
    pub coming: Option<(Flat, u64)>,
    /// Nothing may be decided, for so many milliseconds more.
    pub stale: Option<u32>,
    /// The memory of the tree isn't what it was.
    pub is_broken: bool,
    /// When it wants to step again, if nothing comes.
    pub at: Time,
    pub hurried: bool,
    pub steps: usize,
    pub changes: usize,
}

pub struct Tree {
    now: Option<(Flat, u64, Hash)>,
    roots: u8,
    pub copied: Rc<RefCell<Copied>>,
}

impl Trees for Tree {
    fn newest(&self, _: Time) -> Result<Newest<'_>, Stale> {
        let copied = self.copied.borrow();
        let retry_after_ms = copied.stale.unwrap_or(1_000);
        let here = self.now.as_ref().filter(|_| copied.stale.is_none());
        let (tree, epoch, root) = here.ok_or(Stale { retry_after_ms })?;
        Ok(Newest {
            records: if copied.is_broken { &Broken } else { tree },
            epoch: NonZeroU64::new(*epoch).unwrap(),
            root: *root,
        })
    }

    fn changed(&mut self) {
        let mut copied = self.copied.borrow_mut();
        copied.changes += 1;
        copied.hurried = true;
    }

    fn next(&self, _: Time) -> Next {
        let copied = self.copied.borrow();
        if copied.hurried || copied.coming.is_some() {
            Next::Now
        } else {
            Next::At(copied.at)
        }
    }

    fn step(&mut self, now: Time) {
        let mut copied = self.copied.borrow_mut();
        copied.steps += 1;
        copied.hurried = false;
        copied.at = copied.at.max(now.after(30_000_000_000));
        if let Some((tree, epoch)) = copied.coming.take() {
            self.roots += 1;
            // Each has a root of its own, also if it has the same epoch.
            self.now = Some((tree, epoch, Hash::from_octets([self.roots; 32])));
        }
    }
}

/// A process's thread and its slots, which last as long as the test.
struct Process {
    k: Thread,
    space: &'static Space,
}

impl Process {
    fn new(node: &Node) -> Self {
        let k = node.process();
        let space = Box::leak(Box::new(Space::new(&mut k.slots())));
        Self { k, space }
    }

    fn caller(&self, prefix: aspis_session::ids::Prefix) -> Caller<'static, Thread> {
        Caller {
            kernel: self.k.clone(),
            space: self.space,
            prefix,
            timing: T,
        }
    }

    fn buffer(&self, slot: u64) -> Buffer<'static, Thread> {
        let at = self.k.slot(slot);
        self.k.memory(at, PAGES);
        let window = self.k.map(at, 0, PAGES as u64, true).unwrap();
        Buffer::new(&self.k, self.space, at, window).unwrap()
    }
}

/// The server, and what the test knows of it.
pub struct Site<R: Trees + 'static = Tree> {
    pub node: Node,
    pub pdp: Rc<RefCell<Pdps<R>>>,
    pub says: Rc<RefCell<Says>>,
    pub restores: Rc<Cell<Option<u64>>>,
    pub ended: Rc<Cell<Option<Ended>>>,
    /// How long each round took, from the arrival of its message.
    pub rounds: Rc<RefCell<Vec<u64>>>,
    turn: Turn,
    /// The process with the grants.
    root: Process,
    k: Thread,
}

/// A round of the server's loop.
type Turn = Rc<RefCell<dyn FnMut()>>;

const CHANGED: u64 = 3;
/// Where the root server has the session that was offered to it.
const OFFERED: u64 = 100;

/// A site with this tree, and all that the test can change of it.
pub fn site(tree: Flat, epoch: u64) -> (Site, Rc<RefCell<Copied>>) {
    let copied = Rc::new(RefCell::new(Copied {
        coming: Some((tree, epoch)),
        stale: None,
        is_broken: false,
        at: Time(0),
        hurried: false,
        steps: 0,
        changes: 0,
    }));
    let tree = Tree {
        now: None,
        roots: 0,
        copied: copied.clone(),
    };
    (Site::new(|_| tree), copied)
}

/// The same, once everything is read.
pub fn ready(tree: Flat, epoch: u64) -> (Site, Rc<RefCell<Copied>>) {
    let (site, copied) = site(tree, epoch);
    site.settle();
    (site, copied)
}

impl<R: Trees + 'static> Site<R> {
    pub fn new(trees: impl FnOnce(&Node) -> R) -> Self {
        let node = Node::new();
        let (root, own) = (Process::new(&node), Process::new(&node));
        let k = own.k.clone();
        let (endpoint, reply) = (k.slot(1), k.slot(2));
        k.endpoint(endpoint);
        k.reply_object(reply);
        k.eventcount(k.slot(CHANGED));
        node.bind(&k, endpoint, k.slot(CHANGED));

        let buffers: Vec<_> = (0..u64::from(SHARES.total))
            .map(|n| own.buffer(10 + n))
            .collect();
        let long = LongParts {
            copier: k.copier(PAGES as u64 + 1),
            room: Vec::leak(vec![0; LONG]),
            loans: Vec::leak(vec![Loan::Lost; buffers.len()]),
            buffers: Vec::leak(buffers),
            shares: SHARES,
        };
        let parts = Parts {
            endpoint,
            reply,
            limits: LIMITS,
            epoch: 1,
            served: &SERVED,
            long: Some(long),
        };
        let roles = Roles::new(ROLES).unwrap();
        let caller = own.caller(|| Some(*b"server01"));
        let mut server = Serving::start(parts, &caller, ByRole(roles)).unwrap();
        let (minter, offered) = {
            let (core, port) = server.split();
            let minter = core.issue_minter(port).unwrap().cap;
            let payer = core.open_account().unwrap();
            let issue = Issue {
                served: LIFECYCLE,
                groups: Groups::All,
                object: Object::Unnamed,
                label: "root server",
            };
            (minter, core.issue(payer, issue, port).unwrap().cap)
        };

        let says = Rc::new(RefCell::new(Says {
            date: Some(NOW),
            costs: BTreeMap::new(),
            tasks: BTreeMap::new(),
            begun: Vec::new(),
            works: Vec::new(),
            in_piece: None,
            in_task: None,
        }));
        let restores = Rc::new(Cell::new(Some(3)));
        let life = Life::begin(Count(restores.clone()), &mut [0; KEY]).unwrap();
        let model = Model {
            node: node.clone(),
            says: says.clone(),
        };
        let trees = trees(&node);
        let pdp = Rc::new(RefCell::new(Pdp::new(
            k.clone(),
            T,
            model,
            trees,
            life,
            roles,
        )));
        let ended: Rc<Cell<Option<Ended>>> = Rc::default();
        let rounds: Rc<RefCell<Vec<u64>>> = Rc::default();
        let turn = {
            let (node, pdp) = (node.clone(), pdp.clone());
            let (ended, rounds) = (ended.clone(), rounds.clone());
            let mut buf = vec![0; LONG];
            move || {
                let began = node.now();
                let end = pdp.borrow_mut().round(&mut server, &mut buf);
                rounds.borrow_mut().push(node.now() - began);
                if ended.get().is_none() {
                    ended.set(end);
                }
            }
        };
        let turn: Turn = Rc::new(RefCell::new(turn));
        let of_node = turn.clone();
        node.serve(&k, endpoint, move || of_node.borrow_mut()());
        let site = Self {
            node,
            pdp,
            says,
            restores,
            ended,
            rounds,
            turn,
            root,
            k,
        };
        let to = (&site.root.k, site.root.k.slot(OFFERED));
        site.node.give((&site.k, offered), to, Rights(15), 0);
        site.mint(minter);
        site.anew();
        site
    }

    /// The root server mints a grant for each role, and keeps them.
    fn mint(&self, minter: CSlot) {
        let root = &self.root;
        let at = root.space.alloc().unwrap();
        self.node
            .give((&self.k, minter), (&root.k, at), Rights(15), 0);
        let caller = root.caller(|| Some(*b"root0001"));
        let mut to = grants::Client {
            channel: Session::<_>::new(&caller, at, grants::MINOR),
        };
        let never = CallOptions::new(Until::Never.deadline());
        for (n, role) in GRANTS.into_iter().enumerate() {
            let number = n as u32 + 1;
            let mint = minting::mint::Request {
                number,
                object: None,
                role,
                label: "manager".into(),
                remote: false,
                unknown_: Unknown::default(),
            };
            let mut got = to.mint(&never, mint).unwrap();
            let grant = got.caps.take(got.reply.grant).unwrap();
            let allow = minting::allow::Request {
                number,
                allows: grants::types::Allowed {
                    interface: pdp::ID,
                    major: pdp::MAJOR,
                    groups: None,
                    unknown_: Unknown::default(),
                },
                unknown_: Unknown::default(),
            };
            to.allow(&never, allow).unwrap();
            // One that the root server allows by mistake.
            let too_much = minting::allow::Request {
                number,
                allows: grants::types::Allowed {
                    interface: lifecycle::ID,
                    major: lifecycle::MAJOR,
                    groups: None,
                    unknown_: Unknown::default(),
                },
                unknown_: Unknown::default(),
            };
            to.allow(&never, too_much).unwrap();
            root.k.move_to(grant, root.k.slot(1 + n as u64)).unwrap();
            root.space.free(grant);
        }
    }

    /// The tree's service tells of a new root.
    pub fn advance(&self) {
        assert!(self.k.advance(self.k.slot(CHANGED)));
    }

    /// Whoever runs the server cancels its wait at this count.
    pub fn cancel_at(&self, count: u64) {
        let k = self.k.clone();
        self.node.at(count, move || k.cancel());
    }

    /// The root server's session, as the server offered it.
    fn offered(&self) -> Session<'static, Thread> {
        let caller = self.root.caller(|| Some(*b"root0002"));
        let on = self.root.k.slot(OFFERED);
        let mut session = Session::borrowed(&caller, on, lifecycle::MINOR);
        session.set_auto_retries(0);
        session
    }

    /// The root server asks whether it still takes calls.
    pub fn alive(&self) -> Result<(), Heard> {
        ask_alive(self.offered())
    }

    /// It has it finish.
    pub fn stop(&self) -> Result<(), Heard> {
        ask_stop(self.offered())
    }

    /// A question to the policy decision point, on the root server's session.
    pub fn misled(&self, how: Ask, text: &str) -> Result<String, Heard> {
        let mut pdp = pdp::Client {
            channel: self.offered(),
        };
        ask(&mut pdp, how, text, Until::Never)
    }

    /// One round with no message: the wait for one ends when something else is
    /// due.
    pub fn round(&self) {
        self.turn.borrow_mut()();
    }

    /// Rounds without a message until nothing is due for a while.
    pub fn settle(&self) {
        for _ in 0..200 {
            let before = self.node.now();
            self.round();
            if self.node.now() > before + 1_000 || self.ended.get().is_some() {
                return;
            }
        }
        panic!("it never comes to rest");
    }

    /// The process of a manager, with the grant at this place of [`GRANTS`].
    pub fn manager(&self, grant: usize) -> Manager {
        let process = Process::new(&self.node);
        let from = (&self.root.k, self.root.k.slot(1 + grant as u64));
        let to = (&process.k, process.k.slot(1));
        self.node.give(from, to, Rights(15), 0);
        Manager { process }
    }

    /// A manager's session with every method.
    pub fn client(&self, grant: usize) -> Client {
        self.manager(grant).open(None).unwrap()
    }

    pub fn anew(&self) {
        let mut says = self.says.borrow_mut();
        says.begun.clear();
        says.works.clear();
        self.rounds.borrow_mut().clear();
    }

    pub fn works(&self) -> Vec<Task> {
        self.says.borrow().works.clone()
    }
}

/// A manager that may bind.
pub struct Manager {
    process: Process,
}

type Wide = Session<'static, Thread, LONG>;

impl Manager {
    /// Asks for a session of the root server's.
    pub fn open_lifecycle(&self) -> Result<(), String> {
        let caller = self.process.caller(|| Some(*b"manager1"));
        let mut binder = Binder::new(&caller, self.process.k.slot(1));
        let want = Want::all(&lifecycle::META, "manager");
        let bound = binder.bind(&want, Until::Never);
        bound.map(|_| ()).map_err(|e| match e {
            NotBound::Call(e) => heard(&e).name,
            other => panic!("{other:?}"),
        })
    }

    /// Binds with these groups, or says what the error is called.
    pub fn open(self, groups: Option<&[&str]>) -> Result<Client, String> {
        let caller = self.process.caller(|| Some(*b"manager1"));
        let mut binder = Binder::new(&caller, self.process.k.slot(1));
        let groups: Option<Vec<_>> = groups.map(|g| g.iter().map(|g| Str::from(*g)).collect());
        let want = Want {
            groups: groups.as_deref(),
            ..Want::all(&pdp::META, "manager")
        };
        let bound = binder.bind_with::<LONG>(&want, Until::Never);
        let mut session: Wide = bound.map_err(|e| match e {
            NotBound::Call(e) => heard(&e).name,
            other => panic!("{other:?}"),
        })?;
        let long = Long {
            copier: self.process.k.copier(PAGES as u64 + 1),
            answer: Vec::leak(vec![0; LONG]),
            out: Some(self.process.buffer(2)),
        };
        assert!(session.set_long(Some(long)).is_none());
        let on = *session.cap();
        // Each call is made once, so that a test sees every refusal.
        session.set_auto_retries(0);
        self.process.k.take_ops();
        Ok(Client {
            k: self.process.k.clone(),
            caller,
            on,
            pdp: pdp::Client { channel: session },
            posted: 0,
        })
    }
}

/// A session with the policy decision point.
pub struct Client {
    k: Thread,
    caller: Caller<'static, Thread>,
    on: CSlot,
    pdp: pdp::Client<Wide>,
    posted: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ask {
    One,
    Batch,
    Who,
    What,
}

/// What a caller hears instead of an answer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Heard {
    pub name: String,
    /// In milliseconds.
    pub after: Option<u64>,
}

pub fn heard<E: std::fmt::Debug>(e: &CallError<'_, E>) -> Heard {
    let name = match &e.kind {
        ErrorKind::Rpc(e) => named(e),
        other => format!("{other:?}"),
    };
    // `BadRequest(BadRequest { fault: Fault(2), .. })`, for its number.
    let name = match name.split_once("Fault(") {
        Some((_, rest)) => format!("bad {}", rest.split(')').next().unwrap()),
        None => name,
    };
    let after = e.raw.as_ref().and_then(|raw| raw.retry_after);
    Heard {
        name,
        after: after.map(|ns| ns.div_ceil(1_000_000)),
    }
}

fn named(e: &RpcError<'_>) -> String {
    let all = format!("{e:?}");
    all.split(['(', ' ']).next().unwrap().to_owned()
}

fn ask<C: Channel>(
    pdp: &mut pdp::Client<C>,
    how: Ask,
    text: &str,
    until: Until,
) -> Result<String, Heard> {
    let opts = CallOptions::new(until.deadline());
    let unknown_ = Unknown::default();
    let request = text.into();
    macro_rules! call {
        ($method:ident) => {{
            let request = asking::$method::Request { request, unknown_ };
            let answer = pdp.$method(&opts, request);
            answer.map(|r| r.answer.to_string()).map_err(|e| heard(&e))
        }};
    }
    match how {
        Ask::One => call!(evaluate),
        Ask::Batch => call!(evaluations),
        Ask::Who => call!(search_subject),
        Ask::What => call!(search_action),
    }
}

fn ask_alive(channel: Session<'static, Thread>) -> Result<(), Heard> {
    let never = CallOptions::new(Until::Never.deadline());
    let unknown_ = Unknown::default();
    let mut client = lifecycle::Client { channel };
    let answer = client.alive(&never, living::alive::Request { unknown_ });
    answer.map(|_| ()).map_err(|e| heard(&e))
}

fn ask_stop(channel: Session<'static, Thread>) -> Result<(), Heard> {
    let never = CallOptions::new(Until::Never.deadline());
    let unknown_ = Unknown::default();
    let mut client = lifecycle::Client { channel };
    let answer = client.stop(&never, living::stop::Request { unknown_ });
    answer.map(|_| ()).map_err(|e| heard(&e))
}

impl Client {
    pub fn ask(&mut self, how: Ask, text: &str) -> Result<String, Heard> {
        self.ask_until(how, text, Until::Never)
    }

    pub fn ask_until(&mut self, how: Ask, text: &str, until: Until) -> Result<String, Heard> {
        ask(&mut self.pdp, how, text, until)
    }

    /// The root server's questions, on a session with the policy decision
    /// point.
    pub fn misled(&mut self) -> [Result<(), Heard>; 2] {
        let mut session = Session::borrowed(&self.caller, self.on, 0);
        session.set_auto_retries(0);
        let alive = ask_alive(session);
        let mut session = Session::borrowed(&self.caller, self.on, 0);
        session.set_auto_retries(0);
        [alive, ask_stop(session)]
    }

    /// One decision of this kind of question, as text.
    pub fn one(&mut self, text: &serde_json::Value) -> Result<String, Heard> {
        self.ask(Ask::One, &text.to_string())
    }

    /// The octets of a request, to post again and again. It is sent once.
    pub fn octets(&mut self, text: &serde_json::Value) -> Vec<u8> {
        self.k.take_ops();
        let _ = self.one(text);
        let sent = self.k.take_ops().into_iter().find_map(|op| match op {
            Op::Call(sent) if sent.on == self.on.address => Some(sent.octets),
            _ => None,
        });
        sent.expect("it was sent")
    }

    /// Puts such a request into the server's queue, with an ID of its own, and
    /// waits for nothing.
    pub fn post(&mut self, octets: &[u8]) -> usize {
        self.posted += 1;
        let mut octets = octets.to_vec();
        octets[24..32].copy_from_slice(&(self.posted | 1 << 63).to_be_bytes());
        self.k.post(self.on, &octets)
    }

    /// What became of it: the answer's octets, or how long to wait. None: it is
    /// still in the queue.
    pub fn ended(&self, posted: usize) -> Option<Result<(), Option<u64>>> {
        let octets = self.k.ended(posted)?.expect("an answer");
        let Ok(Message::Response(r)) = Message::decode(&octets) else {
            panic!("no response");
        };
        Some(match r.head.answer {
            Answer::Reply { .. } => Ok(()),
            _ => {
                let raw = envelope::decode(r.body.inline()).unwrap();
                Err(raw.retry_after)
            }
        })
    }
}
