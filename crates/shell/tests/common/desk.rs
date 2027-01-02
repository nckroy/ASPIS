// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A whole shell on the fake kernel: its two threads, dm's own pads, questions
//! and server, and behind dm a [`Town`], whose servers dm binds with the rights
//! of the person.
//!
//! **How two threads run in one.** The second thread runs, and the first gets its
//! turns while that one waits, or just before an operation of it that a test
//! picks. So whatever a test wants to happen at a point happens there.
//!
//! No loop here waits: the fake kernel answers at once, or stops the test.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    rc::Rc,
};

use aspis_call::{authorize::Bootstrap, limits::Timing, loans::Loan};
use aspis_dm::{
    errands::{Cause, Errands, Outcome, What},
    pads::{By, For, Pads},
    serve::{ANSWERS, Around, LIMITS, LONGEST_ANSWER, LONGEST_REQUEST, POINTS, PadServer, SERVED},
};
use aspis_interfaces::aspis::{
    base::v1 as base,
    bind::grants::v1::{self as grants, methods as minting},
    directory::v1 as directory,
    pad::v1 as pad,
};
use aspis_names::resolve::Variables;
use aspis_pad::{copied::Copied, taste::Action, transcript::Who, view::Size};
use aspis_rt::slots::{CSlot, Slots};
use aspis_session::{
    Binder, Buffer, Caller, Kernel as _, Long, LongParts, NotBound, Parts, Server, Session, Shelf,
    Space, Stop, Turn as Served, Until, Want,
    ids::Prefix,
    testing::{Fault, Node, Op, Thread},
};
use aspis_shell::{
    between::{Bells, Between},
    hands::{self, Hands},
    limits::{COMMAND_ANSWER, PAD_ANSWER, REQUEST, SHORT},
    pad::{Pad, bind},
    watch::{self, End, Next, Watch},
    work::Worker,
};
use aspis_startup_block::SelfRecord;
use aspis_words::help::Key;
use idl_rt::{
    cap::Rights,
    channel::{CapOps, Deadline},
    error::{ErrorKind, LocalError, RpcError},
    view::{Seq, Str},
};

use super::{
    place::{NOW, u},
    town::{NAMES, NO_NAMES, SERVICE, STAND_IN, Town},
};

/// 1,000 counts a second.
pub const T: Timing = Timing::at(1_000);
pub const SIZE: Size = Size {
    columns: 100,
    rows: 40,
};
const PAGE: usize = 4_096;
// With its header, an answer with such a line is still a message.
const _: () = assert!(SHORT + 128 < aspis_call::MAX_INLINE);
/// The slot of the shell's grant, and those of its own objects.
const GRANT: u64 = 1;
const BELLS: [u64; 2] = [2, 3];
const BUFFERS: [u64; 3] = [10, 11, 12];

const fn pages(octets: usize) -> usize {
    octets / PAGE + 1
}

pub type Runtime = Server<'static, Thread, Bootstrap, 17, 18, 84, 0, 136, 0>;

/// The tables are some 100 KiB, which are made on the stack: here once, and not
/// in the frame of a test that has much on it already.
#[inline(never)]
fn boxed(parts: Parts<'static, '_, Thread>, caller: &Caller<'static, Thread>) -> Box<Runtime> {
    Box::new(Runtime::start(parts, caller, Bootstrap).unwrap())
}

pub type Pads1 = PadServer<'static, CSlot, u8, Program>;

/// A process with as many slots as a spawner gives with a table of 1,024.
struct Process {
    k: Thread,
    space: &'static Space,
    prefix: Prefix,
}

impl Process {
    fn new(node: &Node, prefix: Prefix) -> Process {
        let slots = Slots::from_self(&SelfRecord {
            root_cnode: 1,
            radix: 10,
            guard_size: 54,
            first_free: 128,
            ..SelfRecord::default()
        });
        Process {
            k: node.process(),
            space: Box::leak(Box::new(Space::new(&mut slots.unwrap()))),
            prefix,
        }
    }

    fn caller(&self) -> Caller<'static, Thread> {
        Caller {
            kernel: self.k.clone(),
            space: self.space,
            prefix: self.prefix,
            timing: T,
        }
    }

    fn buffer(&self, index: u64, octets: usize) -> Buffer<'static, Thread> {
        let at = self.k.slot(index);
        self.k.memory(at, pages(octets));
        let window = self.k.map(at, 0, pages(octets) as u64, true).unwrap();
        Buffer::new(&self.k, self.space, at, window).unwrap()
    }

    fn long(&self, answer: usize, out: Option<u64>) -> Long<'static, Thread> {
        Long {
            copier: self.k.copier(pages(answer) as u64 + 1),
            // The shell's own, as in its program.
            answer: is_shells(true, || Vec::leak(vec![0; answer])),
            out: out.map(|index| self.buffer(index, REQUEST)),
        }
    }
}

/// What dm has of the kernel.
pub struct Program {
    k: Thread,
    space: &'static Space,
    points: [CSlot; POINTS],
    /// Somebody has something to ask for.
    rang: Rc<Cell<bool>>,
}

impl Around<CSlot> for Program {
    fn now(&self) -> u64 {
        self.k.node().now() * 1_000_000
    }

    fn copy(&self, place: usize) -> Result<CSlot, LocalError> {
        let to = self.space.alloc().unwrap();
        let from = self.points[place];
        self.k.copy(from, to, Rights::READ).map(|()| to)
    }

    fn second(&self, copy: &CSlot) -> Result<CSlot, LocalError> {
        let to = self.space.alloc().unwrap();
        self.k.copy(*copy, to, Rights(15)).map(|()| to)
    }

    fn ring(&self, place: usize) {
        self.rang.set(true);
        assert!(self.k.advance(self.points[place]));
    }

    fn renew(&self, place: usize) {
        assert!(self.k.revoke(self.points[place]));
    }
}

/// A run of the shell.
struct Run {
    process: Process,
    second: Thread,
    watch: RefCell<Watch<'static, Thread>>,
    bells: Bells,
    between: &'static Between,
    /// When its first thread has its next turn.
    due: Cell<u64>,
    end: Cell<Option<End>>,
    /// The count at that.
    ended: Cell<u64>,
    second_space: &'static Space,
    /// How many capabilities it held before its first line.
    held: usize,
    /// The second thread has nothing to do.
    idle: Cell<bool>,
    /// Something will say so ([`rests`]).
    armed: Cell<bool>,
    /// It is at a line.
    in_line: Cell<bool>,
}

/// What a test can change while everything runs.
pub struct Shared {
    pub node: Node,
    pub pads: RefCell<Pads1>,
    rang: Rc<Cell<bool>>,
    dm: Process,
    /// The person's process of the town, whose grants dm binds with.
    person: (Thread, Caller<'static, Thread>),
    /// Each of dm's sessions, and the person's that it is a copy of.
    of: RefCell<BTreeMap<u64, Session<'static, Thread>>>,
    run: RefCell<Option<Rc<Run>>>,
    /// The person has no right to any directory.
    pub may_no_names: Cell<bool>,
    /// A manager that gives no answer: that of the names, or the node's.
    pub silent: [Cell<bool>; 2],
    /// dm's sessions of the names.
    of_names: RefCell<BTreeSet<u64>>,
    /// What dm says to each question instead of asking.
    pub says: Cell<Option<Cause>>,
    /// How long a manager takes for a bind.
    pub takes: Cell<u64>,
    /// Every session that dm gave.
    pub given: RefCell<Vec<([u8; 32], Vec<String>)>>,
}

pub struct Desk {
    pub town: Town,
    pub shared: Rc<Shared>,
    worker: Option<Worker<'static, Thread>>,
    /// Of the shell's grant, with whoever mints them.
    root: Process,
    grant: CSlot,
    minter: grants::Client<Session<'static, Thread>>,
    pub pad: u32,
    /// How many lines of the transcript were looked at.
    seen: u64,
    /// The ends of the runs so far, each with its count.
    pub ends: Vec<(End, u64)>,
}

thread_local! {
    /// Whether the shell's own code runs, and not dm's or a server's: what it
    /// allocates then is the shell's. A test outside this crate looks at that
    /// (`crates/rt/tests/shell_secrets.rs`).
    pub static IN_SHELL: Cell<bool> = const { Cell::new(false) };
}

/// Does something as the shell, or as somebody else.
fn is_shells<R>(yes: bool, does: impl FnOnce() -> R) -> R {
    struct Before(bool);
    impl Drop for Before {
        fn drop(&mut self) {
            IN_SHELL.set(self.0);
        }
    }
    let _before = Before(IN_SHELL.replace(yes));
    does()
}

/// What a test wants to happen.
type Happens = Box<dyn FnOnce(&Rc<Shared>)>;

/// Nobody may ever cancel there.
static NOBODY: Between = Between::new();

/// What a dead thread unwinds with.
struct Dead;

const KEYS: &[Key<'static>] = &[Key {
    name: "F1",
    alone: "tdm",
    shifted: "cp",
}];

impl Shared {
    /// Something on dm's side, and what follows from it.
    pub fn dm<R>(self: &Rc<Self>, f: impl FnOnce(&mut Pads1) -> R) -> R {
        is_shells(false, || {
            let done = {
                let mut pads = self.pads.borrow_mut();
                let done = f(&mut pads);
                pads.ring();
                done
            };
            self.follows();
            done
        })
    }

    /// Whoever has something to do now gets it soon.
    fn follows(self: &Rc<Self>) {
        if self.rang.take() {
            self.soon();
        }
        let now = self.node.now();
        let next = self.pads.borrow_mut().errands.next_job(now * 1_000_000);
        if let Some(job) = next {
            self.works(job);
        }
    }

    fn run(&self) -> Option<Rc<Run>> {
        self.run.borrow().clone()
    }

    /// The same for a line that dm may have no room for.
    pub fn tries(self: &Rc<Self>, pad: u32, line: &str) {
        self.dm(|p| {
            if p.pads.with(pad, |p| p.type_text(line)).unwrap().is_ok() {
                let _ = p.pads.act(pad, Action::Enter, &mut Copied::new());
            }
        });
    }

    /// A person types something into the input line.
    pub fn types(self: &Rc<Self>, pad: u32, text: &str) {
        self.dm(|p| {
            p.pads.with(pad, |p| p.type_text(text)).unwrap().unwrap();
        });
    }

    /// A person types a line.
    pub fn enter(self: &Rc<Self>, pad: u32, line: &str) {
        self.types(pad, line);
        self.acts(pad, Action::Enter);
    }

    /// A person presses a key.
    pub fn acts(self: &Rc<Self>, pad: u32, action: Action) {
        self.dm(|p| {
            let done = p.pads.act(pad, action, &mut Copied::new());
            done.unwrap().unwrap();
        });
    }

    /// Types this once the next question stands in the pad, and not at once.
    pub fn answers(self: &Rc<Self>, pad: u32, answer: &str) {
        let (of, answer) = (self.clone(), answer.to_owned());
        fn looks(of: Rc<Shared>, pad: u32, answer: String) {
            let at = of.node.now() + 20;
            let next = of.clone();
            of.node.at(at, move || {
                let asks = next.is_asked();
                match asks {
                    true => next.enter(pad, &answer),
                    false => looks(next, pad, answer),
                }
            });
        }
        looks(of, pad, answer);
    }

    /// The words of the input line, and where its cursor is.
    pub fn input(&self, pad: u32) -> (String, usize) {
        let pads = self.pads.borrow();
        let edit = pads.pads.get(pad).unwrap().text().input().unwrap().edit();
        (edit.text().to_owned(), edit.cursor())
    }

    /// Whether the shell waits for an answer.
    fn is_asked(&self) -> bool {
        self.run().is_some_and(|run| run.watch.borrow().is_asked())
    }

    /// The first thread gets a turn as soon as time passes.
    fn soon(self: &Rc<Self>) {
        self.turn_at(self.node.now() + 1);
    }

    fn turn_at(self: &Rc<Self>, at: u64) {
        let Some(run) = self.run() else {
            return;
        };
        if at < run.due.get() {
            run.due.set(at);
            let of = self.clone();
            self.node.at(at, move || {
                if run.due.get() != at {
                    return;
                }
                if of.pads.try_borrow_mut().is_err() {
                    // Time passes while dm answers, since that answer is to come
                    // too late. dm takes no other call then.
                    run.due.set(u64::MAX);
                    return of.turn_at(at + 10);
                }
                of.turn(&run);
            });
        }
    }

    /// The first thread's turn.
    fn turn(self: &Rc<Self>, run: &Rc<Run>) {
        if run.end.get().is_some() {
            return;
        }
        run.due.set(u64::MAX);
        let next = is_shells(true, || run.watch.borrow_mut().turn(|| run.second.cancel()));
        self.follows();
        match next {
            Next::Wait(Some(at)) => self.turn_at(at.max(self.node.now() + 1)),
            Next::Wait(None) => {}
            Next::End(end) => {
                run.end.set(Some(end));
                if end != End::Closed {
                    is_shells(true, || run.watch.borrow_mut().leave());
                    self.follows();
                    // Before the root server has done anything.
                    let said = self.dm(|p| p.pads.programs());
                    assert!(said.iter().all(Option::is_none), "dm knows of the end");
                }
                self.dies(run);
            }
        }
    }

    /// The process is over at this moment: it has nothing any more, and its
    /// second thread comes no further than to its next step.
    fn dies(&self, run: &Run) {
        run.ended.set(self.node.now());
        for slot in run.process.k.full() {
            run.process.k.delete(CSlot {
                address: slot,
                ..run.process.k.slot(GRANT)
            });
        }
        run.second.cancel();
        run.second
            .before(|_| true, || resume_unwind(Box::new(Dead)));
    }

    /// Kills the shell now.
    pub fn kill(self: &Rc<Self>) {
        let run = self.run().expect("a shell");
        if run.end.get().is_none() {
            run.end.set(Some(End::Closed));
            self.dies(&run);
        }
    }

    /// Another run of the shell has begun, before the root server has ended this
    /// one's sessions: dm knows this one no more.
    pub fn is_replaced(self: &Rc<Self>) {
        self.dm(|p| {
            let program = p.pads.programs()[0].expect("the shell's place");
            let session = u64::MAX;
            p.pads.open(0, By { program, session }, true).unwrap();
        });
    }

    /// The first thread gets its turn at this moment, in the middle of whatever
    /// the second one is at.
    pub fn turns_now(self: &Rc<Self>) {
        let run = self.run().expect("a shell");
        self.turn(&run);
    }

    /// dm's second thread has something to do. It takes a moment.
    fn works(self: &Rc<Self>, job: aspis_dm::errands::Job<CSlot, u8>) {
        let now = self.node.now();
        let deadline = job.deadline / 1_000_000;
        let is_silent = self.is_silent(&job.what) && self.says.get().is_none();
        let at = match job.what {
            _ if is_silent => deadline,
            What::Bind(_) => now + self.takes.get(),
            _ => now + 1,
        };
        let of = self.clone();
        self.node.at(at, move || {
            let outcome = of.does(&job.what, is_silent, Until::At(deadline));
            let now = of.node.now() * 1_000_000;
            of.dm(|p| p.errands.done(now, job.number, outcome));
        });
    }

    /// Whether this goes to a manager that gives no answer.
    fn is_silent(&self, what: &What<CSlot, u8>) -> bool {
        let [names, node] = self.silent.each_ref().map(Cell::get);
        match what {
            What::Bind(w) if [directory::ID, base::ID].contains(&w.interface) => names,
            What::Bind(_) => node,
            What::Copy(c) | What::Close(c) | What::Look(c) => {
                match self.of_names.borrow().contains(&c.address) {
                    true => names,
                    // Of a copy that nobody took it isn't known.
                    false if !self.of.borrow().contains_key(&c.address) => names || node,
                    false => node,
                }
            }
            What::Own(_) => false,
        }
    }

    fn does(&self, what: &What<CSlot, u8>, is_silent: bool, until: Until) -> Outcome<CSlot> {
        match what {
            What::Bind(_) if self.says.get().is_some() => {
                Outcome::Refused(self.says.get().unwrap())
            }
            What::Bind(_) | What::Copy(_) if is_silent => Outcome::Refused(Cause::NoAnswer),
            What::Look(_) if is_silent => Outcome::Done,
            What::Close(session) if is_silent => {
                self.dm.space.discard(&self.dm.k, *session);
                std::mem::forget(self.of.borrow_mut().remove(&session.address));
                Outcome::Done
            }
            What::Bind(wanted) => {
                let named: Vec<String> = wanted
                    .groups
                    .iter()
                    .flat_map(|g| g.iter().map(String::from))
                    .collect();
                self.given
                    .borrow_mut()
                    .push((wanted.interface, named.clone()));
                let groups: Vec<Str<'_>> = named.iter().map(|g| Str::Borrowed(g)).collect();
                let all = [
                    &directory::META,
                    &base::META,
                    &aspis_interfaces::aspis::node::v1::META,
                    &aspis_interfaces::aspis::people::v1::META,
                ];
                let mut all = all.into_iter();
                let interface = all.find(|m| m.id == wanted.interface).unwrap();
                let grant = match interface.name {
                    directory::NAME if self.may_no_names.get() => NO_NAMES,
                    directory::NAME => NAMES,
                    base::NAME => SERVICE,
                    _ => STAND_IN,
                };
                let want = Want {
                    object: wanted.object,
                    interface,
                    minimum_minor: wanted.minimum_minor,
                    groups: wanted.groups.as_ref().map(|_| &groups[..]),
                    label: "dm",
                };
                let (k, caller) = &self.person;
                let mut binder = Binder::new(caller, k.slot(grant));
                let mut session: Session<'static, Thread> = match binder.bind(&want, until) {
                    Ok(session) => session,
                    Err(why) => return Outcome::Refused(cause(&why)),
                };
                let mine = self.dm.space.alloc().unwrap();
                self.dm.k.eventcount(mine);
                let copy = self.copy(&mut session);
                self.of.borrow_mut().insert(mine.address, session);
                let mut of_names = self.of_names.borrow_mut();
                match [NAMES, NO_NAMES, SERVICE].contains(&grant) {
                    true => of_names.insert(mine.address),
                    false => of_names.remove(&mine.address),
                };
                Outcome::Bound {
                    session: mine,
                    minor: 0,
                    copy: copy.ok_or(Cause::Failed),
                }
            }
            What::Copy(session) => {
                let mut of = self.of.borrow_mut();
                let copy = self.copy(of.get_mut(&session.address).unwrap());
                copy.map_or(Outcome::Ended, Outcome::Copied)
            }
            What::Look(copy) => {
                let mut session = Session::<Thread>::borrowed(&self.dm.caller(), *copy, 0);
                match session.stream_next(u32::MAX, 0, 1, until.deadline()) {
                    Err(e) if matches!(e.error, RpcError::SessionEnded(_)) => Outcome::Ended,
                    _ => Outcome::Done,
                }
            }
            What::Close(session) => {
                // A copy that nobody took, or a session that dm kept.
                if self.of.borrow_mut().remove(&session.address).is_none() {
                    drop(Session::<Thread>::new(&self.dm.caller(), *session, 0));
                } else {
                    self.dm.space.discard(&self.dm.k, *session);
                }
                Outcome::Done
            }
            What::Own(_) => Outcome::Done,
        }
    }

    /// Another copy of a session, in dm's process.
    fn copy(&self, session: &mut Session<'static, Thread>) -> Option<CSlot> {
        let cap = *session.cap();
        let until = Deadline::At(self.node.now() + 1_000);
        let copy = session.dup(&cap, until).ok()?;
        let (k, caller) = &self.person;
        let to = self.dm.space.alloc().unwrap();
        self.node.give((k, copy), (&self.dm.k, to), Rights(15), 0);
        caller.space.discard(k, copy);
        Some(to)
    }
}

/// As dm tells a program why there is no session.
fn cause(why: &NotBound<'_>) -> Cause {
    let NotBound::Call(e) = why else {
        return Cause::NotServed;
    };
    match &e.kind {
        ErrorKind::Rpc(RpcError::BindRefused(_) | RpcError::TokenRejected(_)) => Cause::Denied,
        ErrorKind::Rpc(RpcError::NoSuchObject(_)) => Cause::NoSuchObject,
        ErrorKind::Rpc(RpcError::NoSuchInterface(_) | RpcError::MethodNotGranted(_)) => {
            Cause::NotServed
        }
        ErrorKind::Rpc(RpcError::DeadlinePassed(_) | RpcError::Unreachable(_)) => Cause::NoAnswer,
        _ => Cause::Failed,
    }
}

impl Desk {
    /// A node with a person who has logged in, a pad and a shell in it.
    pub fn new() -> Desk {
        let mut desk = Desk::without_pad();
        desk.pad = desk.shared.dm(|p| p.pads.create(For::Shell, SIZE).unwrap());
        desk.run();
        desk.shown();
        desk
    }

    /// A person logs in, and gets a pad.
    pub fn logs_in(&mut self) {
        self.pad = self.shared.dm(|p| {
            p.errands.log_in();
            p.pads.create(For::Shell, SIZE).unwrap()
        });
        self.seen = 0;
        self.run();
        self.transcript();
    }

    /// The next calls of dm's method `N` by a thread of the shell's go wrong so,
    /// one after the other: the second thread's, or the first's.
    pub fn at_dm<const N: u16>(&self, is_second: bool, faults: &[Fault]) {
        fn arm<const N: u16>(between: &'static Between, k: Thread, mut faults: Vec<Fault>) {
            let next = k.clone();
            k.before(
                |op| matches!(op, Op::Call(sent) if sent.method() == N),
                move || {
                    // While somebody may cancel, it is a call of a command's.
                    let fault = (!between.is_open()).then(|| faults.remove(0));
                    if !faults.is_empty() {
                        arm::<N>(between, next, faults);
                    }
                    fault
                },
            );
        }
        let run = self.shared.run().expect("a shell");
        let k = if is_second {
            &run.second
        } else {
            // It calls nobody but dm, whatever the second one is at.
            &run.process.k
        };
        let between = if is_second { run.between } else { &NOBODY };
        arm::<N>(between, k.clone(), faults.to_vec());
    }

    /// The same before there is a pad.
    pub fn without_pad() -> Desk {
        let town = Town::new();
        let node = town.node.clone();
        let dm = Process::new(&node, || Some(*b"dm000000"));
        let k = &dm.k;
        let [endpoint, reply] = [1, 2].map(|i| k.slot(i));
        k.endpoint(endpoint);
        k.reply_object(reply);
        let points = std::array::from_fn(|i| {
            let at = k.slot(10 + i as u64);
            k.eventcount(at);
            at
        });
        let buffers: Vec<_> = (0..u64::from(ANSWERS.total))
            .map(|i| dm.buffer(40 + i, LONGEST_ANSWER as usize))
            .collect();
        let parts = Parts {
            endpoint,
            reply,
            limits: LIMITS,
            epoch: 0,
            served: &SERVED,
            long: Some(LongParts {
                copier: k.copier(pages(LONGEST_REQUEST as usize) as u64 + 1),
                room: Vec::leak(vec![0; LONGEST_REQUEST as usize]),
                loans: Vec::leak(vec![Loan::Lost; buffers.len()]),
                buffers: Vec::leak(buffers),
                shares: ANSWERS,
            }),
        };
        let mut runtime = boxed(parts, &dm.caller());
        let root = Process::new(&node, || Some(*b"root0000"));
        let mut minter = {
            let (core, port) = runtime.split();
            let made = core.issue_minter(port).unwrap();
            let to = root.space.alloc().unwrap();
            node.give((k, made.cap), (&root.k, to), Rights(15), 0);
            dm.space.discard(k, made.cap);
            grants::Client {
                channel: Session::new(&root.caller(), to, grants::MINOR),
            }
        };
        let errands = Box::leak(Box::new(Errands::new().unwrap()));
        errands.log_in();
        let rang = Rc::new(Cell::new(false));
        let program = Program {
            k: k.clone(),
            space: dm.space,
            points,
            rang: rang.clone(),
        };
        let pads = PadServer::new(Box::leak(Box::new(Pads::new())), errands, program);
        let shared = Rc::new(Shared {
            node: node.clone(),
            pads: RefCell::new(pads),
            rang,
            person: (town.person.k.clone(), town.person.caller()),
            dm,
            of: RefCell::default(),
            run: RefCell::default(),
            may_no_names: Cell::new(false),
            silent: Default::default(),
            of_names: RefCell::default(),
            says: Cell::new(None),
            takes: Cell::new(3),
            given: RefCell::default(),
        });
        // As the program's loop.
        let of = shared.clone();
        let mut buf = vec![0; pages(LONGEST_ANSWER as usize) * PAGE];
        node.serve(&shared.dm.k, endpoint, move || {
            is_shells(false, || {
                loop {
                    {
                        let mut p = of.pads.borrow_mut();
                        match runtime.turn(&mut *p, &mut buf) {
                            Served::Message => {}
                            // The fake's way to say that nothing waits.
                            Served::Stop(Stop::Canceled) => break,
                            other => panic!("{other:?}"),
                        }
                        let (core, port) = runtime.split();
                        p.settles(core, port);
                        p.after(core);
                        if p.takes_log_out().is_some() {
                            p.log_out();
                        }
                    }
                    of.follows();
                }
            })
        });
        let grant = shells_grant(&mut minter);
        let mut desk = Desk {
            town,
            shared,
            worker: None,
            root,
            grant,
            minter,
            pad: 0,
            seen: 0,
            ends: Vec::new(),
        };
        desk.start();
        desk
    }

    /// The root server starts the shell, whose last run it has buried.
    pub fn start(&mut self) {
        let node = &self.shared.node;
        let process = Process::new(node, || Some(*b"shell000"));
        let k = &process.k;
        let slot = k.slot(GRANT);
        node.give((&self.root.k, self.grant), (k, slot), Rights(15), 0);
        let [first, second] = BELLS.map(|i| {
            k.eventcount(k.slot(i));
            k.slot(i)
        });
        let bells = Bells { first, second };
        let caller = process.caller();
        let cap = bind(&caller, slot, Until::At(node.now() + 1_000)).unwrap();
        let mut pad = Pad::new(&caller, cap, process.long(PAD_ANSWER, Some(BUFFERS[0])));
        pad.open().unwrap();
        let points = pad.points().unwrap();
        let another = pad.another().unwrap();
        let between: &'static Between = Box::leak(Box::default());
        let ((work, said), (says, works)) = between.split().unwrap();
        let second_space: &'static Space = {
            let mut slots = process.space.with(|s| s.split_off(64)).unwrap();
            Box::leak(Box::new(Space::new(&mut slots)))
        };
        let second = k.another();
        let its = Caller {
            kernel: second.clone(),
            space: second_space,
            ..process.caller()
        };
        let shelf: &'static Shelf<'static, Thread> = Box::leak(Box::new(Shelf::new(
            process.long(COMMAND_ANSWER, Some(BUFFERS[2])),
        )));
        let hands = Hands::new(hands::Parts {
            pad: Pad::new(&its, another, process.long(PAD_ANSWER, Some(BUFFERS[1]))),
            caller: its,
            between,
            said: says,
            work: works,
            bells,
            points,
            shelf,
            variables: Variables {
                node: Some(b"first"),
                ..Variables::default()
            },
        });
        self.worker = Some(Worker::new(hands, "0.1.0-test", KEYS));
        let watch = Watch::new(watch::Parts {
            caller,
            pad,
            between,
            work,
            said,
            bells,
            another,
        });
        let run = Rc::new(Run {
            held: process.k.full().len(),
            process,
            second,
            watch: RefCell::new(watch),
            bells,
            between,
            due: Cell::new(u64::MAX),
            end: Cell::new(None),
            ended: Cell::new(0),
            second_space,
            idle: Cell::new(false),
            armed: Cell::new(false),
            in_line: Cell::new(false),
        });
        *self.shared.run.borrow_mut() = Some(run.clone());
        self.hear(&run);
        self.shared.soon();
    }

    /// The first thread hears the bell that the second one rings.
    fn hear(&self, run: &Rc<Run>) {
        fn arm(of: Rc<Shared>, run: Rc<Run>) {
            let second = run.second.clone();
            second.before(
                |op| matches!(op, Op::Advance(_)),
                move || {
                    of.soon();
                    arm(of, run);
                    None
                },
            );
        }
        arm(self.shared.clone(), run.clone());
    }

    pub fn is_running(&self) -> bool {
        self.worker.is_some()
    }

    /// Lets everything happen until nobody has anything to do. If the shell ends,
    /// this buries it, and nobody starts another.
    pub fn run(&mut self) {
        let mut turns = 0;
        while let Some(run) = self.shared.run() {
            turns += 1;
            assert!(turns < 10_000, "the shell never rests");
            if run.end.get().is_some() {
                self.bury(&run);
                return;
            }
            run.in_line.set(false);
            rests(&run);
            let mut worker = self.worker.take().unwrap();
            let went = catch_unwind(AssertUnwindSafe(|| {
                is_shells(true, || {
                    worker.turn(|line| {
                        run.in_line.set(true);
                        line == LOOPS && loops(&self.shared.node)
                    });
                });
                worker
            }));
            match went {
                Ok(worker) => self.worker = Some(worker),
                Err(why) if why.is::<Dead>() => continue,
                Err(why) => resume_unwind(why),
            }
            if run.idle.take() && run.end.get().is_none() {
                let due = run.due.get();
                if due == u64::MAX {
                    return;
                }
                let now = self.shared.node.now();
                self.shared.node.pass(due.saturating_sub(now).max(1));
            }
        }
    }

    /// The process is over, and the root server ends its sessions with dm.
    fn bury(&mut self, run: &Run) {
        self.ends
            .extend(run.end.get().map(|end| (end, run.ended.get())));
        // It has nothing any more, so each step of its last ones is its end.
        let worker = self.worker.take();
        let went = catch_unwind(AssertUnwindSafe(|| drop(worker)));
        assert!(
            went.map_or_else(|why| why.is::<Dead>(), |()| true),
            "the shell's end"
        );
        *self.shared.run.borrow_mut() = None;
        let req = minting::end_sessions::Request {
            number: 1,
            unknown_: u(),
        };
        self.minter.end_sessions(&NOW, req).unwrap();
    }

    /// A person types a line, which doesn't run yet.
    pub fn enter(&self, line: &str) {
        self.shared.enter(self.pad, line);
    }

    /// A line, and all that comes of it.
    pub fn line(&mut self, line: &str) -> Vec<String> {
        self.enter(line);
        self.run();
        self.shown()
    }

    /// The same, for a line that asks.
    pub fn answered(&mut self, line: &str, answers: &[&str]) -> Vec<String> {
        for answer in answers {
            self.shared.answers(self.pad, answer);
        }
        self.line(line)
    }

    /// How many lines the transcript had when it was looked at.
    pub fn seen(&self) -> u64 {
        self.seen
    }

    /// The new lines of the transcript, with who wrote them.
    pub fn transcript(&mut self) -> Vec<(Who, String)> {
        let pads = self.shared.pads.borrow();
        let Some(pad) = pads.pads.get(self.pad) else {
            return Vec::new();
        };
        let all = pad.text().transcript();
        let from = std::mem::replace(&mut self.seen, all.end()).max(all.gone());
        (from..all.end())
            .map(|n| all.line(n).unwrap())
            .map(|line| (line.who(), line.text().to_owned()))
            .collect()
    }

    /// Those of the shell's.
    pub fn shown(&mut self) -> Vec<String> {
        let all = self.transcript().into_iter();
        let its = all.filter(|(who, _)| *who == Who::Program);
        its.map(|(_, text)| text).collect()
    }

    /// Before the second thread's call of a manager after `n` more this happens,
    /// and the call goes wrong so.
    pub fn at_call(&self, n: usize, what: impl FnOnce(&Rc<Shared>) -> Option<Fault> + 'static) {
        type What = Box<dyn FnOnce(&Rc<Shared>) -> Option<Fault>>;
        fn arm(of: Rc<Shared>, k: Thread, n: usize, what: What) {
            let next = k.clone();
            k.before(
                |op| matches!(op, Op::Call(_)),
                move || {
                    // A call to dm is made while nobody may cancel.
                    if !next_is_open(&of) {
                        arm(of, next, n, what);
                        return None;
                    }
                    if n > 0 {
                        arm(of, next, n - 1, what);
                        return None;
                    }
                    what(&of)
                },
            );
        }
        let run = self.shared.run().expect("a shell");
        arm(self.shared.clone(), run.second.clone(), n, Box::new(what));
    }

    /// Just before the second thread's operation after `n` more, this happens.
    pub fn at_step(&self, n: usize, what: impl FnOnce(&Rc<Shared>) + 'static) {
        fn arm(of: Rc<Shared>, k: Thread, n: usize, what: Happens) {
            let next = k.clone();
            k.before(
                |_| true,
                move || {
                    match n {
                        0 => what(&of),
                        _ => arm(of, next, n - 1, what),
                    }
                    None
                },
            );
        }
        let run = self.shared.run().expect("a shell");
        arm(self.shared.clone(), run.second.clone(), n, Box::new(what));
    }

    /// How many capabilities the process holds beyond those that it began with.
    pub fn holds(&self) -> usize {
        let run = self.shared.run().expect("a shell");
        run.process.k.full().len() - run.held
    }

    /// The fake kernel forgets what the threads sent, as a real one does.
    pub fn forgets(&self) {
        let run = self.shared.run().expect("a shell");
        run.second.forget_messages();
    }

    /// The free slots of its second thread.
    pub fn free(&self) -> u64 {
        let run = self.shared.run().expect("a shell");
        run.second_space.available()
    }
}

/// Whether a cancel could come now.
fn next_is_open(of: &Shared) -> bool {
    of.run().expect("a shell").between.is_open()
}

/// A line that only this test has: it takes the core for good, and asks nobody.
pub const LOOPS: &str = "loop";

/// The fake kernel can't take a core away. So the time passes in which a real
/// one would give the first thread its turns, and that one ends the process.
fn loops(node: &Node) -> bool {
    node.pass(60_000);
    true
}

/// The fake kernel can't wait for good. So once the second thread has nothing to
/// do, its wait ends.
fn rests(run: &Rc<Run>) {
    if run.armed.replace(true) {
        return;
    }
    let of = run.clone();
    run.second.before(
        |op| matches!(op, Op::Wait { deadline: None, .. }),
        move || {
            of.armed.set(false);
            if of.in_line.get() {
                // It waits for an answer of a person's.
                return None;
            }
            of.idle.set(true);
            Some(Fault::CancelBefore)
        },
    );
}

/// The shell's grant with dm, which outlives its runs.
fn shells_grant(minter: &mut grants::Client<Session<'static, Thread>>) -> CSlot {
    let req = minting::mint::Request {
        number: 1,
        object: None,
        role: None,
        label: "shell".into(),
        remote: false,
        unknown_: u(),
    };
    let mut got = minter.mint(&NOW, req).unwrap();
    let cap = got.caps.take(got.reply.grant).unwrap();
    let groups = ["program", "shell"].map(Str::Borrowed);
    let req = minting::allow::Request {
        number: 1,
        allows: grants::types::Allowed {
            interface: pad::ID,
            major: pad::MAJOR,
            groups: Some(Seq::Slice(&groups)),
            unknown_: u(),
        },
        unknown_: u(),
    };
    minter.allow(&NOW, req).unwrap();
    cap
}
