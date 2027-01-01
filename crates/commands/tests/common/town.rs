// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node for the commands to run on: the real name service on the fake kernel,
//! the [`StandIn`] for the node and its people, a person's process with a grant
//! of each, and a pad that is a list of lines.
//!
//! In `/services` there are `entropy`, an object that nobody describes, and
//! `names`, the name service itself. Nothing else is there.
//!
//! No loop here waits: the fake kernel answers at once, or stops the test.

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
};

use aspis_call::{authorize::Bootstrap, limits::Table, loans::Loan, protocol::ProtocolMethod};
use aspis_commands::{
    run::{Ended, run},
    world::{Ask, Gone, Setting, World},
};
use aspis_interfaces::aspis::{
    base::v1 as base,
    bind::grants::v1::{self as grants, methods as minting},
    collection::v1 as collection,
    directory::v1 as directory,
    node::v1::{self as node, types::State},
    people::v1 as people,
};
use aspis_names::resolve::Variables;
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Buffer, Caller, LongParts, NotBound, Parts, Server, Session, Stop, Until, Want,
    testing::{Fault, Node, Op, Thread},
};
use aspis_words::{
    check::check,
    ending::Failure,
    parse::parse,
    screen::{Kind, Line, Span, width},
    shell::SHELL,
    taste::PROSE,
    when::Moment,
};
use idl_rt::{
    cap::Rights,
    error::{Outcome, RpcError},
    meta::InterfaceMeta,
    view::{Bytes, Seq, Str},
};

use super::{
    place::{At, Dir, MOST, NOW, Place, Process, service, u},
    stand_in::{self, ACCOUNTS, BADGES, CELLS, GRANTS, LIMITS, SERVED, StandIn},
};

/// The person's grants.
pub const NAMES: u64 = 1;
pub const STAND_IN: u64 = 2;
pub const SERVICE: u64 = 3;
/// A grant of names that allows no interface of a directory.
pub const NO_NAMES: u64 = 4;

/// The octets of the longest answer of the two interfaces, `logs`' own, in whole
/// pages, with its header. A real world has a session take such an answer too
/// ([`Session::set_long`]).
pub const LONG: usize = 9 * PAGE;
const PAGE: usize = 4_096;
/// Buffers for such answers.
const ANSWERS: Table = Table {
    total: ACCOUNTS as u16,
    floor: 1,
    max: 1,
};

/// What a command did, in its order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Somebody was told that this change comes.
    Changing(u64, String),
    /// A call of this method of an interface.
    Call(&'static str, &'static str),
    Shown(String),
    Asked(String),
    /// Somebody was told that all is said of it.
    Changed(u64),
    Paused(u64),
}

type StandServer = Server<'static, Thread, Bootstrap, GRANTS, ACCOUNTS, BADGES, 0, CELLS, 0>;

pub struct Town {
    pub node: Node,
    pub names: Place,
    pub stand: Rc<RefCell<StandIn>>,
    stand_server: Process,
    stand_endpoint: CSlot,
    pub person: Process,
    /// Whoever lays out the names, and looks at them behind the person's back.
    pub maker: Dir,
    /// The count of free slots at rest: the person's, and the two servers'.
    rest: [u64; 3],
    pub hands: Hands,
    /// Nobody saw when the lines were entered.
    pub unseen: bool,
}

/// The person's side: what a line's world is made of.
pub struct Hands {
    caller: Caller<'static, Thread>,
    stand: Rc<RefCell<StandIn>>,
    pub stopped: Rc<Cell<bool>>,
    /// After so many more looks somebody stops the line.
    pub stop_at_look: Cell<Option<usize>>,
    /// How often somebody looked whether to stop.
    pub looks: Cell<usize>,
    /// After so many pauses somebody stops the line.
    pub rounds: usize,
    /// What the person types when asked.
    pub answers: VecDeque<String>,
    /// The pad is closed after so many more times that something is shown.
    pub shows_left: Option<usize>,
    /// Nobody takes the news that a change comes.
    pub deaf: bool,
    /// Somebody stops the line as the news of a change is taken.
    pub stop_at_news: bool,
    /// The person has no right to any directory.
    pub may_no_names: bool,
    pub transcript: Vec<String>,
    pub events: Vec<Event>,
    /// What was asked for, each with its interface, its groups and its object.
    pub asks: Vec<(&'static str, Vec<&'static str>, bool)>,
    /// Which interface the session in a slot speaks.
    speaks: Vec<(u64, &'static InterfaceMeta)>,
    /// What the session that the last call brings will speak.
    brings: Option<&'static InterfaceMeta>,
    numbers: u64,
}

impl Town {
    pub fn new() -> Town {
        let names = Place::new();
        let node = names.node.clone();
        // The stand-in, as the name service runs.
        let server = Process::new(&node, || Some(*b"standin0"));
        let k = &server.k;
        let [endpoint, reply] = [1, 2].map(|i| k.slot(i));
        k.endpoint(endpoint);
        k.reply_object(reply);
        let buffers: Vec<_> = (0..u64::from(ANSWERS.total))
            .map(|i| {
                let at = k.slot(40 + i);
                k.memory(at, LONG / PAGE);
                let window = k.map(at, 0, (LONG / PAGE) as u64, true).unwrap();
                Buffer::new(k, server.space, at, window).unwrap()
            })
            .collect();
        let loans = vec![Loan::Lost; buffers.len()];
        let parts = Parts {
            endpoint,
            reply,
            limits: LIMITS,
            epoch: 0,
            served: &SERVED,
            // The stand-in says nothing that long, but the interfaces may.
            long: Some(LongParts {
                copier: k.copier(1),
                room: &mut [],
                buffers: Vec::leak(buffers),
                loans: Vec::leak(loans),
                shares: ANSWERS,
            }),
        };
        let mut runtime = StandServer::start(parts, &server.caller(), Bootstrap).unwrap();
        let root = Process::new(&node, || Some(*b"root0001"));
        let mut minter = {
            let (core, port) = runtime.split();
            let made = core.issue_minter(port).unwrap();
            let to = root.space.alloc().unwrap();
            node.give((k, made.cap), (&root.k, to), Rights(15), 0);
            server.space.discard(k, made.cap);
            grants::Client {
                channel: Session::<Thread>::new(&root.caller(), to, grants::MINOR),
            }
        };
        let stand = Rc::new(RefCell::new(StandIn::new()));
        let service_of = stand.clone();
        let mut buf = vec![0; LONG];
        node.serve(k, endpoint, move || {
            let stop = runtime.run(&mut *service_of.borrow_mut(), &mut buf);
            // The fake's way to say that nothing waits.
            assert_eq!(stop, Stop::Canceled);
        });

        let person = Process::new(&node, || Some(*b"person00"));
        let slot = person.k.slot(NAMES);
        let allows = [(&directory::META, Some(MOST)), (&collection::META, None)];
        names.grant((&person, slot), None, None, &allows);
        // The name service itself, which describes itself.
        let slot = person.k.slot(SERVICE);
        let allows = [(&base::META, None)];
        names.grant((&person, slot), None, Some(service()), &allows);
        let slot = person.k.slot(NO_NAMES);
        names.grant((&person, slot), None, None, &allows);
        let req = minting::mint::Request {
            number: 1,
            object: None,
            role: None,
            label: "person".into(),
            remote: false,
            unknown_: u(),
        };
        let mut got = minter.mint(&NOW, req).unwrap();
        let cap = got.caps.take(got.reply.grant).unwrap();
        for meta in [&node::META, &people::META] {
            let req = minting::allow::Request {
                number: 1,
                allows: grants::types::Allowed {
                    interface: meta.id,
                    major: meta.major,
                    groups: None::<Seq<'_, Str<'_>>>,
                    unknown_: u(),
                },
                unknown_: u(),
            };
            minter.allow(&NOW, req).unwrap();
        }
        let slot = person.k.slot(STAND_IN);
        node.give((&root.k, cap), (&person.k, slot), Rights(15), 0);
        root.space.discard(&root.k, cap);
        // A minter that goes ends nothing, and this one has done its work.
        std::mem::forget(minter);

        let mut maker = names.client(MOST).directory(MOST);
        maker.make_directory(&"services").unwrap();
        let mut services = maker.open("services").unwrap();
        services.link(&"entropy", stand_in::person(9)).unwrap();
        services.link(&"names", service()).unwrap();
        drop(services);
        let hands = Hands {
            caller: person.caller(),
            stand: stand.clone(),
            stopped: Rc::default(),
            stop_at_look: Cell::new(None),
            looks: Cell::new(0),
            rounds: 0,
            answers: VecDeque::new(),
            shows_left: None,
            deaf: false,
            stop_at_news: false,
            may_no_names: false,
            transcript: Vec::new(),
            events: Vec::new(),
            asks: Vec::new(),
            speaks: Vec::new(),
            brings: None,
            numbers: 0,
        };
        let mut town = Town {
            node,
            names,
            stand,
            stand_server: server,
            stand_endpoint: endpoint,
            person,
            maker,
            rest: [0; 3],
            hands,
            unseen: false,
        };
        town.tidy();
        town.rest = town.free();
        town
    }

    /// Runs a line that was typed, in this working directory.
    pub fn enter_in(&mut self, directory: &str, line: &str) -> Ended {
        let parsed = parse(line).unwrap_or_else(|e| panic!("{line}: {e:?}"));
        let asked = check(&parsed, &SHELL).unwrap_or_else(|e| panic!("{line}: {e:?}"));
        self.person.k.take_ops();
        self.hands.stopped.set(false);
        self.hands.looks.set(0);
        self.hands.speaks.clear();
        let setting = Setting {
            directory: directory.as_bytes(),
            entered: (!self.unseen).then(|| self.node.now()),
            build: "0.1.0-test",
        };
        let ended = run(&mut self.hands, &asked, &setting, |_| None);
        self.hands.calls();
        self.person.k.no_faults();
        ended
    }

    pub fn enter(&mut self, line: &str) -> Ended {
        self.enter_in("/", line)
    }

    /// What the pad got since the last time.
    pub fn said(&mut self) -> Vec<String> {
        std::mem::take(&mut self.hands.transcript)
    }

    pub fn events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.hands.events)
    }

    /// Before the person's call after `n` more this happens, and the call goes
    /// wrong so. A line that makes fewer calls hears nothing of it.
    pub fn at_call(&self, n: usize, what: impl FnOnce() -> Option<Fault> + 'static) {
        fn arm(k: Thread, n: usize, what: Box<dyn FnOnce() -> Option<Fault>>) {
            let next = k.clone();
            k.before(is_call, move || {
                if n == 0 {
                    return what();
                }
                arm(next, n - 1, what);
                None
            });
        }
        arm(self.person.k.clone(), n, Box::new(what));
    }

    /// All that a command can change: every entry with its kind and where it
    /// leads, the time that somebody vouched for, whether the node was shut down,
    /// and its fonts.
    pub fn truth(&mut self) -> Vec<String> {
        let mut all = Vec::new();
        let mut open = vec![Vec::new()];
        while let Some(path) = open.pop() {
            assert!(all.len() < 1_000, "directories in a circle");
            for (key, kind) in self.entries(&path) {
                let whole = [&path[..], b"/", &key].concat();
                let shown = whole.escape_ascii();
                all.push(match self.maker.walk(&whole[1..]).unwrap() {
                    At::Link(_, target, _) => {
                        format!("{shown} {kind} {}", target.escape_ascii())
                    }
                    _ => format!("{shown} {kind}"),
                });
                if kind == 2 {
                    open.push(whole);
                }
            }
        }
        let stand = self.stand.borrow();
        all.push(format!("{:?} {:?}", stand.set, stand.shut));
        all.push(format!("{} {}", stand.fonts.loaded, stand.fonts.chosen));
        all
    }

    /// The entries of a directory.
    pub fn entries(&mut self, path: &[u8]) -> Vec<(Vec<u8>, u8)> {
        let path = path.strip_prefix(b"/").unwrap_or(path);
        let mut list = self.maker.collection(path).unwrap();
        let mut all: Vec<(Vec<u8>, u8)> = Vec::new();
        // A page has one entry at least, and a directory 512 at most.
        for _ in 0..512 {
            let after = all.last().map(|(key, _)| key.clone());
            let req = collection::methods::list::Request {
                after_key: after.as_deref().map(Bytes::Borrowed),
                limit: None,
                unknown_: u(),
            };
            let page = list.of.list(&NOW, req).unwrap();
            let rows = page.rows.iter();
            all.extend(rows.map(|row| (row.key.to_vec(), row.kind.0)));
            if !page.more {
                return all;
            }
        }
        panic!("a directory that never ends");
    }

    /// A server that never answers again.
    pub fn silence(&self, names: bool) {
        self.silencer(names)();
    }

    /// The same, for later.
    pub fn silencer(&self, names: bool) -> impl Fn() + 'static {
        let (k, endpoint) = if names {
            let k = &self.names.server.k;
            (k, k.slot(1))
        } else {
            (&self.stand_server.k, self.stand_endpoint)
        };
        let (node, k) = (self.node.clone(), k.clone());
        move || node.stop(&k, endpoint)
    }

    fn free(&self) -> [u64; 3] {
        [&self.person, &self.names.server, &self.stand_server].map(|p| p.space.available())
    }

    /// Lets the kept answers expire, and has both servers look after what is
    /// theirs.
    fn tidy(&mut self) {
        // What a server keeps goes a few at a time.
        for _ in 0..12 {
            self.node.pass(60_000);
            let caller = self.person.caller();
            for (slot, meta) in [(NAMES, &directory::META), (STAND_IN, &node::META)] {
                let grant = self.person.k.slot(slot);
                let mut binder = Binder::new(&caller, grant);
                let _ = binder.bind(&Want::all(meta, "tidy"), self.within());
            }
        }
        self.person.k.take_ops();
    }

    fn within(&self) -> Until {
        Until::At(self.node.now() + 1_000)
    }

    /// How many sessions the person's thread keeps, since their close failed.
    /// Nothing else is left, but for `lost` sessions of the servers' that
    /// the person can't know of any more: no badge with a server, and no slot with the
    /// person. Whoever kept one closes it once there is no room for another
    /// (`aspis_session::Space`).
    pub fn left(&mut self, lost: u64) -> Result<usize, String> {
        self.tidy();
        let kept = self.person.space.unclosed();
        let [person, servers @ ..]: [u64; 3] =
            std::array::from_fn(|i| self.rest[i] - self.free()[i]);
        let theirs: u64 = servers.iter().sum();
        if person == kept as u64 && theirs <= person + lost {
            return Ok(kept);
        }
        Err(format!(
            "{person} slots, {kept} kept, and with the servers {servers:?}"
        ))
    }
}

impl Drop for Town {
    fn drop(&mut self) {
        self.node.end();
    }
}

pub fn is_call(op: &Op) -> bool {
    matches!(op, Op::Call(_))
}

impl Hands {
    /// Writes down the calls since the last time.
    pub fn calls(&mut self) {
        for op in self.caller.kernel.take_ops() {
            match op {
                Op::Delete(slot) => self.speaks.retain(|(at, _)| *at != slot),
                // What is sent and no call takes back one that nobody waits for.
                Op::Call(sent) => {
                    if ProtocolMethod::from_number(sent.method()).is_some() {
                        continue;
                    }
                    let grants = [NAMES, STAND_IN, SERVICE, NO_NAMES]
                        .map(|n| self.caller.kernel.slot(n).address);
                    if grants.contains(&sent.on) {
                        continue;
                    }
                    let known = self.speaks.iter().find(|(at, _)| *at == sent.on);
                    let meta = match known {
                        Some((_, meta)) => *meta,
                        None => {
                            let meta = self.brings.expect("a session of somebody's");
                            self.speaks.push((sent.on, meta));
                            meta
                        }
                    };
                    let mut all = meta.methods.iter();
                    let method = all.find(|m| m.number == sent.method()).unwrap();
                    self.brings = match (meta.name, method.name) {
                        ("aspis.directory", "open") => Some(&directory::META),
                        ("aspis.directory", "open_collection") => Some(&collection::META),
                        _ => self.brings,
                    };
                    self.events.push(Event::Call(meta.name, method.name));
                }
                _ => {}
            }
        }
    }

    fn note(&mut self, event: Event) {
        self.calls();
        self.events.push(event);
    }
}

impl World<'static, Thread> for Hands {
    fn caller(&self) -> Caller<'static, Thread> {
        self.caller.clone()
    }

    fn variables(&self) -> Variables<'static> {
        Variables {
            node: Some(b"first"),
            ..Variables::default()
        }
    }

    fn session(
        &mut self,
        ask: &Ask<'_>,
        until: Until,
    ) -> Result<Session<'static, Thread>, Failure> {
        self.calls();
        let name = ask.interface.name;
        self.asks
            .push((name, ask.groups.to_vec(), ask.object.is_some()));
        let mut groups: Vec<Str<'_>> = Vec::new();
        groups.extend(ask.groups.iter().map(|g| Str::Borrowed(g)));
        let grant = match name {
            _ if name == directory::NAME && self.may_no_names => NO_NAMES,
            _ if name == directory::NAME => NAMES,
            _ if name == base::NAME => SERVICE,
            _ => STAND_IN,
        };
        let want = Want {
            object: ask.object,
            interface: ask.interface,
            minimum_minor: ask.minimum_minor,
            groups: Some(&groups),
            label: "person",
        };
        let caller = self.caller();
        let mut binder = Binder::new(&caller, self.caller.kernel.slot(grant));
        let bound = binder.bind(&want, until).map_err(|e| match e {
            NotBound::Call(e) => Failure::of(&e),
            NotBound::Short { .. } => Failure {
                outcome: Outcome::Refused,
                key: RpcError::NoSuchInterface(idl_rt::rpc::v1::errors::detail::NoSuchInterface {
                    unknown_: u(),
                })
                .key(),
            },
        })?;
        self.calls();
        self.speaks.push((bound.cap().address, ask.interface));
        Ok(bound)
    }

    fn date(&mut self, _: Until) -> Option<Moment> {
        let stand = self.stand.borrow();
        let is_sure = matches!(stand.state, State::SYNCHRONIZED | State::HOLDOVER);
        stand.now.filter(|_| is_sure).and_then(Moment::from_seconds)
    }

    fn stopped(&self) -> bool {
        self.looks.set(self.looks.get() + 1);
        match self.stop_at_look.get() {
            Some(0) => self.stopped.set(true),
            Some(n) => self.stop_at_look.set(Some(n - 1)),
            None => {}
        }
        self.stopped.get()
    }

    fn ask(&mut self, question: Vec<Line>) -> bool {
        let text = |line: &Line| line.iter().map(|span| &span.text[..]).collect::<String>();
        let lines: Vec<String> = question.iter().map(text).collect();
        self.note(Event::Asked(lines.join(" ")));
        assert!(
            question
                .iter()
                .flatten()
                .all(|span| span.kind == Kind::Strong)
        );
        assert!(lines.iter().all(|line| width(line) <= PROSE), "{lines:?}");
        self.transcript.extend(lines);
        // A person takes their time.
        self.caller.kernel.node().pass(60_000);
        let answer = self.answers.pop_front().unwrap_or_default();
        matches!(&answer[..], "y" | "yes")
    }

    fn changing(&mut self, text: &str) -> Option<u64> {
        if self.deaf {
            return None;
        }
        self.numbers += 1;
        self.stopped.set(self.stopped.get() || self.stop_at_news);
        self.note(Event::Changing(self.numbers, text.into()));
        Some(self.numbers)
    }

    fn changed(&mut self, number: u64) {
        self.note(Event::Changed(number));
    }

    fn show(&mut self, lines: Vec<Line>) -> Result<(), Gone> {
        self.calls();
        assert!(!lines.is_empty(), "nothing to show");
        match &mut self.shows_left {
            Some(0) => return Err(Gone),
            Some(n) => *n -= 1,
            None => {}
        }
        for line in lines {
            let text: String = line.iter().map(|span| &span.text[..]).collect();
            // No message leaves the pad, but for a name that is longer than it.
            let says = |span: &Span| matches!(span.kind, Kind::Error | Kind::Warning);
            let long = |span: &Span| span.names.is_some() && width(&span.text) > PROSE / 2;
            if line.iter().any(says) && !line.iter().any(long) {
                assert!(width(&text) <= PROSE, "{text}");
            }
            self.events.push(Event::Shown(text.clone()));
            self.transcript.push(text);
        }
        Ok(())
    }

    fn tell(&mut self, text: &'static str) {
        self.transcript.push(text.into());
    }

    fn pause(&mut self, until: u64) {
        let node = self.caller.kernel.node().clone();
        let now = node.now();
        self.note(Event::Paused(until - now));
        node.pass(until - now);
        if let Some(left) = self.rounds.checked_sub(1) {
            self.rounds = left;
            self.stopped.set(self.stopped.get() || left == 0);
        }
    }
}
