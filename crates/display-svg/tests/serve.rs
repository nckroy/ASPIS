// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Both interfaces from end to end, on the fake kernel: a window manager that
//! binds the screen with its grant, and clients that it hands surfaces to. And
//! that clients at every bound of the runtime leave the window manager able to
//! do everything.
//!
//! No loop here waits: the fake kernel answers at once, or stops the test.

mod common;

use std::{cell::RefCell, rc::Rc};

use aspis_call::{
    authorize::{Bootstrap, Objects},
    limits::{Bound, Limits, Served as Serves, Tables, Timing},
    server::{Host, Service},
    stream::{BatchWriter, EndReason, StreamEntry},
    streams::{Pulled as Filled, Source},
};
use aspis_display_svg::{
    Bell, Cursor, Desk, Key, Kind, MANAGER, Mode, Size, Studio, Turn,
    limits::{BATCH, MADE, SURFACES},
    serve::{Around, SERVED, Screen, limits, rows},
    testing::{Flat, Op, batch},
};
use aspis_interfaces::aspis::{
    bind::grants::v1::{self as grants, methods as minting},
    input::source::v1::{self as source, errors as wrong, methods as input},
    screen::v1::{self as screen, methods as managing, types as screens},
    surface::v1::{self as surface, methods, types as surfaces},
};
use aspis_rt::slots::{CSlot, Slots};
use aspis_session::{
    Binder, Buffer, Caller, Kernel as _, Long, LongParts, Parts, Server, Session, Space, Stop,
    Turn as Served, Until, Want,
    ids::Prefix,
    stream::{Pull, Pulled},
    testing::{Fault, Node, Thread},
};
use aspis_startup_block::SelfRecord;
use common::{F12, PATIENCE, Pictures, Told, key, on_screen, on_surface, rect, shows};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, CapOps, Ctx, Deadline, Fail, Request, Responder},
    error::{CallError, LocalError, Outcome},
    view::{Bytes, Unknown},
};

const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};
/// 1,000 counts a second.
const T: Timing = Timing::at(1_000);
/// Pages of the longest request.
const PAGES: usize = BATCH / 4_096 + 1;

type Chan = Session<'static, Thread>;
/// One that has room for a long batch.
type Wide = Session<'static, Thread, { 32 * 1_024 }>;

fn u() -> Unknown<'static> {
    Unknown::default()
}

struct Process {
    k: Thread,
    space: &'static Space,
    prefix: Prefix,
}

impl Process {
    fn new(node: &Node, prefix: Prefix) -> Process {
        let k = node.process();
        // As a spawner gives them: 128 are its own, and all of
        // the rest are free. The server's has 1,024.
        let slots = Slots::from_self(&SelfRecord {
            root_cnode: 1,
            radix: 10,
            guard_size: 54,
            first_free: 128,
            ..SelfRecord::default()
        });
        // A server's turn is the node's for as long as it lasts.
        let space = Box::leak(Box::new(Space::new(&mut slots.unwrap())));
        Process { k, space, prefix }
    }

    fn caller(&self) -> Caller<'static, Thread> {
        Caller {
            kernel: self.k.clone(),
            space: self.space,
            prefix: self.prefix,
            timing: T,
        }
    }

    /// What long requests need, with its memory in this slot.
    fn long(&self, index: u64) -> Long<'static, Thread> {
        let at = self.k.slot(index);
        self.k.memory(at, PAGES);
        let window = self.k.map(at, 0, PAGES as u64, true).unwrap();
        Long {
            copier: self.k.copier(1),
            answer: &mut [],
            out: Some(Buffer::new(&self.k, self.space, at, window).unwrap()),
        }
    }
}

/// What the program has of the kernel.
struct Program {
    k: Thread,
    space: &'static Space,
    node: Node,
    bells: [CSlot; SURFACES + 1],
}

impl Program {
    fn at(&self, bell: Bell) -> CSlot {
        self.bells[match bell {
            Bell::Place(at) => at,
            Bell::Manager => SURFACES,
        }]
    }
}

impl Around<CSlot> for Program {
    fn now(&self) -> u64 {
        self.node.now() * 1_000_000
    }

    fn copy(&self, bell: Bell) -> Result<CSlot, LocalError> {
        let to = self.space.alloc().unwrap();
        let rights = Rights::READ.union(Rights::WRITE);
        self.k.copy(self.at(bell), to, rights).map(|()| to)
    }

    fn discard(&self, copy: CSlot) {
        self.space.discard(&self.k, copy);
    }

    fn ring(&self, bell: Bell) {
        assert!(self.k.advance(self.at(bell)));
    }

    fn renew(&self, bell: Bell) {
        assert!(self.k.revoke(self.at(bell)));
    }
}

/// With one driver beside the window manager, as most tests don't use it.
const LIMITS: Limits = limits(1);
/// As many as [`LIMITS`] needs.
type Svg =
    Server<'static, Thread, Bootstrap, 2, 4, { rows(&LIMITS).0 }, { rows(&LIMITS).1 }, 40, 0>;

/// What the server serves here: what the crate does, and what an input
/// device's driver binds.
static ALL: [Serves; 3] = [
    SERVED[0],
    SERVED[1],
    Serves {
        meta: &source::META,
        highest_minor: source::MINOR,
    },
];

/// The program's own service, with that third interface.
struct Program3<'a>(&'a mut Screen<'static, Program>);

impl Source for Program3<'_> {
    fn pull(&mut self, cookie: u64, after: u64, out: &mut BatchWriter<'_>) -> Filled {
        self.0.pull(cookie, after, out)
    }

    fn ended(&mut self, cookie: u64) {
        self.0.ended(cookie);
    }
}

impl Service<CSlot> for Program3<'_> {
    fn objects(&self) -> &dyn Objects {
        self.0.objects()
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        match served {
            2 => source::dispatch(&mut Nothing, req, resp),
            _ => self.0.dispatch(host, served, req, resp),
        }
    }
}

/// Takes no event.
struct Nothing;

impl Nothing {
    fn no<T>() -> Result<T, Fail<'static, wrong::Error<'static>>> {
        let unknown_ = u();
        Err(Fail::app(wrong::Error::NotDescribed(
            wrong::detail::NotDescribed { unknown_ },
        )))
    }
}

impl source::Server for Nothing {
    type Cap = CSlot;

    fn describe<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: input::describe::Request<'a>,
    ) -> Result<input::describe::Reply<'a>, Fail<'a, wrong::Error<'a>>> {
        Nothing::no()
    }

    fn submit<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: input::submit::Request<'a>,
    ) -> Result<input::submit::Reply<'a>, Fail<'a, wrong::Error<'a>>> {
        Nothing::no()
    }

    fn lost<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: input::lost::Request<'a>,
    ) -> Result<input::lost::Reply<'a>, Fail<'a, wrong::Error<'a>>> {
        Nothing::no()
    }
}

struct Display {
    screen: Screen<'static, Program>,
    studio: Studio<Flat>,
    pictures: Pictures,
}

impl Display {
    /// The other thread runs until it has nothing to do.
    fn draw(&mut self) {
        for _ in 0..PATIENCE {
            while let Some(m) = self.screen.desk.next_message() {
                self.studio.take(m, &mut self.pictures);
            }
            let turn = self.studio.turn(&mut self.pictures);
            self.studio.presented();
            while let Some(m) = self.studio.next_message() {
                self.screen.desk.take(m);
            }
            if turn == Turn::Idle {
                return;
            }
        }
        panic!("it never comes to rest");
    }
}

struct Place {
    node: Node,
    server: Process,
    svg: Rc<RefCell<Svg>>,
    display: Rc<RefCell<Display>>,
    root: Process,
    minter: grants::Client<Chan>,
    dm: Process,
    /// The window manager's session.
    screen: screen::Client<Chan>,
}

/// The slot of the window manager's grant.
const GRANT: u64 = 1;

impl Place {
    fn new() -> Place {
        Place::with(LIMITS)
    }

    fn with(limits: Limits) -> Place {
        let node = Node::new();
        let server = Process::new(&node, || Some(*b"svg00000"));
        let k = &server.k;
        let [endpoint, reply] = [1, 2].map(|i| k.slot(i));
        k.endpoint(endpoint);
        k.reply_object(reply);
        let bells = std::array::from_fn(|i| {
            let at = k.slot(10 + i as u64);
            k.eventcount(at);
            at
        });
        let parts = Parts {
            endpoint,
            reply,
            limits,
            epoch: 0,
            served: &ALL,
            long: Some(LongParts {
                copier: k.copier(PAGES as u64 + 1),
                room: Vec::leak(vec![0; BATCH + 4_096]),
                buffers: &mut [],
                loans: &mut [],
                shares: aspis_call::limits::Table {
                    total: 0,
                    floor: 0,
                    max: 0,
                },
            }),
        };
        let mut svg = Svg::start(parts, &server.caller(), Bootstrap).unwrap();
        let root = Process::new(&node, || Some(*b"root0000"));
        let mut minter = {
            let (core, port) = svg.split();
            let made = core.issue_minter(port).unwrap();
            let to = root.space.alloc().unwrap();
            node.give((k, made.cap), (&root.k, to), Rights(15), 0);
            server.space.discard(k, made.cap);
            grants::Client {
                channel: Session::new(&root.caller(), to, grants::MINOR),
            }
        };
        let display = Rc::new(RefCell::new(Display {
            screen: Screen::new(
                Box::leak(Box::new(Desk::new())),
                Program {
                    k: k.clone(),
                    space: server.space,
                    node: node.clone(),
                    bells,
                },
            ),
            studio: Studio::new(),
            pictures: Pictures::default(),
        }));
        display.borrow_mut().screen.desk.set_screen(Size {
            width: 1024,
            height: 768,
        });
        let svg = Rc::new(RefCell::new(svg));
        // As the program's loop.
        let (s, d) = (svg.clone(), display.clone());
        node.serve(k, endpoint, move || {
            let (mut s, mut d) = (s.borrow_mut(), d.borrow_mut());
            let mut buf = [0; 4_096];
            loop {
                match s.turn(&mut Program3(&mut d.screen), &mut buf) {
                    Served::Message => {}
                    // The fake's way to say that nothing waits.
                    Served::Stop(Stop::Canceled) => return,
                    other => panic!("{other:?}"),
                }
                let (core, port) = s.split();
                d.screen.after(core, port);
            }
        });
        let dm = Process::new(&node, || Some(*b"dm000000"));
        grant(
            &node,
            &root,
            &mut minter,
            &dm,
            1,
            (screen::ID, screen::MAJOR),
        );
        let screen = bind(&dm);
        let mut p = Place {
            node,
            server,
            svg,
            display,
            root,
            minter,
            dm,
            screen,
        };
        assert_eq!(p.open(), Ok((1024, 768)));
        p
    }

    fn open(&mut self) -> Result<(u32, u32), String> {
        let r = self
            .screen
            .open(&NOW, managing::open::Request { unknown_: u() });
        r.map(|r| (r.width, r.height)).map_err(says)
    }

    /// The console's surface, as `open` answers.
    fn console(&mut self) -> Option<u64> {
        let r = self
            .screen
            .open(&NOW, managing::open::Request { unknown_: u() });
        r.map_err(says).unwrap().console
    }

    /// Makes a surface. The session lies in a slot of the window manager's.
    fn make(&mut self, client: u32, kind: Kind) -> Result<(u64, CSlot), String> {
        let req = managing::create_surface::Request {
            client,
            kind: screens::u1::SurfaceKind(surfaces::SurfaceKind::from(kind).0),
            width: 100,
            height: 50,
            unknown_: u(),
        };
        let mut got = self.screen.create_surface(&NOW, req).map_err(says)?;
        let cap = got.caps.take(got.reply.session).unwrap();
        Ok((got.reply.surface, cap))
    }

    /// Makes a surface and hands it to a client.
    fn hand(&mut self, to: &Process, client: u32, kind: Kind) -> Holder {
        let (number, cap) = self.make(client, kind).unwrap();
        let at = to.space.alloc().unwrap();
        self.node
            .give((&self.dm.k, cap), (&to.k, at), Rights(15), 0);
        self.dm.space.discard(&self.dm.k, cap);
        Holder::new(to, number, at)
    }

    fn mine(&mut self, kind: Kind) -> Holder {
        let (number, cap) = self.make(MANAGER, kind).unwrap();
        Holder::new(&self.dm, number, cap)
    }

    fn focus(&mut self, surface: Option<u64>) -> Result<(), String> {
        let req = managing::focus::Request {
            surface,
            unknown_: u(),
        };
        self.screen.focus(&NOW, req).map(|_| ()).map_err(says)
    }

    fn close(&mut self, surface: u64) -> Result<(), String> {
        let req = managing::close_surface::Request {
            surface,
            unknown_: u(),
        };
        self.screen
            .close_surface(&NOW, req)
            .map(|_| ())
            .map_err(says)
    }

    /// The other thread runs, and this one hears of it.
    fn draw(&self) {
        let mut d = self.display.borrow_mut();
        d.draw();
        let mut s = self.svg.borrow_mut();
        let (core, port) = s.split();
        d.screen.after(core, port);
    }

    fn key(&self, k: &Key) {
        let mut d = self.display.borrow_mut();
        d.screen.desk.key(k);
        d.screen.ring();
    }

    fn types(&self, text: &str) {
        for c in text.chars() {
            for (action, text) in [
                (aspis_display_svg::Action::Down, c.to_string()),
                (aspis_display_svg::Action::Up, String::new()),
            ] {
                self.key(&key(c.into(), action, &text));
            }
        }
    }

    fn press(&self) {
        self.key(&key(F12, aspis_display_svg::Action::Down, ""));
    }

    fn surfaces(&self) -> Vec<u64> {
        self.display.borrow().screen.desk.surfaces().collect()
    }

    fn streams(&self) -> usize {
        self.svg.borrow_mut().split().0.streams().len()
    }

    /// The window manager's events since its last stream.
    fn hears(&mut self, after: Option<u64>) -> (Vec<Told>, u64) {
        let req = managing::events::Request {
            after,
            unknown_: u(),
        };
        let o = self.screen.events(&NOW, req).unwrap();
        let (id, start) = (o.id, o.start);
        let mut p = Pull::new(&mut self.screen.channel, id, start, 64);
        let told = all(&self.dm.k, &mut p, on_screen);
        (told, p.after())
    }
}

/// Gives a process the grant of this number, for one interface.
fn grant(
    node: &Node,
    root: &Process,
    minter: &mut grants::Client<Chan>,
    to: &Process,
    number: u32,
    (interface, major): ([u8; 32], u16),
) {
    let req = minting::mint::Request {
        number,
        object: None,
        role: None,
        label: "window manager".into(),
        remote: false,
        unknown_: u(),
    };
    let mut got = minter.mint(&NOW, req).unwrap();
    let cap = got.caps.take(got.reply.grant).unwrap();
    let req = minting::allow::Request {
        number,
        allows: grants::types::Allowed {
            interface,
            major,
            groups: None,
            unknown_: u(),
        },
        unknown_: u(),
    };
    minter.allow(&NOW, req).unwrap();
    node.give((&root.k, cap), (&to.k, to.k.slot(GRANT)), Rights(15), 0);
    root.space.discard(&root.k, cap);
}

fn bind(by: &Process) -> screen::Client<Chan> {
    let caller = by.caller();
    let mut b = Binder::new(&caller, by.k.slot(GRANT));
    let want = Want::all(&screen::META, "window manager");
    screen::Client {
        channel: b.bind(&want, Until::Never).unwrap(),
    }
}

/// An error by its name.
trait Named {
    fn named(&self) -> &'static str;
}

impl Named for screen::errors::Error<'_> {
    fn named(&self) -> &'static str {
        self.name().unwrap()
    }
}

impl Named for surface::errors::Error<'_> {
    fn named(&self) -> &'static str {
        self.name().unwrap()
    }
}

fn says<E: Named>(e: CallError<'_, E>) -> String {
    match e.app() {
        Some(e) => e.named().into(),
        None => e.rpc().and_then(|e| e.name()).unwrap().into(),
    }
}

/// What a stream has now. It ends with [`Told::End`] if the stream has.
fn all<const BUF: usize>(
    k: &Thread,
    p: &mut Pull<'_, 'static, Thread, BUF>,
    read: fn(&[u8]) -> Told,
) -> Vec<Told> {
    let mut out = vec![];
    for _ in 0..PATIENCE {
        match p.next(Until::At(k.now() + 1)) {
            Ok(Pulled::Batch(b)) => out.extend(b.iter().map(|e| match e {
                StreamEntry::Item { item, .. } => read(item),
                StreamEntry::Lost { count, .. } => Told::Lost(count),
                e => panic!("{e:?}"),
            })),
            Ok(Pulled::End(e)) => {
                out.push(Told::End(e.reason.0));
                return out;
            }
            // Nothing more came.
            Err(_) => return out,
        }
    }
    panic!("it never ends");
}

/// A surface's session, with a client.
struct Holder {
    number: u64,
    k: Thread,
    of: surface::Client<Wide>,
}

impl Holder {
    fn new(p: &Process, number: u64, cap: CSlot) -> Holder {
        Holder {
            number,
            k: p.k.clone(),
            of: surface::Client {
                channel: Session::new(&p.caller(), cap, surface::MINOR),
            },
        }
    }

    fn change(&mut self, number: u64, ops: &[u8]) -> Result<(), String> {
        let req = methods::change::Request {
            number,
            operations: Bytes::Borrowed(ops),
            unknown_: u(),
        };
        self.of.change(&NOW, req).map(|_| ()).map_err(says)
    }

    fn describe(&mut self) -> Result<(u32, u32, u64), String> {
        let req = methods::describe::Request { unknown_: u() };
        let r = self.of.describe(&NOW, req);
        r.map(|r| (r.width, r.height, r.last_change)).map_err(says)
    }

    fn opens(&mut self, after: Option<u64>) -> Result<(u32, u64), String> {
        let req = methods::events::Request {
            after,
            unknown_: u(),
        };
        let r = self.of.events(&NOW, req);
        r.map(|o| (o.id, o.start)).map_err(says)
    }

    /// Opens a stream, and reads all there is.
    fn hears(&mut self) -> Vec<Told> {
        let (id, start) = self.opens(None).unwrap();
        self.reads(id, start)
    }

    fn reads(&mut self, id: u32, start: u64) -> Vec<Told> {
        all(
            &self.k,
            &mut Pull::new(&mut self.of.channel, id, start, 64),
            on_surface,
        )
    }
}

/// The screen is open, with the root document showing these.
fn opened(p: &mut Place, shown: &[u64]) -> (Holder, Holder) {
    let (mut root, pad) = (p.mine(Kind::Root), p.mine(Kind::Pad));
    let all = shown.iter().chain([&pad.number]).enumerate();
    let ops: Vec<_> = all
        .map(|(i, s)| Op::Create(i as u32, shows(*s, 100 * i as i32, 0)))
        .collect();
    let ops = batch(&ops);
    assert_eq!(root.change(1, &ops), Err("checking".into()));
    p.press();
    p.draw();
    assert_eq!(root.change(1, &[]), Ok(()));
    p.focus(Some(pad.number)).unwrap();
    p.draw();
    p.focus(Some(root.number)).unwrap();
    p.draw();
    assert_eq!(p.display.borrow().screen.desk.mode(), Mode::Open);
    (root, pad)
}

fn client(p: &Place, prefix: Prefix) -> Process {
    Process::new(&p.node, prefix)
}

/// `open` says which surface the console's is, and nobody has a session of it.
#[test]
fn the_window_manager_hears_of_the_console() {
    let mut p = Place::new();
    assert_eq!(p.console(), None);
    let size = Size {
        width: 1024,
        height: 700,
    };
    let made = p.display.borrow_mut().screen.desk.make_console(size);
    assert_eq!(p.console(), Some(made.unwrap()));
    assert_eq!(p.close(made.unwrap()), Err("no_such_surface".into()));
    // What comes after each message leaves it there.
    p.draw();
    assert_eq!(p.console(), Some(made.unwrap()));
}

#[test]
fn a_surface_from_end_to_end() {
    let mut p = Place::new();
    let c = client(&p, || Some(*b"client01"));
    let mut s = p.hand(&c, 1, Kind::Window);
    let (_root, _pad) = opened(&mut p, &[s.number]);
    p.hears(None);
    assert!(s.of.channel.set_long(Some(c.long(40))).is_none());
    assert_eq!(s.describe(), Ok((100, 50, 0)));

    // A batch longer than a message, and its answer once the other thread
    // looked at it.
    let ops: Vec<_> = (0..900).map(|i| Op::Create(i, rect(5, 1))).collect();
    let ops = batch(&ops);
    assert!(ops.len() > 20_000);
    assert_eq!(s.change(1, &ops), Err("checking".into()));
    p.draw();
    assert_eq!(s.change(1, &[]), Ok(()));
    assert_eq!(s.change(3, &[]), Err("wrong_number".into()));
    assert_eq!(s.change(2, &[9]), Err("checking".into()));
    p.draw();
    assert_eq!(s.change(2, &[]), Err("bad_operations".into()));
    let req = methods::measure::Request {
        number: 1,
        font: surfaces::Font {
            family: surfaces::FontFamily::Generic(surfaces::GenericFamily::Sans),
            size: 24 * 4096,
            weight: 700,
        },
        text: "four".into(),
        at: Some(0),
        unknown_: u(),
    };
    let measured = s.of.measure(&NOW, req.clone()).map(|_| ());
    assert_eq!(measured.map_err(says), Err("checking".into()));
    p.draw();
    let r = s.of.measure(&NOW, req).unwrap();
    assert_eq!((r.width > 0, r.letter), (true, Some(0)));

    let cursor = surfaces::Cursor {
        x: 1,
        y: 2,
        width: 3,
        height: 4,
    };
    let req = methods::set_cursor::Request {
        cursor: Some(cursor),
        unknown_: u(),
    };
    s.of.set_cursor(&NOW, req).map_err(says).unwrap();
    let cursor = |p: &Place| p.display.borrow().studio.cursor();
    assert_eq!(cursor(&p), None);

    // Its keys, and nobody else's, and its text cursor with them.
    p.focus(Some(s.number)).unwrap();
    p.draw();
    let shown = Cursor {
        x: 1,
        y: 2,
        width: 3,
        height: 4,
    };
    assert_eq!(cursor(&p), Some((s.number, shown)));
    p.types("a");
    let a = 'a' as u32;
    let told = s.hears();
    let end = [
        Told::Focus(true),
        Told::Down(a, 0, "a".into()),
        Told::Up(a, 0),
    ];
    assert!(told.contains(&Told::Visible(true)) && told.contains(&Told::Shown(1)));
    assert!(told.ends_with(&end), "{told:?}");

    // The window manager closes it. The holder is told, and then nothing is
    // left of the session.
    let (id, start) = s.opens(None).unwrap();
    p.close(s.number).unwrap();
    assert_eq!(s.reads(id, start)[..1], [Told::Closed(1)]);
    assert_eq!(s.describe(), Err("session_ended".into()));
    assert!(!p.surfaces().contains(&s.number));
    let (told, _) = p.hears(None);
    assert_eq!(told, [], "it asked for that end");
}

/// Whoever closes its session has no surface any more, and the focus goes with
/// it.
#[test]
fn a_client_that_ends_leaves_nothing() {
    let mut p = Place::new();
    let c = client(&p, || Some(*b"client01"));
    let mut s = p.hand(&c, 1, Kind::Window);
    let (_root, _pad) = opened(&mut p, &[s.number]);
    let (_, after) = p.hears(None);
    p.focus(Some(s.number)).unwrap();
    s.opens(None).unwrap();
    // A second badge holds it as well as the first.
    let cap = *s.of.channel.cap();
    let other = s.of.channel.dup(&cap, Deadline::Inherit).unwrap();
    let mut other = Holder::new(&c, s.number, other);
    let number = s.number;
    drop(s);
    assert_eq!(other.describe(), Ok((100, 50, 0)));
    drop(other);
    assert_eq!(p.hears(Some(after)).0, [Told::Ended(number)]);
    assert_eq!(p.display.borrow().screen.desk.target(), None);
    assert!(!p.surfaces().contains(&number));
}

/// One that dies says nothing, and no server is told of it. Its session is on
/// the window manager's account, so nobody else ends it either. The surface and
/// the focus stay as they are, until the window manager closes the surface.
#[test]
fn a_client_that_is_killed_stays_until_it_is_closed() {
    let mut p = Place::new();
    let c = client(&p, || Some(*b"client01"));
    let mut s = p.hand(&c, 1, Kind::Window);
    let (root, _pad) = opened(&mut p, &[s.number]);
    p.focus(Some(s.number)).unwrap();
    s.opens(None).unwrap();
    let number = s.number;
    std::mem::forget((s, c));
    p.types("secret");
    p.draw();
    let state = |p: &Place| {
        let d = p.display.borrow();
        let desk = &d.screen.desk;
        let waits = desk.remains().iter().any(|(s, ..)| *s == number);
        (desk.target(), waits)
    };
    assert!(p.surfaces().contains(&number));
    assert_eq!(state(&p), (Some(number), true));
    // As the window manager does when it hears that the program has ended.
    p.close(number).unwrap();
    assert!(!p.surfaces().contains(&number));
    assert_eq!(state(&p), (None, false));
    p.focus(Some(root.number)).unwrap();
}

/// The root server ends all of the window manager's sessions when that dies.
/// All surfaces go, and the next run starts with a locked screen.
#[test]
fn a_window_manager_that_ends_leaves_nothing() {
    let mut p = Place::new();
    let c = client(&p, || Some(*b"client01"));
    let mut s = p.hand(&c, 1, Kind::Window);
    let _all = opened(&mut p, &[s.number]);
    let req = minting::end_sessions::Request {
        number: 1,
        unknown_: u(),
    };
    p.minter.end_sessions(&NOW, req).unwrap();
    assert_eq!(p.surfaces(), []);
    assert_eq!(s.describe(), Err("session_ended".into()));
    assert_eq!(p.streams(), 0);
    p.screen = bind(&p.dm);
    assert_eq!(
        p.make(1, Kind::Window),
        Err("not_the_window_manager".into())
    );
    assert_eq!(p.open(), Ok((1024, 768)));
    assert_eq!(p.display.borrow().screen.desk.mode(), Mode::Locked);
    p.draw();
    p.make(1, Kind::Window).unwrap();
    let _ = &p.root;
}

/// Nobody got the answer that brought the session, so nobody holds the surface.
#[test]
fn a_surface_that_nobody_got() {
    let mut p = Place::new();
    p.dm.k.fault([Fault::TimeOutAfter]);
    let made = p.make(1, Kind::Window);
    assert!(made.is_err());
    // It may ask again for a while, and get it. After that it is gone.
    p.node.pass(200_000);
    p.open().unwrap();
    p.open().unwrap();
    assert_eq!(p.surfaces(), []);
    let Told::Ended(_) = p.hears(None).0[0] else {
        panic!();
    };
}

#[test]
fn a_newer_stream_ends_the_older() {
    let mut p = Place::new();
    let c = client(&p, || Some(*b"client01"));
    let mut s = p.hand(&c, 1, Kind::Window);
    let _all = opened(&mut p, &[s.number]);
    p.focus(Some(s.number)).unwrap();
    let first = s.opens(None).unwrap();
    p.types("a");
    let second = s.opens(None).unwrap();
    let superseded = EndReason::SUPERSEDED.0;
    assert_eq!(s.reads(first.0, first.1), [Told::End(superseded)]);
    assert!(s.reads(second.0, second.1).len() >= 3);
    // However many: there are never more than two of a surface.
    for _ in 0..20 {
        s.opens(None).unwrap();
        p.hears(None);
        assert!(p.streams() <= 4);
    }
    p.types("a");
    assert_eq!(s.hears().len(), 2);
}

/// A bell that somebody kept says nothing of the next surface at its place.
#[test]
fn an_old_bell_is_dead() {
    let mut p = Place::new();
    let c = client(&p, || Some(*b"client01"));
    let mut s = p.hand(&c, 1, Kind::Window);
    let _all = opened(&mut p, &[]);
    let (id, _) = s.opens(None).unwrap();
    let bell = s.of.channel.stream_ready(id, Deadline::Inherit).unwrap();
    let kept = c.k.slot(60);
    c.k.copy(bell, kept, Rights::READ).unwrap();
    let place = p.display.borrow().screen.desk.bell(s.number);
    p.close(s.number).unwrap();
    s.reads(id, 0);
    p.draw();
    assert!(c.k.count(kept).is_some());
    let next = p.hand(&c, 2, Kind::Window);
    assert_eq!(p.display.borrow().screen.desk.bell(next.number), place);
    p.focus(Some(next.number)).unwrap();
    p.types("a");
    assert_eq!(c.k.count(kept), None);
}

/// A stream that the runtime refuses leaves no copy of a bell behind. Under
/// [`LIMITS`] none is refused.
#[test]
fn a_refused_stream_costs_nothing() {
    let mut p = Place::with(Limits {
        streams: Bound { floor: 1, max: 1 },
        streams_per_session: 1,
        ..LIMITS
    });
    let c = client(&p, || Some(*b"client01"));
    let mut first = p.hand(&c, 1, Kind::Window);
    first.opens(None).unwrap();
    let mut s = p.hand(&c, 1, Kind::Window);
    let free = p.server.space.available();
    for _ in 0..3 {
        assert_eq!(s.opens(None).unwrap_err(), "resource_limit");
        assert_eq!(p.server.space.available(), free);
    }
}

#[test]
fn clients_at_every_bound_leave_the_window_manager_free() {
    clients_at_every_bound(Place::new());
}

/// A driver of an input device has a grant of its own. It takes as many sessions
/// and badges as it gets, and the window manager and its clients have as much
/// as without it.
#[test]
fn a_driver_at_its_bounds_takes_nothing_from_the_window_manager() {
    let mut p = Place::new();
    let driver = Process::new(&p.node, || Some(*b"driver00"));
    let of = (source::ID, source::MAJOR);
    grant(&p.node, &p.root, &mut p.minter, &driver, 2, of);
    let caller = driver.caller();
    let mut b = Binder::new(&caller, driver.k.slot(GRANT));
    let want = Want::all(&source::META, "driver");
    let (mut sessions, mut badges, mut refused) = (vec![], 0, 0);
    // An answer to a bind is kept for a while, and there is room for a few. A
    // driver that waits goes on.
    while refused < 2 {
        assert!(sessions.len() < 200, "nothing bounds it");
        match b.bind(&want, Until::Never) {
            Ok(session) => {
                let mut s: Chan = session;
                let cap = *s.cap();
                while s.dup(&cap, Deadline::Inherit).is_ok() {
                    badges += 1;
                }
                badges += 1;
                sessions.push(s);
                refused = 0;
            }
            Err(_) => {
                refused += 1;
                p.node.pass(200_000);
            }
        }
    }
    // It is at the maximum of every account, which is what the window manager
    // may have for all its clients.
    let most = usize::from(LIMITS.badges.max);
    assert!((most - 1..=most).contains(&badges), "{badges} of {most}");
    clients_at_every_bound(p);
    drop(sessions);
}

/// The tables are as long as the runtime wants them, for as many drivers as
/// there may be.
#[test]
fn the_tables_are_as_long_as_the_limits_say() {
    for inputs in 0..=3 {
        let l = limits(inputs);
        let t = Tables::for_limits(&l).unwrap();
        assert_eq!(rows(&l), (t.badges, t.streams), "{inputs}");
        assert_eq!((t.grants, t.marks), (1 + usize::from(inputs), 0));
        assert!(l.slots <= 1_024 - 128, "{inputs}: {} slots", l.slots);
    }
    // With two drivers there is room for the program beside them.
    assert!(limits(2).slots < 660);
}

/// Every surface there can be, each with a client that has as many badges and
/// streams as it gets, and asks for more. The window manager can still do
/// everything, also after it started again.
fn clients_at_every_bound(mut p: Place) {
    let c = client(&p, || Some(*b"client01"));
    let mut all = vec![];
    let mut badges = vec![];
    for i in 0..MADE {
        let mut s = p.hand(&c, 1 + i as u32, Kind::Window);
        greedy(&mut s, &mut badges);
        all.push(s);
    }
    assert_eq!(badges.len(), 3 * MADE);
    assert_eq!(p.streams(), 2 * MADE);
    assert_eq!(p.make(1, Kind::Window), Err("over_limit".into()));

    // The place of one that it closes is free at once, for whatever it needs.
    for kind in [Kind::Root, Kind::Pad, Kind::Window] {
        let s = all.pop().unwrap();
        p.close(s.number).unwrap();
        p.draw();
        let mut made = p.make(MANAGER, kind);
        // Its holder doesn't read, and is told no more.
        for _ in 0..2 {
            if made != Err("later".into()) {
                break;
            }
            p.draw();
            made = p.make(MANAGER, kind);
        }
        let (number, cap) = made.unwrap();
        let mut s = Holder::new(&p.dm, number, cap);
        greedy(&mut s, &mut badges);
        assert!(s.describe().is_ok());
        all.push(s);
        all.rotate_right(1);
    }
    // Its own session, with every badge and stream.
    let cap = *p.screen.channel.cap();
    for _ in 0..3 {
        p.screen.channel.dup(&cap, Deadline::Inherit).unwrap();
    }
    for _ in 0..3 {
        p.hears(None);
    }
    p.focus(None).unwrap();
    let req = managing::reserve::Request {
        chords: Default::default(),
        unknown_: u(),
    };
    p.screen.reserve(&NOW, req).map_err(says).unwrap();
    // And a second one, for a run that begins before the first has ended.
    let old = std::mem::replace(&mut p.screen, bind(&p.dm));
    let cap = *p.screen.channel.cap();
    for _ in 0..3 {
        p.screen.channel.dup(&cap, Deadline::Inherit).unwrap();
    }
    assert_eq!(p.open(), Ok((1024, 768)));
    p.hears(None);
    p.hears(None);
    assert_eq!(p.surfaces(), []);
    drop(old);
    p.draw();
    p.open().unwrap();
    for i in 0..MADE {
        let (_, cap) = p.make(1 + i as u32, Kind::Window).unwrap();
        p.dm.space.discard(&p.dm.k, cap);
    }
    assert!(p.server.space.available() > 0);
}

/// Takes every badge and stream that a session gets.
fn greedy(s: &mut Holder, badges: &mut Vec<CSlot>) {
    let cap = *s.of.channel.cap();
    for i in 0..5 {
        match s.of.channel.dup(&cap, Deadline::Inherit) {
            Ok(c) => badges.push(c),
            Err(e) => {
                assert_eq!(
                    (e.outcome, e.error.name()),
                    (Outcome::Refused, Some("resource_limit"))
                );
                assert_eq!(i, 3 + usize::from(i == 4));
            }
        }
    }
    for _ in 0..3 {
        s.opens(None).unwrap();
    }
}
