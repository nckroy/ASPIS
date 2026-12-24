// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client against the real name service on the fake kernel: a process
//! that has only its startup block resolves paths, with the binds and the
//! calls that a program makes (ADR 0078, rules 4, 5 and 10).
//!
//! No loop here waits: the fake kernel answers at once, or stops the test.

#[path = "common/place.rs"]
#[allow(dead_code)]
mod place;

use aspis_interfaces::aspis::directory::v1::{self as directory, methods, types::MemberKind};
use aspis_names::{
    client::{self, Directory, Failed, From, LOOKUP, Namespace},
    resolve::{End, Error},
    server::NETWORK_ROLE,
    start as names_start,
    testing::stored::{self, Memory},
    tree::{Tree, make_root},
};
use aspis_object_id::Uuid;
use aspis_rt::{slots::Slots, start::Start, untyped::Pool};
use aspis_session::{
    Session, Until,
    testing::{Fault, Op, Thread},
};
use aspis_startup_block::{
    Block, Cap, Id, Image, Library, MainThread, PAGE, Prefix, SelfRecord, Systype, Writer, layout,
};
use idl_rt::{
    error::{Disposition, Outcome, RpcError},
    rpc::v1 as rpc,
    view::{Bytes, Str},
};
use place::{Client, MOST, Place, service, u};

const NEVER: Until = Until::Never;

type Known = Namespace<'static, Thread>;
type Open = Directory<'static, Thread>;

/// The slots of the process's capabilities: the grants for `/` and `//`, and
/// the session for `/tmp`.
const ROOT: u64 = 1;
const NETWORK: u64 = 2;
const TMP: u64 = 3;

/// A startup block's page with this namespace, over those capabilities.
fn page(systype: Option<Systype>, prefixes: &[Prefix<'_>]) -> &'static [u8] {
    let mut page = Box::new([0u8; PAGE]);
    let mut w = Writer::new(&mut page);
    w.library(Library {
        base: layout::LIBRARY_BASE,
        size: 0x4000,
    })
    .unwrap();
    let caps = [
        (ROOT, "root"),
        (NETWORK, "network"),
        (TMP, "tmp"),
        // No slot of this root.
        (1 << 20, "wild"),
    ];
    w.caps(caps.map(|(address, name)| Cap {
        address,
        name: name.as_bytes(),
    }))
    .unwrap();
    w.self_record(&SelfRecord {
        root_cnode: 100,
        radix: 8,
        guard_size: 56,
        address_space: 101,
        main_thread: 102,
        main_sc: 103,
        first_free: 128,
        ..SelfRecord::default()
    })
    .unwrap();
    w.untyped(0, [].into_iter()).unwrap();
    w.id(&Id::absent(0)).unwrap();
    let a = layout::StartArea::new(1, layout::DEFAULT_STACK).unwrap();
    w.main_thread(&MainThread {
        stack_base: a.stack_base,
        stack_size: a.stack_size,
        guard_size: a.guard_size,
        ipc_buffer: a.ipc_buffer,
        thread_pointer: a.tp_base,
        ..MainThread::default()
    })
    .unwrap();
    w.image(&Image {
        base: layout::PROGRAM_BASE,
        ..Image::default()
    })
    .unwrap();
    if !prefixes.is_empty() {
        w.namespace(systype, prefixes.iter().copied()).unwrap();
    }
    w.finish().unwrap();
    &Box::leak(page)[..]
}

fn prefix(path: &str, cap: u8, grant: bool) -> Prefix<'_> {
    Prefix {
        path: path.as_bytes(),
        cap,
        grant,
    }
}

/// The namespace of a process whose startup block has it.
fn known(c: &Client, systype: Option<Systype>, prefixes: &[Prefix<'_>]) -> Option<Known> {
    let block = Block::decode(page(systype, prefixes)).unwrap();
    let slots = Slots::from_self(&block.self_).unwrap();
    let untyped = Box::leak(Box::new(Pool::new()));
    let start = Start {
        block,
        slots,
        untyped,
    };
    Namespace::new(&start, &c.process.caller(), "client", LOOKUP)
}

/// A service whose tree is, below `/`: `bin.posix`, `etc/deep`, `home` with
/// the links `up` to `../etc`, `out` to `/tmp/x` and `net` to `//`, and
/// `bin`, which varies; an object `file`; and `scratch/x/y`, whose first is
/// what `/tmp` leads to. Below `//` there is nothing yet.
struct Laid {
    p: Place,
    c: Client,
    n: Known,
}

fn laid() -> Laid {
    let p = Place::new();
    let maker = p.client(MOST);
    let mut root = maker.directory(MOST);
    for d in ["bin.posix", "etc", "home", "scratch"] {
        root.make_directory(&d).unwrap();
    }
    root.link(&"file", service()).unwrap();
    root.link_variant(&"bin", &"bin.$(SYSTYPE)").unwrap();
    root.open("etc").unwrap().make_directory(&"deep").unwrap();
    let mut home = root.open("home").unwrap();
    home.link_symbolic(&"up", &"../etc").unwrap();
    home.link_symbolic(&"out", &"/tmp/x").unwrap();
    home.link_symbolic(&"net", &"//").unwrap();
    let mut scratch = root.open("scratch").unwrap();
    scratch.make_directory(&"x").unwrap();
    scratch.open("x").unwrap().make_directory(&"y").unwrap();

    // The process that has only its startup block.
    let lookup = [(&directory::META, Some(&["lookup"][..]))];
    let c = p.client_with(None, None, &lookup);
    let k = &c.process.k;
    p.grant(
        (&c.process, k.slot(NETWORK)),
        Some(NETWORK_ROLE),
        None,
        &lookup,
    );
    let tmp = scratch.of.channel.into_cap();
    let of = (&maker.process.k, tmp);
    p.node
        .give(of, (k, k.slot(TMP)), idl_rt::cap::Rights(15), 0);
    let three = [
        prefix("/", 0, true),
        prefix("//", 1, true),
        prefix("/tmp", 2, false),
    ];
    let n = known(&c, Some(Systype::Posix), &three).unwrap();
    k.take_ops();
    Laid { p, c, n }
}

impl Laid {
    /// Where a path leads, and the slots its calls were made on: 1 and 2 for
    /// a bind with the grant, 3 for `/tmp`'s session, and 0 for any other
    /// session.
    #[track_caller]
    fn walk(&mut self, path: &str) -> (String, Vec<u64>) {
        let r = self.n.walk(path.as_bytes(), From::Table, true, NEVER);
        let at = match r {
            Ok(f) => {
                assert_eq!(f.end == End::Directory, f.kind == MemberKind::COLLECTION);
                assert_eq!(f.end == End::Object, f.object == Some(service()), "{f:?}");
                String::from_utf8(f.path.to_vec()).unwrap()
            }
            Err(Failed::Path(e)) => e.name().into(),
            Err(e) => panic!("{path}: {e:?}"),
        };
        (at, self.calls())
    }

    fn calls(&self) -> Vec<u64> {
        let on = |op: Op| match op {
            Op::Call(s) if s.on < 128 => Some(s.on),
            Op::Call(_) => Some(0),
            _ => None,
        };
        self.c
            .process
            .k
            .take_ops()
            .into_iter()
            .filter_map(on)
            .collect()
    }
}

fn is(at: &str, calls: &[u64]) -> (String, Vec<u64>) {
    (at.into(), calls.to_vec())
}

#[test]
fn a_process_walks_its_namespace() {
    let mut l = laid();
    // Bound at first use, and once.
    assert_eq!(l.walk("/etc"), is("/etc", &[ROOT, 0]));
    assert_eq!(l.walk("/etc/deep/"), is("/etc/deep", &[0]));
    assert_eq!(l.walk("/file"), is("/file", &[0]));
    assert_eq!(l.walk("/"), is("/", &[0]));
    // `/tmp` has its session, and nobody binds for it.
    assert_eq!(l.walk("/tmp/x"), is("/tmp/x", &[TMP]));
    assert_eq!(l.walk("/tmp/x/../../etc"), is("/etc", &[TMP, 0]));
    // Links, from one into another.
    assert_eq!(l.walk("/home/up/deep"), is("/etc/deep", &[0, 0]));
    assert_eq!(l.walk("/home/up/.."), is("/", &[0, 0, 0]));
    assert_eq!(l.walk("/home/out/y"), is("/tmp/x/y", &[0, TMP]));
    assert_eq!(l.walk("/home/net"), is("//", &[0, NETWORK, 0]));
    assert_eq!(l.walk("//.."), is("//", &[0]));
    assert_eq!(l.walk("//realm"), is("no-such-name", &[0]));
    // The variant is the startup block's.
    assert_eq!(l.walk("/bin"), is("/bin.posix", &[0, 0]));
    // What a manager says of the path is the path's failure.
    assert_eq!(l.walk("/none"), is("no-such-name", &[0]));
    assert_eq!(l.walk("/file/x"), is("not-a-directory", &[0]));
    assert_eq!(l.walk("home"), is("no-start", &[]));
    // A link at the end, kept.
    let r = l.n.walk(b"/home/out", From::Table, false, NEVER).unwrap();
    assert_eq!((r.end, r.kind), (End::Link, MemberKind::SYMBOLIC_LINK));
    let r = l.n.walk(b"/bin", From::Table, false, NEVER).unwrap();
    assert_eq!((r.end, r.kind), (End::Link, MemberKind::VARIANT_LINK));
    assert_eq!(&r.path[..], b"/bin");
}

#[test]
fn an_open_directory_is_a_start() {
    let mut l = laid();
    let open = |l: &mut Laid,
                path: &str,
                from: From<'_, 'static, Thread>|
     -> Result<Open, Failed> { l.n.open(path.as_bytes(), from, NEVER) };
    let mut home = open(&mut l, "/etc/../home", From::Table).unwrap();
    assert_eq!(&home.path[..], b"/home");
    let mut tmp = open(&mut l, "out", From::Open(&mut home)).unwrap();
    assert_eq!(&tmp.path[..], b"/tmp/x");
    let y = open(&mut l, "y", From::Beneath(&mut tmp)).unwrap();
    assert_eq!(&y.path[..], b"/tmp/x/y");
    let up = open(&mut l, "../..", From::Open(&mut tmp)).unwrap();
    assert_eq!(&up.path[..], b"/");
    let deep = open(&mut l, "up/deep", From::Open(&mut home)).unwrap();
    assert_eq!(&deep.path[..], b"/etc/deep");
    for path in ["..", "up", "out", "net", "/home"] {
        let r = open(&mut l, path, From::Beneath(&mut home));
        assert_eq!(r.err(), Some(Failed::Path(Error::Escapes)), "{path}");
    }
    let r = open(&mut l, "/file", From::Table);
    assert_eq!(r.err(), Some(Failed::Path(Error::NotADirectory)));
    // The session is the directory's own: it still works, and closes.
    let sessions = l.p.kept();
    drop((home, tmp, y, up, deep));
    assert_eq!(l.p.kept(), sessions - 5);
}

/// A path that would be too long once it is resolved is refused before any
/// call. So no session is opened for it, and the caller's own method isn't
/// run.
#[test]
fn a_path_that_is_too_long_asks_nobody() {
    let mut l = laid();
    let maker = l.p.client(MOST);
    let mut d = maker.directory(MOST);
    let long = "n".repeat(250);
    for name in ["o", &long, &long] {
        d.make_directory(&name).unwrap();
        d = d.open(name).unwrap();
    }
    for name in ["seven77", "eight888"] {
        d.make_directory(&name).unwrap();
    }
    let mut o = l.n.open(b"/o", From::Table, NEVER).unwrap();
    let path = |name: &str| format!("{long}/{long}/{name}").into_bytes();
    // `/o`, a `/` and the path: 512 octets, and 513.
    let (fits, too_long) = (path("seven77"), path("eight888"));
    let whole = |p: &[u8]| o.path.len() + 1 + p.len();
    assert_eq!((whole(&fits), whole(&too_long)), (512, 513));
    let r = l.n.open(&fits, From::Open(&mut o), NEVER).unwrap();
    assert_eq!(r.path.len(), 512);
    drop(r);
    let sessions = l.p.kept();
    l.c.process.k.take_ops();
    let refused = Some(Failed::Path(Error::TooLong));
    let r = l.n.open(&too_long, From::Open(&mut o), NEVER);
    assert_eq!(r.err(), refused);
    let r = l.n.walk(&too_long, From::Beneath(&mut o), true, NEVER);
    assert_eq!(r.err(), refused);
    let mut ran = 0;
    let r =
        l.n.resolve(&too_long, From::Open(&mut o), true, NEVER, |_, _, _| {
            ran += 1;
            Ok((aspis_names::resolve::Answer::Directory, ()))
        });
    assert_eq!((r.err(), ran), (refused, 0));
    assert_eq!(l.calls(), []);
    assert_eq!(l.p.kept(), sessions);
}

/// The caller's own method, which stops at a link as `walk` does.
#[test]
fn any_method_that_takes_a_path() {
    let mut l = laid();
    let caller = l.c.process.caller();
    let (mut minors, mut sessions) = (Vec::new(), Vec::new());
    let r = l.n.resolve(
        b"/home/up/deep",
        From::Table,
        true,
        NEVER,
        |c, path, opts| {
            let req = methods::open::Request {
                path: Bytes::Borrowed(path),
                interface: directory::ID,
                major: directory::MAJOR,
                min_minor: directory::MINOR,
                unknown_: u(),
            };
            let mut got = c.open(opts, req).map_err(client::refused)?;
            if let Some(s) = got.reply.session {
                let cap = got.caps.take_session(s, &directory::META, 0).unwrap();
                sessions.push(Session::<Thread>::new(&caller, cap, 0));
            }
            minors.push(got.reply.minor);
            match got.reply.result {
                directory::types::Opened::Link(link) => Ok((client::at_link(link)?, false)),
                _ => Ok((aspis_names::resolve::Answer::Directory, true)),
            }
        },
    );
    let (end, got, path) = r.unwrap();
    assert_eq!(
        (end, got, &path[..]),
        (End::Directory, true, &b"/etc/deep"[..])
    );
    assert_eq!(minors, [None, Some(directory::MINOR)]);
    assert_eq!(sessions.len(), 1);
}

/// A session that ended is bound again, but by the next call: this one's
/// failure is the caller's.
#[test]
fn a_session_that_ended() {
    let mut l = laid();
    assert_eq!(l.walk("/etc").1, [ROOT, 0]);
    assert_eq!(l.walk("/tmp").1, [TMP]);
    for (path, again) in [("/etc", &[ROOT, 0][..]), ("/tmp", &[TMP])] {
        l.c.process.k.fault([Fault::Gone]);
        let r = l.n.walk(path.as_bytes(), From::Table, true, NEVER);
        let Err(Failed::Call {
            outcome,
            disposition,
            key,
        }) = r
        else {
            panic!("{r:?}");
        };
        assert_eq!(
            (outcome, disposition),
            (Outcome::Unreachable, Disposition::REBIND)
        );
        let ended = RpcError::SessionEnded(rpc::errors::detail::SessionEnded {
            reason: rpc::types::SessionEnd::UNKNOWN,
            unknown_: u(),
        });
        assert_eq!(key, ended.key());
        l.c.process.k.take_ops();
        // One that its creator gave can't be bound.
        assert_eq!(l.walk(path), is(path, again));
    }
    // Any other failure keeps it.
    l.c.process.k.fault([Fault::TimeOutBefore]);
    let r = l.n.walk(b"/etc", From::Table, true, NEVER);
    assert!(matches!(r, Err(Failed::Call { .. })), "{r:?}");
    l.c.process.k.take_ops();
    assert_eq!(l.walk("/etc").1, [0]);
}

/// Before a node's stored names are read a path leads nowhere yet: the client
/// is told that it may work later, and its session is good then.
#[test]
fn names_that_arent_read_yet() {
    let mut m = Memory::new();
    make_root(&mut m, &stored::directory(0)).unwrap();
    let tree: &'static mut Tree = Box::leak(Box::new(Tree::VACANT));
    tree.start_waiting(5_000);
    let p = Place::over(tree, m);
    let c = p.client(MOST);
    let mut n = known(&c, None, &[prefix("/", 0, true)]).unwrap();
    let r = n.walk(b"/", From::Table, true, NEVER);
    let not_ready =
        directory::errors::Error::NotReady(directory::errors::detail::NotReady { unknown_: u() });
    let later = Failed::Call {
        outcome: Outcome::Refused,
        disposition: Disposition::LATER,
        key: idl_rt::error::AppError::key(&not_ready),
    };
    assert_eq!(r.err(), Some(later));
    let mut start = names_start::Start::new(place::T);
    for _ in 0..5 {
        p.service.borrow_mut().go_on(&mut start, &mut Node);
    }
    assert_eq!(start.due(), None);
    c.process.k.take_ops();
    assert!(n.walk(b"/", From::Table, true, NEVER).is_ok());
    let ops = c.process.k.take_ops();
    let calls = ops.iter().filter(|o| matches!(o, Op::Call(_)));
    assert_eq!(calls.count(), 1, "the same session");
}

/// Who knows the node's authority.
struct Node;

impl names_start::Authority for Node {
    fn node(&mut self) -> Option<Uuid> {
        Some(stored::node())
    }
}

/// One deadline for every call of a resolution, the binds too.
#[test]
fn one_deadline() {
    let mut l = laid();
    let at = l.p.node.now() + 700;
    let until = Until::At(at);
    let r = l.n.walk(b"/home/net/", From::Table, true, until);
    assert_eq!(&r.unwrap().path[..], b"//");
    let calls: Vec<_> = l.c.process.k.take_ops();
    let calls = calls.iter().filter_map(|op| match op {
        Op::Call(s) => Some(s.deadline),
        _ => None,
    });
    let deadlines: Vec<_> = calls.collect();
    assert_eq!(deadlines.len(), 4, "{deadlines:?}");
    assert!(deadlines.iter().all(|d| *d == deadlines[0] && d.is_some()));
    // Once it has passed, nothing is sent.
    let past = Until::At(l.p.node.now().saturating_sub(1));
    let r = l.n.walk(b"/etc", From::Table, true, past);
    assert!(
        matches!(
            r,
            Err(Failed::Call {
                outcome: Outcome::Unreachable,
                ..
            })
        ),
        "{r:?}"
    );
}

/// The module docs say how much room it takes.
#[test]
fn a_namespace_is_small() {
    let size = size_of::<Known>();
    println!("a namespace takes {size} octets");
    assert!(size <= 30 << 10, "{size}");
}

#[test]
fn a_namespace_that_does_not_fit_the_process() {
    let p = Place::new();
    let c = p.client_with(None, None, &[(&directory::META, Some(&["lookup"]))]);
    // An address that is no slot of the process's root.
    let wild = [prefix("/", 0, true), prefix("/wild", 3, true)];
    assert!(known(&c, None, &wild).is_none());
    // None at all: no path has a name, and no call is made.
    let mut n = known(&c, None, &[]).unwrap();
    c.process.k.take_ops();
    let r = n.walk(b"/", From::Table, true, NEVER);
    assert_eq!(r, Err(Failed::Path(Error::NoSuchName)));
    assert!(c.process.k.take_ops().is_empty());
    // Without a systype, a link that needs it leads nowhere.
    let maker = p.client(MOST);
    let mut root = maker.directory(MOST);
    root.link_variant(&"bin", &"bin.$(SYSTYPE)").unwrap();
    let mut n = known(&c, None, &[prefix("/", 0, true)]).unwrap();
    let r = n.walk(b"/bin", From::Table, true, NEVER);
    assert_eq!(r, Err(Failed::Path(Error::UnsetVariable)));

    // Groups that the grant doesn't allow: the bind's refusal comes back.
    let block = Block::decode(page(None, &[prefix("/", 0, true)])).unwrap();
    let slots = Slots::from_self(&block.self_).unwrap();
    let start = Start {
        block,
        slots,
        untyped: Box::leak(Box::new(Pool::new())),
    };
    let more = [Str::Borrowed("lookup"), Str::Borrowed("change")];
    let mut n = Namespace::new(&start, &c.process.caller(), "client", &more).unwrap();
    let r = n.walk(b"/", From::Table, true, NEVER);
    let Err(Failed::Call { outcome, key, .. }) = r else {
        panic!("{r:?}");
    };
    assert_eq!((outcome, key.interface), (Outcome::Refused, rpc::ID));
}
