// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A name service on the fake kernel, and clients that bind it with grants
//! of their own, as a manifest gives them.
//!
//! No loop here waits: the fake kernel answers at once, or stops the test.

use std::{cell::RefCell, rc::Rc};

use aspis_call::{
    grants::Groups,
    limits::Timing,
    server::Issue,
    session::Object,
    stream::{EndReason, StreamEntry},
};
use aspis_interfaces::aspis::{
    base::v1 as base,
    bind::grants::v1::{self as grants, methods as minting},
    collection::v1::{self as collection, methods as listing},
    directory::v1::{self as directory, errors::Error, methods, types},
    lifecycle::v1 as lifecycle,
};
use aspis_names::{
    server::{Directories, LIFECYCLE, LIMITS, Names, Roles, SERVED, WATCHED},
    stored::{Backing, Volatile},
    tree::{DirId, Tree},
};
use aspis_object_id::well_known;
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Caller, NotBound, Parts, Session, Space, Stop, Until, Want,
    ids::Prefix,
    kernel::Kernel as _,
    stream::Pulled,
    testing::{Node, Thread},
};
use idl_rt::{
    cap::Rights,
    channel::{CallOptions, Deadline},
    error::{CallError, Outcome},
    meta::InterfaceMeta,
    view::{Bytes, Seq, Str, Unknown},
    wire::{DecodeCx, Mode, decode_all},
};

pub const NOW: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

/// 1,000 counts a second.
pub const T: Timing = Timing::at(1_000);

/// The action groups of `aspis.directory`, in order.
pub const GROUPS: [&str; 4] = ["lookup", "list", "change", "mount"];
/// All but `mount`, which a manifest gives nobody.
pub const MOST: &[&str] = &["lookup", "list", "change"];

/// The service's own ID, `reserved(0x8004)`.
pub fn service() -> [u8; 32] {
    let id = well_known::reserved(well_known::NAME_SERVICE);
    id.unwrap().octets()
}

pub fn u() -> Unknown<'static> {
    Unknown::default()
}

pub type Chan = Session<'static, Thread>;

/// A process's one thread, and its slots.
pub struct Process {
    pub k: Thread,
    pub space: &'static Space,
    prefix: Prefix,
}

impl Process {
    pub fn new(node: &Node, prefix: Prefix) -> Process {
        let k = node.process();
        // A server's turn is the node's for as long as it lasts.
        let space = Box::leak(Box::new(Space::new(&mut k.slots())));
        Process { k, space, prefix }
    }

    pub fn caller(&self) -> Caller<'static, Thread> {
        Caller {
            kernel: self.k.clone(),
            space: self.space,
            prefix: self.prefix,
            timing: T,
        }
    }
}

/// An interface that a grant allows, with these action groups or with all.
pub type Allows<'g> = (&'static InterfaceMeta, Option<&'g [&'g str]>);

/// `B` is the store that its directories are in.
pub struct Place<B: Backing + 'static = Volatile> {
    pub node: Node,
    pub server: Process,
    pub names: Rc<RefCell<Names<'static, Thread>>>,
    pub service: Rc<RefCell<Directories<'static, 'static, Thread, B>>>,
    /// Who mints the grants, as the root server does.
    root: Process,
    minter: RefCell<grants::Client<Chan>>,
    /// The last grant's number.
    grants: RefCell<u32>,
    /// The server's free slots before any client came.
    free: u64,
    /// The eventcounts of those who watch.
    #[allow(dead_code, reason = "only one of the tests counts them")]
    eventcounts: [CSlot; WATCHED],
}

impl Place {
    /// A service that starts at this count.
    pub fn at(count: u64) -> Place {
        let tree: &'static mut Tree = Box::leak(Box::new(Tree::VACANT));
        tree.start(count);
        Place::over(tree, Volatile)
    }

    pub fn new() -> Place {
        Place::at(5_000)
    }
}

impl<B: Backing + 'static> Place<B> {
    /// A service over this tree, which was read from this store.
    pub fn over(tree: &'static mut Tree, backing: B) -> Place<B> {
        Place::on(Node::new(), tree, |_| backing)
    }

    /// The same on a node that has other servers. `store` makes the backing
    /// for the service's process.
    pub fn on(node: Node, tree: &'static mut Tree, store: impl FnOnce(&Process) -> B) -> Place<B> {
        let server = Process::new(&node, || Some(*b"names000"));
        let k = &server.k;
        let [endpoint, reply] = [1, 2].map(|i| k.slot(i));
        k.endpoint(endpoint);
        k.reply_object(reply);
        let eventcounts: [CSlot; WATCHED] = std::array::from_fn(|i| {
            let at = k.slot(10 + i as u64);
            k.eventcount(at);
            at
        });
        let backing = store(&server);
        let service = Directories::stored(tree, backing, eventcounts, k.clone(), server.space);
        let parts = Parts {
            endpoint,
            reply,
            limits: LIMITS,
            epoch: 0,
            served: &SERVED,
            // No method of these interfaces has a message that long.
            long: None,
        };
        let mut names = Names::start(parts, &server.caller(), Roles).unwrap();
        let root = Process::new(&node, || Some(*b"root0000"));
        let minter = {
            let (core, port) = names.split();
            let made = core.issue_minter(port).unwrap();
            let to = root.space.alloc().unwrap();
            node.give((k, made.cap), (&root.k, to), Rights(15), 0);
            server.space.discard(k, made.cap);
            grants::Client {
                channel: Session::new(&root.caller(), to, grants::MINOR),
            }
        };
        let p = Place {
            free: server.space.available(),
            node,
            names: Rc::new(RefCell::new(names)),
            service: Rc::new(RefCell::new(service)),
            root,
            minter: RefCell::new(minter),
            grants: RefCell::new(0),
            server,
            eventcounts,
        };
        let (names, service) = (p.names.clone(), p.service.clone());
        let mut buf = [0; 960];
        p.node.serve(&p.server.k, endpoint, move || {
            let stop = names.borrow_mut().run(&mut *service.borrow_mut(), &mut buf);
            // The fake's way to say that nothing waits.
            assert_eq!(stop, Stop::Canceled);
        });
        p
    }

    /// Gives a process a grant that has this role and names this object, and
    /// allows these interfaces, with these groups or with all.
    pub fn grant(
        &self,
        to: (&Process, CSlot),
        role: Option<u32>,
        object: Option<[u8; 32]>,
        allows: &[Allows<'_>],
    ) {
        let mut minter = self.minter.borrow_mut();
        let number = self.grants.replace_with(|n| *n + 1) + 1;
        let req = minting::mint::Request {
            number,
            object,
            role,
            label: "client".into(),
            remote: false,
            unknown_: u(),
        };
        let mut got = minter.mint(&NOW, req).unwrap();
        let cap = got.caps.take(got.reply.grant).unwrap();
        for (meta, groups) in allows {
            let names: Option<Vec<Str<'_>>> =
                groups.map(|g| g.iter().map(|n| Str::Borrowed(n)).collect());
            let req = minting::allow::Request {
                number,
                allows: grants::types::Allowed {
                    interface: meta.id,
                    major: meta.major,
                    groups: names.as_deref().map(Seq::Slice),
                    unknown_: u(),
                },
                unknown_: u(),
            };
            minter.allow(&NOW, req).unwrap();
        }
        self.node
            .give((&self.root.k, cap), (&to.0.k, to.1), Rights(15), 0);
        self.root.space.discard(&self.root.k, cap);
    }

    /// A client whose one grant is like that.
    pub fn client_with(
        &self,
        role: Option<u32>,
        object: Option<[u8; 32]>,
        allows: &[Allows<'_>],
    ) -> Client {
        const PREFIXES: [Prefix; 8] = [
            || Some(*b"client01"),
            || Some(*b"client02"),
            || Some(*b"client03"),
            || Some(*b"client04"),
            || Some(*b"client05"),
            || Some(*b"client06"),
            || Some(*b"client07"),
            || Some(*b"client08"),
        ];
        let number = self.grants.borrow().to_owned() as usize;
        let process = Process::new(&self.node, PREFIXES[number]);
        let grant = process.k.slot(1);
        self.grant((&process, grant), role, object, allows);
        Client { process, grant }
    }

    /// A client of `/`, with these groups, that may bind its collection.
    pub fn client(&self, groups: &[&str]) -> Client {
        let allows = [(&directory::META, Some(groups)), (&collection::META, None)];
        self.client_with(None, None, &allows)
    }

    /// The root server's session, to ask whether the service still takes calls.
    #[allow(dead_code, reason = "as `eventcounts`")]
    pub fn lifecycle(&self) -> lifecycle::Client<Chan> {
        let issue = Issue {
            served: LIFECYCLE,
            groups: Groups::All,
            object: Object::Unnamed,
            label: "root server",
        };
        let mut names = self.names.borrow_mut();
        let (core, port) = names.split();
        let payer = core.open_account().unwrap();
        let made = core.issue(payer, issue, port).unwrap();
        // It has an account for one such session, and no more.
        assert!(core.open_account().is_none());
        let (from, root) = (&self.server, &self.root);
        let to = root.space.alloc().unwrap();
        self.node
            .give((&from.k, made.cap), (&root.k, to), Rights(15), 0);
        from.space.discard(&from.k, made.cap);
        lifecycle::Client {
            channel: Session::new(&root.caller(), to, lifecycle::MINOR),
        }
    }

    pub fn streams(&self) -> usize {
        self.names.borrow_mut().split().0.streams().len()
    }

    pub fn free_watches(&self) -> usize {
        self.service.borrow().free_watches()
    }

    /// The server has every slot back, but for those that it keeps now: one
    /// for each session, grant, stream and kept answer's capability.
    pub fn kept(&self) -> u64 {
        self.free - self.server.space.available()
    }

    /// How often each watcher was woken, in all.
    #[allow(dead_code, reason = "as `eventcounts`")]
    pub fn bells(&self) -> impl Fn() -> u64 + 'static {
        let (k, eventcounts) = (self.server.k.clone(), self.eventcounts);
        move || eventcounts.iter().map(|e| k.count(*e).unwrap()).sum()
    }

    /// How many entries the root has.
    pub fn entries(&self) -> u32 {
        self.service.borrow().tree().len(DirId::ROOT).unwrap()
    }
}

/// A client's process, with one grant.
pub struct Client {
    pub process: Process,
    grant: CSlot,
}

impl Client {
    pub fn bind_as(
        &self,
        interface: &'static InterfaceMeta,
        object: Option<[u8; 32]>,
        groups: Option<&[&str]>,
    ) -> Result<Chan, &'static str> {
        let names: Option<Vec<Str<'_>>> =
            groups.map(|g| g.iter().map(|n| Str::Borrowed(n)).collect());
        let want = Want {
            object,
            groups: names.as_deref(),
            ..Want::all(interface, "client")
        };
        let caller = self.process.caller();
        let mut b = Binder::new(&caller, self.grant);
        match b.bind(&want, Until::Never) {
            Ok(s) => Ok(s),
            Err(NotBound::Call(e)) => {
                let name = e.rpc().and_then(|e| e.name()).unwrap();
                let failed = name == "internal";
                let want = if failed {
                    Outcome::Failed
                } else {
                    Outcome::Refused
                };
                assert_eq!(e.outcome, want, "{name}");
                Err(name)
            }
            Err(e) => panic!("{e:?}"),
        }
    }

    /// A session of the grant's directory, with these groups.
    pub fn directory(&self, groups: &[&str]) -> Dir {
        let s = self.bind_as(&directory::META, None, Some(groups)).unwrap();
        self.dir(s)
    }

    pub fn dir(&self, channel: Chan) -> Dir {
        Dir {
            of: directory::Client { channel },
            caller: self.process.caller(),
            id: None,
        }
    }

    pub fn collection(&self) -> List {
        let s = self.bind_as(&collection::META, None, None).unwrap();
        List {
            of: collection::Client { channel: s },
        }
    }

    pub fn base(&self) -> base::Client<Chan> {
        let s = self.bind_as(&base::META, Some(service()), None).unwrap();
        base::Client { channel: s }
    }
}

/// An error by its name, with what it counts.
pub type Says = String;

pub fn says(e: CallError<'_, Error<'_>>) -> Says {
    // Whatever this service refuses, it did nothing. Only of a store that
    // failed is that not said.
    let failed = e
        .app()
        .is_some_and(|e| matches!(e, Error::StorageFailed(_)));
    assert_eq!(e.outcome == Outcome::Refused, !failed, "{e:?}");
    let of = |in_to: bool| if in_to { " of to" } else { "" };
    match e.app() {
        Some(e) => {
            let name = e.name().unwrap();
            match e {
                Error::NoSuchEntry(d) => format!("{name} {}{}", d.consumed, of(d.in_to)),
                Error::NotADirectory(d) => format!("{name} {}{}", d.consumed, of(d.in_to)),
                Error::LimitReached(d) => format!("{name} {}", d.maximum),
                _ => name.into(),
            }
        }
        None => e.rpc().and_then(|e| e.name()).unwrap().into(),
    }
}

/// Where a walk or an open ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum At {
    /// One that is volatile.
    Directory,
    /// One that is stored.
    Stored([u8; 32]),
    Object([u8; 32]),
    /// The kind, the target and the octets that are done.
    Link(u8, Vec<u8>, u16),
}

fn at_link(l: &types::AtLink<'_>) -> At {
    At::Link(l.kind.0, l.target.to_vec(), l.consumed)
}

/// A client's session of a directory.
pub struct Dir {
    pub of: directory::Client<Chan>,
    caller: Caller<'static, Thread>,
    /// Its ID, where `open` gave one: that of a stored one.
    #[allow(dead_code, reason = "as `eventcounts`")]
    pub id: Option<[u8; 32]>,
}

fn octets(s: &(impl AsRef<[u8]> + ?Sized)) -> Bytes<'_> {
    Bytes::Borrowed(s.as_ref())
}

/// A method that answers with nothing.
macro_rules! plain {
    ($f:ident($($a:ident: $t:ty),*) = { $($field:ident: $v:expr),* }) => {
        pub fn $f(&mut self, $($a: $t),*) -> Result<(), Says> {
            let req = methods::$f::Request { $($field: $v,)* unknown_: u() };
            self.of.$f(&NOW, req).map(|_| ()).map_err(says)
        }
    };
}

/// A name, a path or a target.
type O<'o> = &'o dyn AsRef<[u8]>;

impl Dir {
    pub fn walk(&mut self, path: impl AsRef<[u8]>) -> Result<At, Says> {
        let req = methods::walk::Request {
            path: octets(&path),
            unknown_: u(),
        };
        match self.of.walk(&NOW, req).map_err(says)?.result {
            types::Walked::Entry(e) => {
                assert_eq!(e.kind.0, if e.directory { 2 } else { 1 });
                Ok(match (e.directory, e.object) {
                    (true, None) => At::Directory,
                    (true, Some(id)) => At::Stored(id),
                    (false, id) => At::Object(id.unwrap()),
                })
            }
            types::Walked::Link(l) => Ok(at_link(&l)),
            other => panic!("{other:?}"),
        }
    }

    /// Asks `open` for an interface.
    pub fn open_as(
        &mut self,
        path: impl AsRef<[u8]>,
        interface: [u8; 32],
        major: u16,
        min_minor: u16,
    ) -> Result<Result<Dir, At>, Says> {
        let req = methods::open::Request {
            path: octets(&path),
            interface,
            major,
            min_minor,
            unknown_: u(),
        };
        let mut got = self.of.open(&NOW, req).map_err(says)?;
        let r = got.reply;
        match r.result {
            types::Opened::Directory(h) => {
                assert_eq!(r.minor, Some(directory::MINOR));
                let cap = got
                    .caps
                    .take_session(r.session.unwrap(), &directory::META, 0);
                let channel = Session::new(&self.caller, cap.unwrap(), 0);
                Ok(Ok(Dir {
                    of: directory::Client { channel },
                    caller: self.caller.clone(),
                    id: h.object,
                }))
            }
            types::Opened::Link(l) => {
                assert!(r.session.is_none() && r.minor.is_none());
                Ok(Err(at_link(&l)))
            }
            other => panic!("{other:?}"),
        }
    }

    pub fn open(&mut self, path: impl AsRef<[u8]>) -> Result<Dir, Says> {
        let r = self.open_as(path, directory::ID, directory::MAJOR, 0)?;
        Ok(r.unwrap_or_else(|at| panic!("{at:?}")))
    }

    pub fn list(
        &mut self,
        path: impl AsRef<[u8]>,
        min_minor: u16,
    ) -> Result<Result<List, At>, Says> {
        let req = methods::open_collection::Request {
            path: octets(&path),
            min_minor,
            unknown_: u(),
        };
        let mut got = self.of.open_collection(&NOW, req).map_err(says)?;
        let r = got.reply;
        match r.result {
            types::Opened::Directory(_) => {
                assert_eq!(r.minor, Some(collection::MINOR));
                let cap = got
                    .caps
                    .take_session(r.session.unwrap(), &collection::META, 0);
                let channel = Session::new(&self.caller, cap.unwrap(), 0);
                Ok(Ok(List {
                    of: collection::Client { channel },
                }))
            }
            types::Opened::Link(l) => {
                assert!(r.session.is_none() && r.minor.is_none());
                Ok(Err(at_link(&l)))
            }
            other => panic!("{other:?}"),
        }
    }

    pub fn collection(&mut self, path: impl AsRef<[u8]>) -> Result<List, Says> {
        let r = self.list(path, 0)?;
        Ok(r.unwrap_or_else(|at| panic!("{at:?}")))
    }

    /// `link` for a client that waits so long and no longer.
    #[allow(dead_code, reason = "as `eventcounts`")]
    pub fn link_within(
        &mut self,
        ms: u64,
        name: O<'_>,
        object: [u8; 32],
    ) -> Result<(), &'static str> {
        let req = methods::link::Request {
            name: Bytes::Borrowed(name.as_ref()),
            object,
            unknown_: u(),
        };
        let until = Until::At(self.caller.kernel.now() + ms);
        let by = CallOptions::new(until.deadline());
        let r = self.of.link(&by, req).map(drop);
        r.map_err(|e| e.rpc().and_then(|e| e.name()).unwrap())
    }

    plain!(link(name: O<'_>, object: [u8; 32]) = {
        name: Bytes::Borrowed(name.as_ref()), object: object
    });
    plain!(link_symbolic(name: O<'_>, target: O<'_>) = {
        name: Bytes::Borrowed(name.as_ref()), target: Bytes::Borrowed(target.as_ref())
    });
    plain!(link_variant(name: O<'_>, target: O<'_>) = {
        name: Bytes::Borrowed(name.as_ref()), target: Bytes::Borrowed(target.as_ref())
    });
    plain!(make_directory(name: O<'_>) = { name: Bytes::Borrowed(name.as_ref()) });
    plain!(unlink(name: O<'_>, directory: bool) = {
        name: Bytes::Borrowed(name.as_ref()), directory: directory
    });
    plain!(rename(from: O<'_>, to: O<'_>) = {
        from: Bytes::Borrowed(from.as_ref()), to: Bytes::Borrowed(to.as_ref())
    });
    plain!(mount(name: O<'_>, object: [u8; 32]) = {
        name: Bytes::Borrowed(name.as_ref()), object: object
    });
}

/// A client's session of a directory's collection.
pub struct List {
    pub of: collection::Client<Chan>,
}

/// A member: its key, its kind, and whether it is gone.
pub type Member = (String, u8, bool);

pub fn text(key: &[u8]) -> String {
    String::from_utf8_lossy(key).into_owned()
}

impl List {
    /// A page: its names, whether there are more, and the position.
    pub fn page(
        &mut self,
        after_key: Option<&str>,
        limit: Option<u32>,
    ) -> Result<(Vec<String>, bool, u64), &'static str> {
        let req = listing::list::Request {
            after_key: after_key.map(octets),
            limit,
            unknown_: u(),
        };
        match self.of.list(&NOW, req) {
            Ok(r) => {
                let names = r.rows.iter().map(|r| text(&r.key)).collect();
                Ok((names, r.more, r.position))
            }
            Err(e) => Err(e.rpc().and_then(|e| e.name()).unwrap()),
        }
    }

    /// Opens a stream, and gives its ID and where it starts.
    pub fn watch(&mut self, after: Option<u64>) -> Result<(u32, u64), Says> {
        let req = listing::watch::Request {
            after,
            unknown_: u(),
        };
        match self.of.watch(&NOW, req) {
            Ok(o) => Ok((o.id, o.start)),
            Err(e) => {
                let outcome = e.outcome;
                let e = e.rpc().unwrap();
                let name = e.name().unwrap();
                assert_eq!(outcome == Outcome::Refused, name != "internal");
                Err(match e {
                    idl_rt::error::RpcError::StreamExpired(d) => {
                        format!("{name} {}", d.oldest.unwrap())
                    }
                    _ => name.into(),
                })
            }
        }
    }

    /// One pull after a position, which goes on to the last one it gives.
    pub fn pull(&mut self, stream: u32, after: &mut u64) -> Result<Vec<Member>, EndReason> {
        let s = &mut self.of.channel;
        match s
            .stream_next(stream, *after, 16, Deadline::Inherit)
            .unwrap()
        {
            Pulled::Batch(b) => {
                *after = b.last_position().unwrap_or(*after);
                Ok(members(b.iter()))
            }
            Pulled::End(e) => Err(e.reason),
        }
    }

    /// Pulls until there is nothing more.
    pub fn drain(&mut self, stream: u32, after: &mut u64) -> Result<Vec<Member>, EndReason> {
        let mut all = Vec::new();
        // Each pull but the last goes on, and a directory has 512 rows.
        for _ in 0..600 {
            let before = *after;
            all.extend(self.pull(stream, after)?);
            if *after == before {
                return Ok(all);
            }
        }
        panic!("a stream that never ends");
    }
}

/// The members in a batch. A bookmark is none.
pub fn members<'b>(entries: impl Iterator<Item = StreamEntry<'b>>) -> Vec<Member> {
    let of = |e| match e {
        StreamEntry::Item { item, .. } => {
            let mut cx = DecodeCx::new(0, Mode::Strict, 0);
            let c = decode_all(item, &mut cx, collection::types::Change::decode).unwrap();
            Some((text(&c.key), c.kind.0, c.gone))
        }
        _ => None,
    };
    entries.filter_map(of).collect()
}
