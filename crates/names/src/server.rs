// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The name service as a server: `aspis.directory/1` and
//! `aspis.collection/1` on each directory of a [`Tree`], and `aspis.base/1`
//! on the service's own object, node service `0x8004` (ADR 0078, rule 3; ADR
//! 0079). The root server asks it on `aspis.lifecycle/1` whether it still
//! takes calls (ADR 0082, rule 7), and nobody can bind that.
//!
//! # What a session is on
//!
//! - **A directory,** by its number in the tree ([`Object::Local`]). Once it
//!   is removed, each call on a session of it is refused with
//!   `no_such_object`.
//! - **The service itself,** `0x8004`, which serves `aspis.base` alone.
//!
//! A bind that names no object gets a root: `/`, or `//` where its grant has
//! the role [`NETWORK_ROLE`] ([`Roles`]). Every other directory is reached by
//! `open` and `open_collection`, on a session of one above it.
//!
//! **A volatile directory has no ID** (ADR 0078, rule 11), so it serves its
//! collection on a session, and no `aspis.base` (ADR 0050, rule 7). **A
//! stored one has,** and every answer about it gives it. It has the same
//! three interfaces as any object with an ID (ADR 0014, rule 5), by a bind
//! that names it. That takes a grant that names it too. A grant for `/` is
//! enough for `/` alone, whose ID may also be the node's own `0xf001`.
//!
//! # Stored directories
//!
//! [`Directories::stored`] takes the store. A change is in it before anybody
//! is told: not the caller, and none of those who watch.
//!
//! - A directory that is damaged, or whose storage failed, answers so to each
//!   method of `aspis.directory`. `aspis.collection` has no error for it, so
//!   its methods answer `internal`, and its streams end. `aspis.base` says
//!   what it is, without its attributes.
//! - When a change ends without anybody knowing what is stored, those who
//!   watch its directories are woken, to find their streams at an end. Then
//!   the program ends too, once its client is answered
//!   ([`Directories::must_end`]), and its next run reads what is true.
//! - A change that the store had no time for wasn't made: `not_ready`.
//!
//! # Before the directories are read
//!
//! The service serves from its start, while [`Start`] finds and reads what is
//! stored, between calls. Until then:
//!
//! | A call | Its answer |
//! |---|---|
//! | A bind of `/` without an ID, `//`, the service itself, `alive` | As ever. The session is good afterward |
//! | A bind by any other ID that the grant lets the client ask for | `overloaded`, with a time to try again, whether or not there is such a directory. `no_such_object` would say that it is gone |
//! | A bind by a root directory's `0xf001`, while the node has no authority | `no_such_object`: nobody has that ID yet (ADR 0050, rule 6) |
//! | Any method of `aspis.directory` on `/` | `not_ready` |
//! | `list` and `watch` on `/` | `overloaded`, with a time to try again |
//!
//! # A session that rests on somebody's right
//!
//! A server that checks people (`aspis-checked-names`) gives them sessions on a directory's
//! ID ([`Object::Id`]) and not on its number. The policy decision point knows
//! directories by their IDs, and the root by the node's own `0xf001`. Such a
//! session differs in this:
//!
//! - **It goes down one name at a time.** A path that leads through a directory
//!   is answered with `elsewhere`: that directory, and how much of the path is
//!   done. The client opens that much and goes on from there
//!   (`client::Namespace` does), and the new session is asked about at its
//!   first use. So every directory on the way is checked (ADR 0078, rule 6),
//!   and none is looked into for somebody who may not.
//! - `rename` takes no path of more than one name: `method_not_granted`.
//! - What it opens is of the same kind.
//! - The root is `0xf001` to it, and never the ID that it is stored under.
//!
//! # Nobody gains by `open`
//!
//! - A session from `open` has the caller's own action groups.
//! - `open` serves `aspis.directory` alone, and refuses anything else before
//!   it looks at the path. Otherwise a client that may only look names up
//!   could list them, or could describe without a grant for it.
//! - A session from `open_collection`, which has a group of its own, may read
//!   the collection and nothing else.
//! - Every way below the session's own directory needs the group `lookup`, for
//!   `open_collection` and `rename` too (ADR 0078, rule 6). Whoever may only
//!   list, or only change, does that in the one directory.
//! - **What is opened on a lent session ends with the loan.** A client may lend
//!   its session with a copy (`session_dup`), as the desktop manager does for
//!   each program in a window. Every session from `open` and `open_collection`
//!   on that copy, and on what was opened through it, ends when the copy is
//!   closed ([`Host::issue_within`]).
//!
//! # When a directory is removed
//!
//! The runtime lets a method end only the streams of its own session. So the
//! streams of other clients on the directory are woken, and each ends with
//! `closed` at its next pull. A client that doesn't pull keeps its place
//! until the stream has been idle for a minute.
//!
//! # What it doesn't do yet
//!
//! - `//` is empty and takes no change, whatever a grant says: the node has
//!   no realm.
//! - `mount` is refused, until C39 (ADR 0078, rule 12). So no walk leads to
//!   another manager, and no answer is `elsewhere`.
//! - A client that may change a directory can fill the table for everybody.
//!   Each such client is in the boot manifest.

use aspis_call::{
    authorize::{Authorizer, Bootstrap, Decision, Denied, Objects},
    grants::{Grant, Groups},
    limits::{Bound, Limits, Served, Table},
    server::{Host, Issue, Service},
    session::{Limit, NotMade, Object, Session},
    stream::{BatchWriter, EndReason},
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::{
    base::v1 as base,
    bind::v1::methods::bind,
    collection::v1::{self as collection, methods as listing},
    directory::v1::{
        self as directory,
        errors::{Error, detail as own},
        methods, types,
    },
    lifecycle::v1 as lifecycle,
};
use aspis_manager::{
    feed::{self, Cookie, MemberKind, NotOpened, Page, Signal, Watched},
    registry::{Base, Info, Presents, Type},
};
use aspis_object_id::{ObjectId, well_known};
use aspis_rt::slots::CSlot;
use aspis_session::{Kernel, Rt, Server, Space, Turn, lifecycle::Idle};
use idl_rt::{
    cap::{CapArg, Rights},
    channel::{Ctx, Fail, Request, Responder},
    error::{LocalError, Outcome, RpcError},
    rpc::v1::{
        errors::detail as rpc,
        types::{LimitKind, VersionRange},
    },
    view::{Bytes, Seq, Unknown},
    wire::{Opened, Writer},
};

use crate::{
    name::{components, is_walk_path},
    services::{NAME, Services, Wanted},
    start::{Authority, Start, Told},
    stored::{Backing, Search, Volatile},
    tree::{Changed, Changes, DirId, Found, Refused, Tree, Walked},
};

/// Directories that are watched at one time. Each has a readiness eventcount
/// of its own. There are as many as all grants may have streams ([`LIMITS`]),
/// so no client can keep another from watching. The one session that no bind
/// makes is the root server's, on [`LIFECYCLE`], which has no stream.
pub const WATCHED: usize = 16;

const _: () = assert!(
    WATCHED >= LIMITS.grants as usize * LIMITS.streams.max as usize && LIMITS.issued == 1,
    "a client could find every slot taken by others"
);

/// The role of a grant that binds `//`. One without a role binds `/`. No
/// other but [`TRUSTED_ROLE`] means anything.
pub const NETWORK_ROLE: u32 = 1;
/// The role of a grant that binds `/` as one without a role does. A server that
/// checks people lets nobody else but this one and [`NETWORK_ROLE`] in without
/// a token: it is for the servers that the policy decision point needs itself.
pub const TRUSTED_ROLE: u32 = 2;

/// When a client may try again that came before the directories were read, or
/// whose change the store had no time for: after 2 s, in nanoseconds.
pub const TRY_AGAIN_NS: u64 = 2_000_000_000;

/// The interfaces, by their places in [`SERVED`].
const DIRECTORY: u8 = 0;
const COLLECTION: u8 = 1;
const BASE: u8 = 2;
/// The root server's alone. It has nothing to finish, since no name is stored
/// ([`Idle`]).
pub const LIFECYCLE: u8 = 3;

/// What the name service serves.
pub static SERVED: [Served; 4] = [
    Served {
        meta: &directory::META,
        highest_minor: directory::MINOR,
    },
    Served {
        meta: &collection::META,
        highest_minor: collection::MINOR,
    },
    Served {
        meta: &base::META,
        highest_minor: base::MINOR,
    },
    Served {
        meta: &lifecycle::META,
        highest_minor: lifecycle::MINOR,
    },
];

/// Its limits, for eight grants and the root server's session.
pub const LIMITS: Limits = Limits {
    slots: 128,
    runtime_slots: 32,
    grants: 8,
    issued: 1,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 4 },
    // One to follow a directory, and one to read another meanwhile.
    streams: Bound { floor: 1, max: 2 },
    // Ten accounts: 20 cells are floors, and ten are shared.
    cells: Table {
        total: 30,
        floor: 2,
        max: 8,
    },
    // No interface here has a one-way method.
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 4,
    cells_per_badge: 6,
    marks_per_badge: 0,
    streams_per_session: 2,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The server with the tables that [`LIMITS`] needs, which is at most 64 KiB.
/// It serves a [`Directories`]. `A` decides binds.
pub type Names<'s, K = Rt, A = Roles> = Server<'s, K, A, 8, 10, 72, 20, 30, 0>;

/// The name service's ID, on every node.
pub fn service() -> [u8; 32] {
    well_known::reserved(well_known::NAME_SERVICE)
        .map(|id| id.octets())
        .unwrap_or_default()
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

// ---- Binds --------------------------------------------------------------

/// What `aspis.base` says of an object, worked out for one request.
struct Described {
    /// None if there is no such object, or if it has no ID.
    object: Option<[u8; 32]>,
    /// It is a directory.
    directory: bool,
    /// The octets of its attributes, for a directory that can be used.
    attributes: Option<[u8; ATTRIBUTES]>,
}

/// How many octets [`attributes`] takes.
const ATTRIBUTES: usize = 4;

/// A directory's attributes, as `object directory` in its interface has them:
/// a struct with no field yet, which is its tail alone.
fn attributes() -> Option<[u8; ATTRIBUTES]> {
    let mut octets = [0; ATTRIBUTES];
    let mut w = Writer::new(&mut octets);
    w.tail().and_then(|t| t.finish(&mut w)).ok()?;
    (w.len() == ATTRIBUTES).then_some(octets)
}

impl Described {
    fn new<const E: usize, const D: usize, const L: usize, const S: usize>(
        tree: &Tree<E, D, L, S>,
        object: &Object,
    ) -> Described {
        let service = service();
        if *object == Object::Id(service) {
            return Described {
                object: Some(service),
                directory: false,
                attributes: None,
            };
        }
        let dir = directory_of(tree, object);
        Described {
            object: if is_somebodys(object) {
                public_id(tree, dir)
            } else {
                tree.id(dir)
            },
            directory: true,
            attributes: tree.len(dir).and_then(|_| attributes()),
        }
    }
}

impl Presents for Described {
    fn info(&self, _: &Object) -> Option<Info<'_>> {
        const fn version(meta: &Served) -> base::types::InterfaceVersion {
            base::types::InterfaceVersion {
                interface: meta.meta.id,
                major: meta.meta.major,
                highest_minor: meta.highest_minor,
            }
        }
        static INTERFACES: [base::types::InterfaceVersion; 3] = {
            let [directory, collection, base, _] = &SERVED;
            [version(base), version(collection), version(directory)]
        };
        let [base, ..] = &INTERFACES;
        self.object.map(|object| Info {
            object,
            ty: self.directory.then(|| Type {
                id: well_known::directory_type().octets(),
                attributes: self.attributes.as_ref().map(|a| &a[..]),
            }),
            publisher: None,
            catalog_entry: None,
            interfaces: if self.directory {
                &INTERFACES
            } else {
                core::slice::from_ref(base)
            },
        })
    }
}

/// The objects a bind may name: the service itself, and each directory that
/// is stored. What names none is a root, and [`Roles`] says which.
///
/// Until the directories are read nobody knows which there are. So any other
/// ID comes back as an [`Object::Id`], which [`Roles`] refuses for now. When
/// they never will be, it is the directory that isn't there, [`DirId::NONE`],
/// which it refuses for good.
impl<K, B> Objects for Directories<'_, '_, K, B> {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        match object {
            None => Some(Object::Unnamed),
            Some(id) if *id == service() => Some(Object::Id(*id)),
            Some(_) if self.tree.has_given_up() => Some(DirId::NONE.into()),
            Some(id) if !self.tree.is_ready() => {
                let nobodys = self.tree.authority().is_none() && is_a_root(id);
                (!nobodys).then_some(Object::Id(*id))
            }
            Some(id) => self.tree.find(id).map(Object::from),
        }
    }
}

/// Whether an ID is the well-known one of some node's root directory.
pub fn is_a_root(id: &[u8; 32]) -> bool {
    let id = ObjectId::from_octets(*id);
    well_known::root_directory(id.authority()) == Some(id)
}

/// Decides binds: [`Bootstrap`] checks one against its grant, and this gives
/// it its object (module docs). It refuses every other pair of an object and
/// an interface, whatever the grant allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Roles;

impl Authorizer for Roles {
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied> {
        let d = Bootstrap.authorize(grant, req, served, objects)?;
        let role = grant.role.filter(|role| *role != TRUSTED_ROLE);
        let object = match (d.object, d.served, role) {
            // The service, which is no directory.
            (Object::Id(id), BASE, _) if id == service() => Some(d.object),
            // Any other ID, before the directories are read. A grant for `/`
            // may name it by its own, and one for `//` binds nothing by an ID.
            (Object::Id(id), _, role)
                if id != service() && (grant.object.is_some() || role.is_none()) =>
            {
                return Err(Denied::Later(overloaded(), TRY_AGAIN_NS));
            }
            // The same, when they will never be read.
            (Object::Local(n), _, role)
                if n == DirId::NONE.raw() && (grant.object.is_some() || role.is_none()) =>
            {
                return Err(Denied::Error(internal()));
            }
            // A stored directory, whose ID the grant names. A grant that names
            // none is for a root, and what is below that takes a session and
            // the right to look up.
            (Object::Local(_), ..) if grant.object.is_some() => Some(d.object),
            (Object::Local(n), _, None) if n == DirId::ROOT.raw() => Some(d.object),
            (Object::Unnamed, DIRECTORY | COLLECTION, None) => Some(DirId::ROOT.into()),
            (Object::Unnamed, DIRECTORY | COLLECTION, Some(NETWORK_ROLE)) => {
                Some(DirId::NETWORK.into())
            }
            _ => None,
        };
        // As `Bootstrap` answers what is outside a grant: only a holder whose
        // grant names the object is told that there is one.
        let object = object.ok_or_else(|| {
            Denied::Error(match grant.object {
                None => no_such_object(),
                Some(_) => RpcError::BindRefused(rpc::BindRefused {
                    acr_values: None,
                    max_age: None,
                    unknown_: u(),
                }),
            })
        })?;
        Ok(Decision { object, ..d })
    }
}

impl From<DirId> for Object {
    fn from(d: DirId) -> Object {
        Object::Local(d.raw())
    }
}

/// The directory of a session. Whatever is none of the tree's makes a number
/// that isn't there.
fn directory_of<const E: usize, const D: usize, const L: usize, const S: usize>(
    tree: &Tree<E, D, L, S>,
    object: &Object,
) -> DirId {
    match object {
        Object::Local(n) => DirId::from_raw(*n),
        Object::Id(id) => tree.find(id).unwrap_or(DirId::NONE),
        Object::Unnamed => DirId::NONE,
    }
}

/// Whether a session rests on somebody's right (module docs).
const fn is_somebodys(object: &Object) -> bool {
    matches!(object, Object::Id(_))
}

/// The ID that a directory has for everybody outside: its own, and for the root
/// the node's `0xf001`. None for a volatile one, or for the root of a node
/// without an authority.
fn public_id<const E: usize, const D: usize, const L: usize, const S: usize>(
    tree: &Tree<E, D, L, S>,
    dir: DirId,
) -> Option<[u8; 32]> {
    let own = tree.id(dir)?;
    if dir == DirId::ROOT {
        return well_known::root_directory(tree.authority()?).map(|id| id.octets());
    }
    Some(own)
}

// ---- Whoever has to know where the directories are ------------------------

/// A stored directory, as [`Follow`] hears of it. Its IDs are those for
/// everybody outside: the root is the node's `0xf001`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stored {
    pub id: [u8; 32],
    /// What it is in. None for the root.
    pub parent: Option<[u8; 32]>,
    /// It can be used: what is stored of it was read, and no change of it is
    /// in doubt.
    pub usable: bool,
}

/// Hears where the stored directories are: once they are read, and with each
/// change, after it is stored and before anybody else is told of it, its client
/// among them.
pub trait Follow: core::fmt::Debug {
    /// All of them, as they are now.
    fn follow(&self, all: &mut dyn Iterator<Item = Stored>);
}

// ---- Errors ---------------------------------------------------------------

fn no_such_object() -> RpcError<'static> {
    RpcError::NoSuchObject(rpc::NoSuchObject { unknown_: u() })
}

fn overloaded() -> RpcError<'static> {
    RpcError::Overloaded(rpc::Overloaded { unknown_: u() })
}

fn internal() -> RpcError<'static> {
    RpcError::Internal(rpc::Internal { unknown_: u() })
}

fn not_granted() -> RpcError<'static> {
    RpcError::MethodNotGranted(rpc::MethodNotGranted { unknown_: u() })
}

/// One of the interface's own errors.
macro_rules! own {
    ($e:ident $(, $f:ident: $v:expr)*) => {
        Fail::app(Error::$e(own::$e {
            $($f: $v,)*
            unknown_: u(),
        }))
    };
}

fn fail<'a>(r: Refused) -> Fail<'a, Error<'a>> {
    // A path has at most 512 octets, and a table at most 512 rows.
    match r {
        Refused::Gone => Fail::rpc(no_such_object()),
        Refused::NoSuchEntry { consumed, in_to } => {
            own!(NoSuchEntry, consumed: consumed as u16, in_to: in_to)
        }
        Refused::NotADirectory { consumed, in_to } => {
            own!(NotADirectory, consumed: consumed as u16, in_to: in_to)
        }
        Refused::InvalidPath => own!(InvalidPath),
        Refused::EntryExists => own!(EntryExists),
        Refused::NotEmpty => own!(NotEmpty),
        Refused::IsADirectory => own!(IsADirectory),
        Refused::Full => own!(DirectoryFull),
        Refused::InsideItself => own!(InsideItself),
        Refused::UnknownVariable => own!(UnknownVariable),
        Refused::Fixed => own!(NotSupported),
        Refused::NotStorable => own!(NotStorable),
        Refused::Damaged => own!(Damaged),
        Refused::StorageFailed => own!(StorageFailed),
        Refused::NotReady => own!(NotReady).after(TRY_AGAIN_NS),
        Refused::Limit { maximum } => own!(LimitReached, maximum: maximum as u32),
    }
}

/// The same where the interface has no errors of its own.
fn fail_plainly<'a, E>(r: Refused) -> Fail<'a, E> {
    match r {
        Refused::Gone => Fail::rpc(no_such_object()),
        Refused::NotReady => Fail::rpc(overloaded()).after(TRY_AGAIN_NS),
        _ => Fail::rpc(internal()),
    }
}

/// Refuses a version that isn't served, and lists what is.
fn version<'a>(
    s: &Served,
    list: &'static [VersionRange],
    major: u16,
    min_minor: u16,
) -> Result<(), Fail<'a, Error<'a>>> {
    if s.meta.major == major && min_minor <= s.highest_minor {
        return Ok(());
    }
    Err(Fail::rpc(RpcError::VersionUnsupported(
        rpc::VersionUnsupported {
            served: Seq::Slice(list),
            unknown_: u(),
        },
    )))
}

static DIRECTORY_VERSIONS: [VersionRange; 1] = [VersionRange {
    major: directory::MAJOR,
    highest_minor: directory::MINOR,
}];
static COLLECTION_VERSIONS: [VersionRange; 1] = [VersionRange {
    major: collection::MAJOR,
    highest_minor: collection::MINOR,
}];

// ---- The service ------------------------------------------------------------

/// Copies the readiness eventcounts, and advances them.
#[derive(Debug)]
struct Bells<'s, K> {
    kernel: K,
    space: &'s Space,
}

impl<K: Kernel> Signal for Bells<'_, K> {
    type Cap = CSlot;

    fn copy(&self, eventcount: &CSlot) -> Result<CSlot, LocalError> {
        let to = self.space.alloc().ok_or(LocalError {
            outcome: Outcome::Refused,
            error: internal(),
        })?;
        let rights = Rights::READ.union(Rights::WRITE);
        match self.kernel.copy(*eventcount, to, rights) {
            Ok(()) => Ok(to),
            Err(e) => {
                self.space.discard(&self.kernel, to);
                Err(e)
            }
        }
    }

    fn advance(&self, eventcount: &CSlot) {
        let ok = self.kernel.advance(*eventcount);
        debug_assert!(ok, "a readiness eventcount is gone");
    }
}

/// The directories, as [`Names`] serves them (module docs). `B` is the store
/// that they are in.
#[derive(Debug)]
pub struct Directories<'t, 's, K, B = Volatile> {
    tree: &'t mut Tree,
    backing: B,
    watched: Watched<CSlot, WATCHED>,
    bells: Bells<'s, K>,
    /// The answer of the last `list`, while it is written.
    page: Page,
    /// A directory that couldn't be read can be now, by the next run.
    again: bool,
    follower: Option<&'t dyn Follow>,
    services: Services,
    /// What came of it, until somebody logs it.
    filled: Option<Result<(), Refused>>,
    /// A client has called a method, and has its answer after this turn.
    #[cfg(feature = "kept")]
    called: bool,
}

impl<'t, 's, K: Kernel> Directories<'t, 's, K> {
    /// Over a volatile tree. The rest is as for
    /// [`stored`](Directories::stored).
    pub fn new(
        tree: &'t mut Tree,
        eventcounts: [CSlot; WATCHED],
        kernel: K,
        space: &'s Space,
    ) -> Self {
        Directories::stored(tree, Volatile, eventcounts, kernel, space)
    }
}

impl<'t, 's, K: Kernel, B: Backing> Directories<'t, 's, K, B> {
    /// Over a tree that has started, and the store that it was read from. The
    /// eventcounts are its own for as long as it lasts, with read and write:
    /// the program makes them once, since their memory never comes back.
    /// `kernel` and `space` are the server thread's.
    pub fn stored(
        tree: &'t mut Tree,
        backing: B,
        eventcounts: [CSlot; WATCHED],
        kernel: K,
        space: &'s Space,
    ) -> Self {
        Directories {
            tree,
            backing,
            watched: Watched::new(eventcounts),
            bells: Bells { kernel, space },
            page: Page::new(),
            again: false,
            follower: None,
            services: Services::NONE,
            filled: None,
            #[cfg(feature = "kept")]
            called: false,
        }
    }

    /// The same, with somebody who has to know where the directories are.
    #[must_use]
    pub fn followed_by(mut self, follower: &'t dyn Follow) -> Self {
        self.follower = Some(follower);
        self
    }

    /// The same, which keeps `/services` too.
    #[must_use]
    pub fn with_services(mut self, services: Services) -> Self {
        self.services = services;
        self
    }

    /// When the next change of `/services` is due.
    fn services_due(&self) -> Option<u64> {
        let can = self.tree.is_ready() && !self.tree.has_given_up();
        self.services.due().filter(|_| can)
    }

    /// Makes the next one.
    fn fill(&mut self) {
        let wanted = self.services.wanted(self.tree);
        let made = match wanted {
            Ok(Some(Wanted::Directory)) => self.change(|c| c.make_directory(DirId::ROOT, NAME)),
            Ok(Some(Wanted::Entry(dir, name, id))) => self.change(|c| c.link(dir, name, &id)),
            Ok(Some(Wanted::Gone(dir, name))) => self.change(|c| c.unlink(dir, name, false)),
            Ok(None) | Err(_) => Ok(()),
        };
        let now = self.bells.kernel.now();
        let done = self.services.done(now, made.and(wanted));
        self.filled = done.or(self.filled);
    }

    /// What came of `/services`, once: it is as it should be, or why it is left
    /// as it is.
    pub fn take_filled(&mut self) -> Option<Result<(), Refused>> {
        self.filled.take()
    }

    /// Tells the one who follows, once there is something to tell.
    fn tell(&self) {
        let Some(follower) = self.follower else {
            return;
        };
        let tree = &*self.tree;
        if !tree.is_ready() || tree.has_given_up() {
            return;
        }
        let mut all = tree.all().filter_map(|dir| {
            let above = tree.ancestors(dir).next();
            Some(Stored {
                id: public_id(tree, dir)?,
                parent: above.and_then(|above| public_id(tree, above)),
                usable: tree.len(dir).is_some(),
            })
        });
        follower.follow(&mut all);
    }

    /// Makes a change, and tells everybody but its client.
    fn change(
        &mut self,
        make: impl FnOnce(&mut Changes<'_, B>) -> Result<Changed, Refused>,
    ) -> Result<(), Refused> {
        let made = make(&mut self.tree.with(&mut self.backing));
        match &made {
            Ok(c) => {
                self.tell();
                self.wake(c.iter());
            }
            // Those that the change may have broken, and any that were.
            Err(Refused::StorageFailed) => {
                self.tell();
                self.wake(self.tree.unusable().map(|(d, _)| d));
            }
            Err(_) => {}
        }
        made.map(|_| ())
    }

    /// Whether a client has called a method of any object here. What the root
    /// server asks, with a mint or whether the service lives, is none.
    #[cfg(feature = "kept")]
    pub fn is_used(&self) -> bool {
        self.called
    }

    pub fn tree(&self) -> &Tree {
        self.tree
    }

    pub fn backing(&self) -> &B {
        &self.backing
    }

    /// The same, to be asked what went wrong (`Kept::trouble`). Between two
    /// turns nothing of it is under way.
    pub fn backing_mut(&mut self) -> &mut B {
        &mut self.backing
    }

    /// Whether the program has to end itself now, since only another run can
    /// read what is stored:
    ///
    /// - Nobody knows whether a commit was made. The client of that change is
    ///   answered first, so the program looks after each message.
    /// - Or a directory at which the store failed can be read again
    ///   ([`Told::ReadAgain`]).
    pub fn must_end(&self) -> bool {
        self.tree.is_unsure() || self.again
    }

    /// How many more directories can be watched now.
    pub fn free_watches(&self) -> usize {
        self.watched.free()
    }

    /// Wakes whoever watches these directories.
    fn wake(&self, dirs: impl Iterator<Item = DirId>) {
        for d in dirs {
            self.watched.changed(&self.bells, d.raw());
        }
    }

    /// Makes the next piece of the start (`start`'s module docs). It may take
    /// as long as a change.
    pub fn go_on(&mut self, start: &mut Start, authority: &mut impl Authority) -> Told
    where
        B: Search,
    {
        let kernel = &self.bells.kernel;
        let now = || kernel.now();
        let told = start.piece(self.tree, &mut self.backing, authority, now);
        self.again |= matches!(told, Told::ReadAgain(_));
        if matches!(told, Told::Ready { .. }) {
            self.tell();
        }
        told
    }
}

impl<K: Kernel, B: Backing> Source for Directories<'_, '_, K, B> {
    fn pull(&mut self, cookie: u64, after: u64, out: &mut BatchWriter<'_>) -> Pulled {
        let cookie = Cookie::from_raw(cookie);
        let of = self.watched.collection(cookie).map(DirId::from_raw);
        match of.and_then(|d| self.tree.feed(d)) {
            Some((rows, history)) => feed::pull(rows, history, cookie, after, out),
            None => Pulled::End(EndReason::CLOSED),
        }
    }

    fn ended(&mut self, cookie: u64) {
        self.watched.ended(Cookie::from_raw(cookie));
    }
}

impl<K: Kernel, B: Backing> Service<CSlot> for Directories<'_, '_, K, B> {
    /// The desktop manager lends a person's sessions to programs.
    fn copies_are_loans(&self) -> bool {
        true
    }

    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        #[cfg(feature = "kept")]
        if served != LIFECYCLE {
            self.called = true;
        }
        let object = host.session().object;
        let mut on = On {
            dir: directory_of(self.tree, &object),
            is_somebodys: is_somebodys(&object),
            service: self,
            host,
        };
        match served {
            DIRECTORY => directory::dispatch(&mut on, req, resp),
            COLLECTION => collection::dispatch(&mut on, req, resp),
            LIFECYCLE => lifecycle::dispatch(&mut Idle, req, resp),
            _ => {
                let what = Described::new(on.service.tree, &object);
                base::dispatch(&mut Base::new(what, object), req, resp);
            }
        }
    }
}

/// A turn of a program's loop: a message, or the next piece of the start once
/// nobody calls or enough were served ([`Start::served`]). When the start is
/// over it waits for the next message, as [`Server::turn`] does, but that a
/// directory at which the store failed is looked at from time to time. `buf`
/// is as for that. Before it waits, the one who decides binds does a piece of
/// what is due for it ([`Server::tend`]).
///
/// The program ends itself when [`Directories::must_end`] says so after it.
pub fn turn<'s, K: Kernel, B: Search, A: Authorizer>(
    names: &mut Names<'s, K, A>,
    service: &mut Directories<'_, 's, K, B>,
    start: &mut Start,
    authority: &mut impl Authority,
    buf: &mut [u8],
) -> (Turn, Told) {
    let tend = names.tend(service);
    let due = [start.due(), tend, service.services_due()];
    let due = due.into_iter().flatten().min();
    let turn = names.turn_until(service, buf, due);
    let piece = match turn {
        Turn::TimedOut => {
            let now = service.bells.kernel.now();
            start.due().is_some_and(|due| due <= now)
        }
        Turn::Message => start.served(service.bells.kernel.now()),
        Turn::Advance(_) | Turn::Stop(_) => false,
    };
    if service.tree.next_failed(None).is_some() {
        start.has_failed(service.bells.kernel.now());
    }
    let told = if piece && !service.must_end() {
        service.go_on(start, authority)
    } else {
        Told::Nothing
    };
    let now = service.bells.kernel.now();
    if service.services_due().is_some_and(|due| due <= now) && !service.must_end() {
        service.fill();
    }
    (turn, told)
}

/// One request on a session of a directory.
struct On<'v, 't, 's, K, B> {
    dir: DirId,
    /// The session rests on somebody's right (module docs).
    is_somebodys: bool,
    service: &'v mut Directories<'t, 's, K, B>,
    host: &'v mut dyn Host<CSlot>,
}

/// The action groups of `aspis.directory` that a session has: those of which
/// it has every method there is at its minor. A group with none yet at that
/// minor isn't the session's, since a new session may speak a later one.
fn groups_of(s: &Session) -> Groups {
    let meta = &directory::META;
    let mut bits = 0;
    for (i, g) in meta.groups.iter().enumerate() {
        let methods = meta.methods.iter().enumerate();
        let of = methods.filter(|(_, m)| m.since <= s.minor && m.groups.contains(g));
        let mut has = of.map(|(place, _)| s.granted.contains(place)).peekable();
        if has.peek().is_some() && has.all(|h| h) {
            bits |= 1 << i;
        }
    }
    Groups::Some(bits)
}

/// Whether a session may look names up, and so go below its own directory.
fn may_look_up(s: &Session) -> bool {
    let mut all = directory::META.methods.iter();
    let walk = all.position(|m| m.number == methods::walk::NUMBER);
    walk.is_some_and(|place| s.granted.contains(place))
}

/// A new session on a directory, or where the path leads instead.
type Opens<'a> = (types::Opened<'a>, Option<CapArg<'a, CSlot>>);

impl<K: Kernel, B: Backing> On<'_, '_, '_, K, B> {
    /// Refuses to go below the session's directory without the group
    /// `lookup`. It is said before the path is looked at, so the answer tells
    /// nothing of what is there.
    fn goes_down<'a>(&self, goes: bool) -> Result<(), Fail<'a, Error<'a>>> {
        if !goes || may_look_up(self.host.session()) {
            return Ok(());
        }
        Err(Fail::rpc(not_granted()))
    }

    /// Resolves a path, and opens a session of this interface on the
    /// directory that it leads to.
    fn open_at(
        &mut self,
        path: &[u8],
        served: u8,
        groups: Groups,
    ) -> Result<Opens<'_>, Fail<'_, Error<'_>>> {
        let way = Way {
            tree: self.service.tree,
            is_somebodys: self.is_somebodys,
        };
        let w = match way.go(self.dir, path).map_err(fail)? {
            Gone::Through(at) => return Ok((types::Opened::Elsewhere(at), None)),
            Gone::To(w) => w,
        };
        let dir = match w.found {
            Found::Directory(d) => d,
            Found::Link { kind, target } => {
                let at = at_link(kind, target, w.consumed);
                return Ok((types::Opened::Link(at), None));
            }
            Found::Object(_) => {
                let consumed = w.consumed;
                let in_to = false;
                return Err(fail(Refused::NotADirectory { consumed, in_to }));
            }
        };
        let label = self.host.session().label;
        let object = match way.id(dir) {
            Some(id) if self.is_somebodys => Object::Id(id),
            _ => dir.into(),
        };
        let session = self.host.issue_within(Issue {
            served,
            groups,
            object,
            label: label.as_str(),
        });
        let cap = session.map_err(|e| {
            Fail::rpc(match e {
                NotMade::Limit(l) => l.error(),
                NotMade::Port(e) => e.error,
                NotMade::NotLive | NotMade::NotServed | NotMade::TooMany => internal(),
            })
        })?;
        let here = types::Here {
            object: way.id(dir),
            unknown_: u(),
        };
        Ok((types::Opened::Directory(here), Some(CapArg::Move(cap))))
    }
}

/// What [`Way::go`] came to.
enum Gone<'t> {
    To(Walked<'t>),
    /// A directory, and there is more of the path.
    Through(types::AtOther<'t>),
}

/// The tree, as a session sees it.
#[derive(Clone, Copy)]
struct Way<'t> {
    tree: &'t Tree,
    is_somebodys: bool,
}

impl<'t> Way<'t> {
    /// The ID that the session hears of a directory.
    fn id(self, dir: DirId) -> Option<[u8; 32]> {
        if self.is_somebodys {
            public_id(self.tree, dir)
        } else {
            self.tree.id(dir)
        }
    }

    /// Where a path leads from here, as far as the session may see: one that
    /// rests on somebody's right stops at the first directory on the way.
    fn go(self, from: DirId, path: &[u8]) -> Result<Gone<'t>, Refused> {
        let first = components(path).next().map_or(path, |(name, _)| name);
        let consumed = first.len();
        if !self.is_somebodys || consumed == path.len() || !is_walk_path(path) {
            return self.tree.walk(from, path).map(Gone::To);
        }
        let w = self.tree.walk(from, first)?;
        match w.found {
            Found::Directory(d) => Ok(Gone::Through(types::AtOther {
                object: self.id(d).ok_or(Refused::Gone)?,
                consumed: consumed as u16,
                unknown_: u(),
            })),
            Found::Link { .. } => Ok(Gone::To(w)),
            Found::Object(_) => {
                let in_to = false;
                Err(Refused::NotADirectory { consumed, in_to })
            }
        }
    }
}

/// The kind, as `aspis.directory` has it. It takes the type from
/// `aspis.collection`, and its binding has a copy.
fn own_kind(kind: MemberKind) -> types::u1::MemberKind {
    types::u1::MemberKind(kind.0)
}

fn at_link(kind: MemberKind, target: &[u8], consumed: usize) -> types::AtLink<'_> {
    types::AtLink {
        kind: own_kind(kind),
        target: Bytes::Borrowed(target),
        consumed: consumed as u16,
        unknown_: u(),
    }
}

impl<K: Kernel, B: Backing> directory::Server for On<'_, '_, '_, K, B> {
    type Cap = CSlot;

    fn walk<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::walk::Request<'a>,
    ) -> Result<methods::walk::Reply<'a>, Fail<'a, Error<'a>>> {
        let way = Way {
            tree: self.service.tree,
            is_somebodys: self.is_somebodys,
        };
        let w = match way.go(self.dir, &req.path).map_err(fail)? {
            Gone::Through(at) => {
                return Ok(methods::walk::Reply {
                    result: types::Walked::Elsewhere(at),
                    unknown_: u(),
                });
            }
            Gone::To(w) => w,
        };
        let entry = |kind, object, directory| {
            types::Walked::Entry(types::Found {
                kind: own_kind(kind),
                object,
                directory,
                unknown_: u(),
            })
        };
        Ok(methods::walk::Reply {
            result: match w.found {
                Found::Directory(d) => entry(MemberKind::COLLECTION, way.id(d), true),
                Found::Object(id) => entry(MemberKind::OBJECT, Some(*id), false),
                Found::Link { kind, target } => {
                    types::Walked::Link(at_link(kind, target, w.consumed))
                }
            },
            unknown_: u(),
        })
    }

    fn open<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::open::Request<'a>,
    ) -> Result<methods::open::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, Error<'a>>> {
        if req.interface != directory::ID {
            return Err(Fail::rpc(RpcError::NoSuchInterface(rpc::NoSuchInterface {
                unknown_: u(),
            })));
        }
        let [s, ..] = &SERVED;
        version(s, &DIRECTORY_VERSIONS, req.major, req.min_minor)?;
        let groups = groups_of(self.host.session());
        let (result, session) = self.open_at(&req.path, DIRECTORY, groups)?;
        Ok(methods::open::Reply {
            result,
            minor: session.as_ref().map(|_| directory::MINOR),
            session,
            unknown_: u(),
        })
    }

    fn open_collection<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::open_collection::Request<'a>,
    ) -> Result<methods::open_collection::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, Error<'a>>> {
        let [_, s, ..] = &SERVED;
        version(s, &COLLECTION_VERSIONS, collection::MAJOR, req.min_minor)?;
        self.goes_down(!req.path.is_empty())?;
        let read = Groups::named(&collection::META, ["read"]).unwrap_or(Groups::Some(0));
        let (result, session) = self.open_at(&req.path, COLLECTION, read)?;
        Ok(methods::open_collection::Reply {
            result,
            minor: session.as_ref().map(|_| collection::MINOR),
            session,
            unknown_: u(),
        })
    }

    fn link<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::link::Request<'a>,
    ) -> Result<methods::link::Reply<'a>, Fail<'a, Error<'a>>> {
        let dir = self.dir;
        let made = self.service.change(|c| c.link(dir, &req.name, &req.object));
        made.map_err(fail)?;
        Ok(methods::link::Reply { unknown_: u() })
    }

    fn link_symbolic<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::link_symbolic::Request<'a>,
    ) -> Result<methods::link_symbolic::Reply<'a>, Fail<'a, Error<'a>>> {
        let dir = self.dir;
        let made = self
            .service
            .change(|c| c.link_symbolic(dir, &req.name, &req.target));
        made.map_err(fail)?;
        Ok(methods::link_symbolic::Reply { unknown_: u() })
    }

    fn link_variant<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::link_variant::Request<'a>,
    ) -> Result<methods::link_variant::Reply<'a>, Fail<'a, Error<'a>>> {
        let dir = self.dir;
        let made = self
            .service
            .change(|c| c.link_variant(dir, &req.name, &req.target));
        made.map_err(fail)?;
        Ok(methods::link_variant::Reply { unknown_: u() })
    }

    fn make_directory<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::make_directory::Request<'a>,
    ) -> Result<methods::make_directory::Reply<'a>, Fail<'a, Error<'a>>> {
        let dir = self.dir;
        let made = self.service.change(|c| c.make_directory(dir, &req.name));
        made.map_err(fail)?;
        Ok(methods::make_directory::Reply { unknown_: u() })
    }

    fn unlink<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::unlink::Request<'a>,
    ) -> Result<methods::unlink::Reply<'a>, Fail<'a, Error<'a>>> {
        let dir = self.dir;
        let made = self
            .service
            .change(|c| c.unlink(dir, &req.name, req.directory));
        made.map_err(fail)?;
        Ok(methods::unlink::Reply { unknown_: u() })
    }

    fn rename<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::rename::Request<'a>,
    ) -> Result<methods::rename::Reply<'a>, Fail<'a, Error<'a>>> {
        let goes = [&req.from, &req.to].iter().any(|p| p.contains(&b'/'));
        if goes && self.is_somebodys {
            return Err(Fail::rpc(not_granted()));
        }
        self.goes_down(goes)?;
        let dir = self.dir;
        let made = self.service.change(|c| c.rename(dir, &req.from, &req.to));
        made.map_err(fail)?;
        Ok(methods::rename::Reply { unknown_: u() })
    }

    fn mount<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::mount::Request<'a>,
    ) -> Result<methods::mount::Reply<'a>, Fail<'a, Error<'a>>> {
        let there = self.service.tree.check(self.dir);
        Err(fail(there.err().unwrap_or(Refused::Fixed)))
    }
}

impl<K: Kernel, B: Backing> collection::Server for On<'_, '_, '_, K, B> {
    type Cap = CSlot;

    fn list<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: listing::list::Request<'a>,
    ) -> Result<listing::list::Reply<'a>, Fail<'a, collection::errors::Error<'a>>> {
        let s = &mut *self.service;
        s.tree.check(self.dir).map_err(fail_plainly)?;
        let gone = || fail_plainly(Refused::Gone);
        let (rows, history) = s.tree.feed(self.dir).ok_or_else(gone)?;
        // No key is longer than the interface allows.
        s.page
            .fill(rows, history, req.after_key.as_deref(), req.limit)
            .map_err(|_| Fail::rpc(internal()))?;
        Ok(s.page.reply())
    }

    fn watch<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: listing::watch::Request<'a>,
    ) -> Result<Opened<listing::watch::Reply<'a>>, Fail<'a, collection::errors::Error<'a>>> {
        let s = &mut *self.service;
        s.tree.check(self.dir).map_err(fail_plainly)?;
        let gone = || fail_plainly(Refused::Gone);
        let history = s.tree.history(self.dir).ok_or_else(gone)?;
        let start = feed::start(history, req.after).map_err(|e| Fail::rpc(e.error()))?;
        let host = &mut *self.host;
        let open = |cookie, eventcount| host.open_stream(cookie, eventcount);
        let opened = s.watched.watch(&s.bells, self.dir.raw(), start, open);
        opened.map_err(|e| {
            if let NotOpened::Refused(_, copy) = &e {
                s.bells.space.discard(&s.bells.kernel, *copy);
            }
            Fail::rpc(match e {
                // There is a slot for every stream that all clients may have
                // ([`WATCHED`]), so this one has all of its own.
                NotOpened::Full => {
                    let maximum = LIMITS.streams.max.into();
                    let kind = LimitKind::STREAMS_PER_SESSION;
                    Limit { kind, maximum }.error()
                }
                e => e.error(),
            })
        })
    }
}
