// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The stand-in for the authorization service, as a process: `aspis.tree/1`
//! with its long answers, on the endpoint `tree`, from the realm that the
//! library makes. It is an entry of the boot test's tables `pdp-serves`,
//! `pdp-restore` and `pdp-production` (`tools/boot-manifest/src/test_pdp.rs`).
//!
//! 1. It gets the date. A node of the boot tests has no hardware clock, so if
//!    nobody knows the date yet, this program is the person who confirms one:
//!    the time service's floor, or [`EARLIEST`] if that is later.
//! 2. It signs its papers for that date, and every epoch's root.
//!    The variable `REALM` names one of the library's worlds, if it is to have
//!    another realm.
//! 3. It serves. **It has no tree until a client orders an epoch**
//!    (`org.example.orders`), a new run of it too.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
// An error is returned by value, as the generated server has it.
#![allow(clippy::result_large_err)]

#[cfg(not(aspis_test_build))]
compile_error!("test-tree is a test program: `cargo xtask boot-test` builds it");

extern crate alloc;

use alloc::{vec, vec::Vec};

use aspis_call::{
    authorize::{Bootstrap, Objects},
    limits::{Bound, Limits, Served, Table},
    loans::Loan,
    server::{Host, Service},
    session::Object,
    stream::BatchWriter,
    streams::{Pulled, Source as Streams},
};
use aspis_driver::{Process, limit, opts, say, with};
use aspis_interfaces::aspis::{
    authz::v1::types::Role,
    time::{control::v1 as control, v1 as time},
    tree::v1::{
        self as tree,
        errors::{Error, detail},
        methods::{changes, file, list, newest, prove, record, trust, wait_points},
    },
};
use aspis_rt::{
    heap::{Arenas, Heap},
    kernel::Memory,
    slots::CSlot,
    start::Start,
    untyped::Object as Kind,
    window::{Copier, Rw},
};
use aspis_session::{Binder, Buffer, Kernel, LongParts, Parts, Rt, Server, Turn, Want};
use aspis_test_tree::{MARKER, papers::EARLIEST, site::Site, texts::Fill, worlds::World};
use aspis_time::{Date, SECOND};
use aspis_tree::Path;
use aspis_tree_replica::source::{Part, Refused, Source};
use idl_rt::{
    cap::{CapArg, Rights},
    channel::{Ctx, Fail, Request, Responder},
    kernel::Slot,
    view::{Array, Bytes, Unknown},
};

/// The bindings of the program's own interface. The program has no `alloc`
/// feature, which they name.
#[allow(dead_code, unexpected_cfgs)]
mod interfaces {
    include!(concat!(env!("OUT_DIR"), "/interfaces.rs"));
}

use interfaces::org::example::orders::v1::{
    self as orders,
    methods::{hold_back, is_awaited, serve},
};

/// The realm's epochs and their records are 1 MiB, and an RSA key needs some
/// more. The records of the largest tree are 8 MiB, and while they are made into
/// pages they are there twice, with the tree's nodes. A page of the heap is
/// taken when it is first touched.
#[global_allocator]
static HEAP: Heap<{ 40 << 20 }, 0> = Heap::new(Arenas::new());

/// The endpoint that it serves on, by its name in the boot manifest.
const ENDPOINT: &str = "tree";

/// The pages of the longest answer.
const PAGES: u64 = 3;
const PAGE: u64 = 4_096;

static SERVED: [Served; 2] = [
    Served {
        meta: &tree::META,
        highest_minor: tree::MINOR,
    },
    Served {
        meta: &orders::META,
        highest_minor: orders::MINOR,
    },
];
/// The place of the test's own interface.
const ORDERS: u8 = 1;

/// For the policy decision point, and three clients.
const LIMITS: Limits = Limits {
    slots: 64,
    runtime_slots: 16,
    grants: 4,
    issued: 0,
    badges: Bound { floor: 2, max: 8 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 20,
        floor: 2,
        max: 8,
    },
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 4,
    cells_per_badge: 6,
    marks_per_badge: 0,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};
const SHARES: Table = Table {
    total: 6,
    floor: 1,
    max: 2,
};
type Tables<'s> = Server<'s, Rt, Bootstrap, 4, 5, 40, 0, 20, 0>;

// ---- What it answers --------------------------------------------------------

struct Desk {
    site: Site,
    kernel: Rt,
    /// Advances when `newest` would say something else, and the same to read.
    changed: CSlot,
    to_read: CSlot,
    /// Whether the caller's grant has the role of a replica.
    is_replica: bool,
    /// What the answer that is being written has.
    octets: Vec<u8>,
    more: Vec<u8>,
}

type No<'a> = Fail<'a, Error<'a>>;

fn no<'a>(refused: Refused, absent: Error<'a>) -> No<'a> {
    let unknown_ = Unknown::default();
    Fail::app(match refused {
        Refused::NotNow => Error::NotNow(detail::NotNow { unknown_ }),
        Refused::Moved(epoch) => Error::Moved(detail::Moved { epoch, unknown_ }),
        Refused::Gone => Error::Gone(detail::Gone { unknown_ }),
        Refused::Absent => absent,
    })
}

fn no_file<'a>() -> Error<'a> {
    let unknown_ = Unknown::default();
    Error::NoFile(detail::NoFile { unknown_ })
}

fn no_record<'a>() -> Error<'a> {
    let unknown_ = Unknown::default();
    Error::NoRecord(detail::NoRecord { unknown_ })
}

/// The path that a request names. One that isn't any path has no record.
fn path<'a>(octets: &Array<'_, u8, 33>) -> Result<Path, No<'a>> {
    let mut path = [0; Path::LEN];
    for (to, octet) in path.iter_mut().zip(octets.0.iter()) {
        *to = octet;
    }
    Path::from_octets(path).ok_or_else(|| Fail::app(no_record()))
}

impl Desk {
    fn begin<'a>(&self) -> Result<(), No<'a>> {
        let unknown_ = Unknown::default();
        let not_yours = || Fail::app(Error::NotYours(detail::NotYours { unknown_ }));
        self.is_replica.then_some(()).ok_or_else(not_yours)
    }

    fn keep(&mut self, part: Part) -> u32 {
        self.octets = part.octets;
        part.length
    }
}

impl tree::Server for Desk {
    type Cap = CSlot;

    fn newest<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: newest::Request<'a>,
    ) -> Result<newest::Reply<'a>, No<'a>> {
        self.begin()?;
        let newest = self.site.newest().map_err(|e| no(e, no_file()))?;
        let is_there = newest.root.is_some();
        self.octets = newest.root.unwrap_or_default();
        Ok(newest::Reply {
            root: is_there.then(|| Bytes::from(&self.octets[..])),
            current: newest.current,
            crl_number: newest.crl_number,
            unknown_: Unknown::default(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: wait_points::Request<'a>,
    ) -> Result<wait_points::Reply<'a, CapArg<'a, CSlot>>, No<'a>> {
        self.begin()?;
        Ok(wait_points::Reply {
            changed: CapArg::Share(&self.to_read),
            unknown_: Unknown::default(),
        })
    }

    fn changes<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: changes::Request<'a>,
    ) -> Result<changes::Reply<'a>, No<'a>> {
        self.begin()?;
        let part = self.site.changes(req.epoch, req.from);
        let length = self.keep(part.map_err(|e| no(e, no_file()))?);
        Ok(changes::Reply {
            part: Bytes::from(&self.octets[..]),
            length,
            unknown_: Unknown::default(),
        })
    }

    fn list<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: list::Request<'a>,
    ) -> Result<list::Reply<'a>, No<'a>> {
        self.begin()?;
        assert!(req.under.is_empty(), "a replica reads the whole tree");
        let after = req.after.as_ref().map(path).transpose()?;
        let page = self
            .site
            .list(req.epoch, after.map(|after| *after.as_octets()));
        let page = page.map_err(|e| no(e, no_file()))?;
        self.octets = page.items;
        Ok(list::Reply {
            items: Bytes::from(&self.octets[..]),
            more: page.more,
            unknown_: Unknown::default(),
        })
    }

    fn record<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: record::Request<'a>,
    ) -> Result<record::Reply<'a>, No<'a>> {
        self.begin()?;
        let part = self.site.record(req.epoch, &path(&req.path)?, req.from);
        let length = self.keep(part.map_err(|e| no(e, no_record()))?);
        Ok(record::Reply {
            part: Bytes::from(&self.octets[..]),
            length,
            unknown_: Unknown::default(),
        })
    }

    fn prove<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: prove::Request<'a>,
    ) -> Result<prove::Reply<'a>, No<'a>> {
        self.begin()?;
        let proved = self.site.prove(&path(&req.path)?);
        let proved = proved.map_err(|e| no(e, no_record()))?;
        let is_there = proved.record.is_some();
        self.more = proved.record.unwrap_or_default();
        self.octets = proved.proof;
        Ok(prove::Reply {
            epoch: proved.epoch,
            record: is_there.then(|| Bytes::from(&self.more[..])),
            proof: Bytes::from(&self.octets[..]),
            unknown_: Unknown::default(),
        })
    }

    fn trust<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: trust::Request<'a>,
    ) -> Result<trust::Reply<'a>, No<'a>> {
        self.begin()?;
        let trust = self.site.trust().map_err(|e| no(e, no_file()))?;
        self.octets = trust.certificate;
        Ok(trust::Reply {
            certificate: Bytes::from(&self.octets[..]),
            crl_number: trust.crl_number,
            crl_length: trust.crl_length,
            unknown_: Unknown::default(),
        })
    }

    fn file<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: file::Request<'a>,
    ) -> Result<file::Reply<'a>, No<'a>> {
        self.begin()?;
        let part = self.site.file(req.which, req.from);
        let length = self.keep(part.map_err(|e| no(e, no_file()))?);
        Ok(file::Reply {
            part: Bytes::from(&self.octets[..]),
            length,
            unknown_: Unknown::default(),
        })
    }
}

impl Desk {
    /// Serves the epoch, by whichever way `order` is, and tells every reader.
    fn orders<'a>(
        &mut self,
        epoch: u64,
        order: fn(&mut Site, u64) -> bool,
    ) -> Result<(), Fail<'a, orders::errors::Error<'a>>> {
        if !order(&mut self.site, epoch) {
            let last = self.site.last();
            let unknown_ = Unknown::default();
            let detail = orders::errors::detail::NoEpoch { last, unknown_ };
            return Err(Fail::app(orders::errors::Error::NoEpoch(detail)));
        }
        let advanced = self.kernel.advance(self.changed);
        assert!(advanced, "the kernel refuses the eventcount");
        Ok(())
    }
}

impl orders::Server for Desk {
    type Cap = CSlot;

    fn serve<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: serve::Request<'a>,
    ) -> Result<serve::Reply<'a>, Fail<'a, orders::errors::Error<'a>>> {
        self.orders(req.epoch, Site::serve)?;
        let unknown_ = Unknown::default();
        Ok(serve::Reply { unknown_ })
    }

    fn hold_back<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: hold_back::Request<'a>,
    ) -> Result<hold_back::Reply<'a>, Fail<'a, orders::errors::Error<'a>>> {
        self.orders(req.epoch, Site::hold_back)?;
        let unknown_ = Unknown::default();
        Ok(hold_back::Reply { unknown_ })
    }

    fn is_awaited<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: is_awaited::Request<'a>,
    ) -> Result<is_awaited::Reply<'a>, Fail<'a, orders::errors::Error<'a>>> {
        let awaited = self.site.is_awaited();
        let unknown_ = Unknown::default();
        Ok(is_awaited::Reply { awaited, unknown_ })
    }
}

/// The server is one object, which has no ID here.
struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

/// It has no streams.
impl Streams for Desk {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Desk {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        self.is_replica = host.session().role == Some(Role::REPLICA.0);
        if served == ORDERS {
            orders::dispatch(self, req, resp);
        } else {
            tree::dispatch(self, req, resp);
        }
    }
}

// ---- The date ---------------------------------------------------------------

/// The date, in seconds since 1970. It confirms one if there is none.
fn date(p: &Process<'_, '_>) -> i64 {
    let mut reader = aspis_time::client::Time::new(p.caller, p.named("time"));
    let by = |p: &Process<'_, '_>| {
        let kernel = &p.caller.kernel;
        kernel.now() + p.caller.timing.counts(20 * SECOND)
    };
    if let Ok(now) = reader.now(by(p)) {
        return seconds(now.time);
    }
    let floor = {
        let mut binder = Binder::new(p.caller, p.named("time"));
        let groups = ["read".into()];
        let want = Want {
            groups: Some(&groups),
            ..Want::all(&time::META, "test-tree")
        };
        let channel = binder.bind(&want, limit());
        let channel = channel.unwrap_or_else(|e| panic!("no time service: {e:?}"));
        let mut client = time::Client { channel };
        let unknown_ = Unknown::default();
        let status = client.status(&opts(), time::methods::status::Request { unknown_ });
        let floor = match status {
            Ok(status) => Date::try_from(status.floor),
            Err(e) => panic!("the time service's status: {e:?}"),
        };
        floor.unwrap_or_else(|e| panic!("no floor: {e:?}"))
    };
    let earliest = Date::from_nanos(i128::from(EARLIEST) * i128::from(SECOND));
    let earliest = earliest.unwrap_or_else(|e| panic!("no date: {e:?}"));
    let mut binder = Binder::new(p.caller, p.named("control"));
    let groups = ["confirm".into()];
    let want = Want {
        groups: Some(&groups),
        ..Want::all(&control::META, "test-tree")
    };
    let channel = binder.bind(&want, limit());
    let channel = channel.unwrap_or_else(|e| panic!("no control of the time: {e:?}"));
    let mut client = control::Client { channel };
    let request = control::methods::confirm::Request {
        time: floor.max(earliest).into(),
        at: p.caller.kernel.now(),
        go_back: false,
        unknown_: Unknown::default(),
    };
    if let Err(e) = client.confirm(&opts(), request) {
        panic!("the date isn't taken: {e:?}");
    }
    say!(p, "confirms the date");
    match reader.now(by(p)) {
        Ok(now) => seconds(now.time),
        Err(e) => panic!("no date after a confirmation: {e:?}"),
    }
}

fn seconds(date: Date) -> i64 {
    let seconds = date.as_nanos().div_euclid(i128::from(SECOND));
    seconds.try_into().unwrap_or(i64::MAX)
}

// ---- The process ------------------------------------------------------------

/// A buffer for one long answer.
fn buffer<'p>(p: &mut Process<'p, '_>) -> Buffer<'p, Rt> {
    let object = p.slot();
    if let Err(e) = p.start.untyped.make_memory(PAGES, &object) {
        panic!("no memory for a buffer: {e:?}");
    }
    let memory = Memory::from(Slot(object.address));
    let window = match Rw::map_in(p.addresses(PAGES), memory, 0) {
        Ok(window) => window,
        Err((_, e)) => panic!("no window onto a buffer: {e:?}"),
    };
    match Buffer::new(&p.caller.kernel, p.caller.space, object, window) {
        Ok(buffer) => buffer,
        Err(e) => panic!("no buffer: {e:?}"),
    }
}

fn run(p: &mut Process<'_, '_>) -> ! {
    core::hint::black_box(&MARKER);
    let now = date(p);
    let run = p.run.into();
    let site = match p.text("REALM") {
        "" => Site::new(now, run),
        "full" => Site::of(World::Full(Fill::Large), now, run),
        "full-many" => Site::of(World::Full(Fill::Many), now, run),
        other => panic!("no realm {other}"),
    };
    let site = match site {
        Ok(site) => site,
        Err(failed) => panic!("it can't make {}", failed.0),
    };
    let kernel = p.caller.kernel;
    let (changed, to_read) = (p.make(Kind::Eventcount), p.slot());
    if let Err(e) = kernel.copy(changed, to_read, Rights::READ) {
        panic!("no copy to read: {e:?}");
    }
    let mut desk = Desk {
        site,
        kernel,
        changed,
        to_read,
        is_replica: false,
        octets: Vec::new(),
        more: Vec::new(),
    };

    let mut buffers: Vec<_> = (0..SHARES.total).map(|_| buffer(p)).collect();
    let mut loans = vec![Loan::Free; buffers.len()];
    // No request is long.
    let long = LongParts {
        copier: Copier::new(p.addresses(PAGES + 1)),
        room: &mut [],
        buffers: &mut buffers,
        loans: &mut loans,
        shares: SHARES,
    };
    let parts = Parts {
        endpoint: p.named(ENDPOINT),
        reply: p.make(Kind::Reply),
        limits: LIMITS,
        epoch: p.run,
        served: &SERVED,
        long: Some(long),
    };
    let mut server: Tables<'_> = match Server::start(parts, p.caller, Bootstrap) {
        Ok(server) => server,
        Err(e) => panic!("the server doesn't start: {e:?}"),
    };
    let (core, port) = server.split();
    let minter: CSlot = match core.issue_minter(port) {
        Ok(minter) => minter.cap,
        Err(e) => panic!("no grant minter: {e:?}"),
    };
    if let Err(e) = p.manager().announce(CapArg::Move(minter), limit()) {
        panic!("announce: {e:?}");
    }
    say!(p, "run {} has a realm for {now} s", p.run);
    p.ready();
    // Room for the longest answer, with its header.
    let mut buf = vec![0; (PAGES * PAGE) as usize];
    loop {
        match server.turn(&mut desk, &mut buf) {
            Turn::Message => {}
            other => panic!("the server's turn: {other:?}"),
        }
    }
}

fn main(start: &mut Start<'_>) -> u64 {
    with(start, "test-tree", |p| run(p))
}

aspis_rt::entry!(main);
