// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The node manager on the fake kernel, with a client's process, and one other
//! process that stands for the time service, the IP server and the root server.
//! What those say is a script. A grant decides who may do what here, as the
//! check does it in a node: `std-programs/pdp-check/tests/node.rs` joins the
//! two. A count is a millisecond.

use std::{cell::RefCell, collections::VecDeque, rc::Rc};

use aspis_boot::badge::{Run, Writer};
use aspis_call::{
    MAX_INLINE,
    authorize::{Authorizer, Bootstrap, Objects},
    limits::{Bound, Limits, Served, Table, Timing},
    server::{Host, Service},
    session::Object,
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::{
    bind::grants::v1::{self as grants, methods as minting},
    font::v1 as font,
    kernel::log_ring::v1::types::Level as Rung,
    net::udp::v1 as udp,
    node::v1 as node,
    root::v1 as root,
    status::v1 as status,
    time::{control::v1 as control, v1 as time},
};
use aspis_node_manager::{
    Desk, Given, Others, Own, Told,
    logs::{Record, Ring, Unreadable},
    serve::{BUFFER, LIMITS, Outside, SERVED, SHARES, Sessions},
};
use aspis_object_id::{ObjectId, Uuid, well_known};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Binder, Buffer, Caller, Kernel, Long, LongParts, NotBound, Parts, Server, Session, Space, Stop,
    Turn, Until, Want,
    shown::BODY_LEN,
    testing::{Node, Thread},
};
use idl_rt::{
    cap::{CapArg, Rights},
    channel::{CallOptions, Ctx, Deadline, Fail, Request, Responder},
    error::RpcError,
    meta::InterfaceMeta,
    rpc::v1::errors::detail::Internal,
    view::{Array, Seq, Str, Unknown},
};

pub const HZ: u64 = 1_000;
/// The date at the count 0, in seconds since 1970.
pub const START: i64 = 1_800_000_000;
/// Calls that wait as long as they may.
pub const ASK: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

pub fn u() -> Unknown<'static> {
    Unknown::default()
}

/// The node that the tests' node manager stands for.
pub fn this_node() -> ObjectId {
    let mut authority = [7; 16];
    // An authority is a UUID of version 8.
    (authority[6], authority[8]) = (0x87, 0x87);
    well_known::node_object(Uuid::from_octets(authority)).expect("a node's object")
}

// ---- The other servers ------------------------------------------------------

/// How `confirm` ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirms {
    Number(u64),
    BeforeBuild(i64),
    /// Unless it may go back.
    BeforeFloor(i64),
    BadMoment,
    Loading,
    ClockMoved,
    /// An error that `confirm` doesn't declare for people.
    Internal,
}

/// What a process that serves the others says, until a test changes it.
pub struct Script {
    /// No date at all if false.
    pub has_date: bool,
    pub confirms: Confirms,
    /// Another shutdown's reason.
    pub under_way: Option<(root::types::Kind, root::types::Reason)>,
    pub entries: Vec<Shown>,
    /// Loaded fonts, beside the system's own, by their families.
    pub fonts: Vec<String>,
    /// So many more times they change while somebody reads their list.
    pub fonts_change: u32,
    /// Another font task runs.
    pub fonts_busy: bool,
    /// What becomes of a task, and why.
    pub font_task: Option<(u8, Option<u8>)>,
    /// The same of the process manager's programs. None if it doesn't answer.
    pub programs: Option<Vec<Shown>>,
    /// The root server's pages always go on where they began.
    pub is_stuck: bool,
    /// Every call that came, by its action.
    pub came: Vec<String>,
    /// So many calls take this long, before anything else is done.
    pub slow: VecDeque<u64>,
}

#[derive(Clone)]
pub struct Shown {
    pub name: String,
    pub since: Option<u64>,
    pub note: Option<String>,
    pub run: u16,
    pub ended: Option<String>,
}

impl Shown {
    pub fn named(name: &str) -> Shown {
        Shown {
            name: name.into(),
            since: Some(4_000),
            note: None,
            run: 1,
            ended: None,
        }
    }
}

pub struct Fakes {
    k: Thread,
    script: Rc<RefCell<Script>>,
    /// What the last answer is made of.
    page: Vec<Shown>,
    /// The call is on a session that the node manager bound itself, by its label. So
    /// a status is the process manager's, and not the root server's.
    is_programs: bool,
}

type Answer<'a, T, E> = Result<T, Fail<'a, E>>;

impl Fakes {
    fn came(&mut self, what: String) {
        self.script.borrow_mut().came.push(what);
        let slow = self.script.borrow_mut().slow.pop_front();
        self.k.node().pass(slow.unwrap_or(0));
    }
}

fn internal<'a, E>() -> Fail<'a, E> {
    Fail::rpc(RpcError::Internal(Internal { unknown_: u() }))
}

impl time::Server for Fakes {
    type Cap = CSlot;

    fn now<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: time::methods::now::Request<'a>,
    ) -> Answer<'a, time::methods::now::Reply<'a>, time::errors::Error<'a>> {
        panic!("the node manager asks for the status");
    }

    fn status<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: time::methods::status::Request<'a>,
    ) -> Answer<'a, time::methods::status::Reply<'a>, time::errors::Error<'a>> {
        self.came("time.status".into());
        let count = self.k.now();
        let has_date = self.script.borrow().has_date;
        let date = |count: u64| time::types::u1::Date {
            seconds: START + (count / HZ) as i64,
            nanos: (count % HZ) as u32 * 1_000_000,
        };
        Ok(time::methods::status::Reply {
            state: if has_date {
                time::types::State::SYNCHRONIZED
            } else {
                time::types::State::UNSET
            },
            time: has_date.then(|| date(count)),
            uncertainty: has_date.then_some(9),
            floor: date(0),
            unknown_: u(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: time::methods::wait_points::Request<'a>,
    ) -> Answer<'a, time::methods::wait_points::Reply<'a, CapArg<'a, CSlot>>, time::errors::Error<'a>>
    {
        panic!("the node manager waits for nothing");
    }
}

type Controls<'a, T> = Answer<'a, T, control::errors::Error<'a>>;

impl control::Server for Fakes {
    type Cap = CSlot;

    fn submit<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: control::methods::submit::Request<'a>,
    ) -> Controls<'a, control::methods::submit::Reply<'a>> {
        panic!("it is no clock");
    }

    fn clock<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: control::methods::clock::Request<'a>,
    ) -> Controls<'a, control::methods::clock::Reply<'a>> {
        self.came("control.clock".into());
        Ok(control::methods::clock::Reply {
            time: Some(control::types::u1::Date {
                seconds: START + 7,
                nanos: 8,
            }),
            at: 7_000,
            trusted: true,
            problem: Some(control::types::Problem::JUMPED),
            store: control::types::StoreState::FAILING,
            confirmed: 5,
            durable: 4,
            trust_stored: true,
            by_person: 0,
            network: control::types::NetworkState::OFF,
            hops: 0,
            unknown_: u(),
        })
    }

    fn confirm<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: control::methods::confirm::Request<'a>,
    ) -> Controls<'a, control::methods::confirm::Reply<'a>> {
        use control::errors::{Error, detail as e};

        let (seconds, at, back) = (req.time.seconds, req.at, req.go_back);
        self.came(format!("control.confirm {seconds} {at} {back}"));
        let date = |seconds| control::types::u1::Date { seconds, nanos: 5 };
        let unknown_ = u();
        let confirms = self.script.borrow().confirms;
        let number = match confirms {
            Confirms::Number(n) => n,
            Confirms::BeforeFloor(_) if back => 77,
            Confirms::BeforeFloor(floor) => {
                let floor = date(floor);
                let why = e::BeforeFloor { floor, unknown_ };
                return Err(Fail::app(Error::BeforeFloor(why)));
            }
            Confirms::BeforeBuild(build) => {
                let build = date(build);
                let why = e::BeforeBuild { build, unknown_ };
                return Err(Fail::app(Error::BeforeBuild(why)));
            }
            Confirms::BadMoment => {
                return Err(Fail::app(Error::BadMoment(e::BadMoment { unknown_ })));
            }
            Confirms::Loading => {
                return Err(Fail::app(Error::Loading(e::Loading { unknown_ })));
            }
            Confirms::ClockMoved => {
                return Err(Fail::app(Error::ClockMoved(e::ClockMoved { unknown_ })));
            }
            Confirms::Internal => return Err(internal()),
        };
        Ok(control::methods::confirm::Reply {
            number,
            unknown_: u(),
        })
    }

    fn agreed<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: control::methods::agreed::Request<'a>,
    ) -> Controls<'a, control::methods::agreed::Reply<'a>> {
        panic!("it is no time server");
    }

    fn trying<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: control::methods::trying::Request<'a>,
    ) -> Controls<'a, control::methods::trying::Reply<'a>> {
        panic!("it is no time server");
    }

    fn realm_says<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: control::methods::realm_says::Request<'a>,
    ) -> Controls<'a, control::methods::realm_says::Reply<'a>> {
        panic!("it isn't the realm");
    }
}

/// An address of the node's.
pub static ADDRESS: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
pub static DNS: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 53];

impl udp::Server for Fakes {
    type Cap = CSlot;

    fn state<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: udp::methods::state::Request<'a>,
    ) -> Answer<'a, udp::methods::state::Reply<'a>, udp::errors::Error<'a>> {
        self.came("udp.state".into());
        Ok(udp::methods::state::Reply {
            generation: 3,
            link_up: true,
            max_payload: 1_232,
            addresses: Seq::Owned(vec![udp::types::OwnAddress {
                address: Array(Seq::Slice(&ADDRESS)),
                state: udp::types::AddressState(2),
            }]),
            dns: Seq::Owned(vec![Array(Seq::Slice(&DNS))]),
            unknown_: u(),
        })
    }

    fn open<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: udp::methods::open::Request<'a>,
    ) -> Answer<'a, udp::methods::open::Reply<'a, CapArg<'a, CSlot>>, udp::errors::Error<'a>> {
        panic!("it only looks");
    }

    fn send<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: udp::methods::send::Request<'a>,
    ) -> Answer<'a, udp::methods::send::Reply<'a>, udp::errors::Error<'a>> {
        panic!("it only looks");
    }

    fn sent<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: udp::methods::sent::Request<'a>,
    ) -> Answer<'a, udp::methods::sent::Reply<'a>, udp::errors::Error<'a>> {
        panic!("it only looks");
    }

    fn receive<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: udp::methods::receive::Request<'a>,
    ) -> Answer<'a, udp::methods::receive::Reply<'a>, udp::errors::Error<'a>> {
        panic!("it only looks");
    }
}

impl status::Server for Fakes {
    type Cap = CSlot;

    fn entries<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: status::methods::entries::Request<'a>,
    ) -> Answer<'a, status::methods::entries::Reply<'a>, status::errors::Error<'a>> {
        let (who, kind) = match self.is_programs {
            true => ("programs", status::types::ServerKind::PROGRAM),
            false => ("status", status::types::ServerKind::SERVER),
        };
        self.came(format!("{who}.entries {}", req.from));
        let from = usize::from(req.from);
        let script = self.script.clone();
        let script = script.borrow();
        let all = match self.is_programs {
            true => script.programs.as_ref().ok_or_else(internal)?,
            false => &script.entries,
        };
        let left = all.get(from..).unwrap_or_default();
        let most = left.len().min(status::consts::MAX_PAGE as usize);
        self.page = left[..most].to_vec();
        let entry = |e: &'a Shown| status::types::Entry {
            name: Str::from(&*e.name),
            kind,
            state: status::types::ServerState::RUNNING,
            since: e.since,
            note: e.note.as_deref().map(Str::from),
            run: e.run,
            restarts: e.run.saturating_sub(1),
            ended: e.ended.as_deref().map(Str::from),
            unknown_: u(),
        };
        Ok(status::methods::entries::Reply {
            entries: Seq::Owned(self.page.iter().map(entry).collect()),
            next: if script.is_stuck && !self.is_programs {
                Some(req.from)
            } else {
                (left.len() > most).then(|| (from + most) as u16)
            },
            unknown_: u(),
        })
    }
}

impl root::Server for Fakes {
    type Cap = CSlot;

    fn shutdown<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: root::methods::shutdown::Request<'a>,
    ) -> Answer<'a, root::methods::shutdown::Reply<'a>, root::errors::Error<'a>> {
        assert_eq!(req.reason, root::types::Reason::OPERATOR);
        assert_eq!(req.within_ms, None);
        self.came(format!("root.shutdown {:?}", req.kind));
        match self.script.borrow().under_way {
            None => Ok(root::methods::shutdown::Reply { unknown_: u() }),
            Some((kind, reason)) => {
                let why = root::errors::detail::UnderWay {
                    kind,
                    reason,
                    unknown_: u(),
                };
                Err(Fail::app(root::errors::Error::UnderWay(why)))
            }
        }
    }

    fn pressed<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: root::methods::pressed::Request<'a>,
    ) -> Answer<'a, root::methods::pressed::Reply<'a>, root::errors::Error<'a>> {
        panic!("it is no power key");
    }
}

type OfFonts<'a, T> = Answer<'a, T, font::errors::Error<'a>>;

impl Fakes {
    fn begins<'a>(&mut self, what: String) -> OfFonts<'a, u32> {
        use font::errors::{Error, detail};

        self.came(what);
        if self.script.borrow().fonts_busy {
            return Err(Fail::app(Error::Busy(detail::Busy { unknown_: u() })));
        }
        Ok(70)
    }
}

/// Each page of the list has two fonts.
impl font::Server for Fakes {
    type Cap = CSlot;

    fn state<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: font::methods::state::Request<'a>,
    ) -> OfFonts<'a, font::methods::state::Reply<'a>> {
        self.came("font.state".into());
        let script = self.script.borrow();
        Ok(font::methods::state::Reply {
            generation: u64::from(script.fonts_change),
            fonts: 1 + script.fonts.len() as u8,
            checking: false,
            refused: 2,
            mono: "System".into(),
            sans: "System".into(),
            fallbacks: Seq::Slice(&[]),
            chosen: Some("Gone".into()),
            unknown_: u(),
        })
    }

    fn list<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: font::methods::list::Request<'a>,
    ) -> OfFonts<'a, font::methods::list::Reply<'a>> {
        use font::errors::{Error, detail};

        self.came(format!("font.list {}", req.from));
        let mut script = self.script.borrow_mut();
        assert_eq!(req.generation, u64::from(script.fonts_change));
        if script.fonts_change > 0 {
            script.fonts_change -= 1;
            return Err(Fail::app(Error::Changed(detail::Changed {
                generation: 0,
                unknown_: u(),
            })));
        }
        let all = ["System".to_string()].into_iter();
        let all: Vec<String> = all.chain(script.fonts.iter().cloned()).collect();
        let rest = all.get(usize::from(req.from)..).unwrap_or_default();
        let font = |(i, family): (usize, &String)| {
            let serial = u32::from(req.from) + i as u32;
            font::types::Font {
                serial,
                digest: Array(Seq::Slice(&[0; 64])),
                family: Str::Owned(family.clone()),
                weight: 400,
                italic: serial > 0,
                monospaced: true,
                units: 1_000,
                ascent: 800,
                descent: 200,
                advance: 500,
                cell: None,
                shipped: serial == 0,
                unknown_: u(),
            }
        };
        Ok(font::methods::list::Reply {
            fonts: Seq::Owned(rest.iter().take(2).enumerate().map(font).collect()),
            more: rest.len() > 2,
            unknown_: u(),
        })
    }

    fn chain<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: font::methods::chain::Request<'a>,
    ) -> OfFonts<'a, font::methods::chain::Reply<'a>> {
        panic!("the node manager draws nothing");
    }

    fn widths<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: font::methods::widths::Request<'a>,
    ) -> OfFonts<'a, font::methods::widths::Reply<'a>> {
        panic!("the node manager draws nothing");
    }

    fn outlines<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: font::methods::outlines::Request<'a>,
    ) -> OfFonts<'a, font::methods::outlines::Reply<'a>> {
        panic!("the node manager draws nothing");
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: font::methods::wait_points::Request<'a>,
    ) -> OfFonts<'a, font::methods::wait_points::Reply<'a, CapArg<'a, CSlot>>> {
        panic!("the node manager waits for nothing");
    }

    fn offers<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: font::methods::offers::Request<'a>,
    ) -> OfFonts<'a, font::methods::offers::Reply<'a>> {
        self.came(format!("font.offers {}", req.from));
        Ok(font::methods::offers::Reply {
            disk: font::types::DiskState::READY,
            files: Seq::Owned(vec![font::types::Offer {
                file: "a.ttf".into(),
                octets: 9,
                is_loaded: true,
                unknown_: u(),
            }]),
            more: true,
            unknown_: u(),
        })
    }

    fn load<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: font::methods::load::Request<'a>,
    ) -> OfFonts<'a, font::methods::load::Reply<'a>> {
        let by = req.by.is_some();
        let task = self.begins(format!("font.load {} {by} {:?}", &*req.file, req.at))?;
        Ok(font::methods::load::Reply {
            task,
            unknown_: u(),
        })
    }

    fn remove<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: font::methods::remove::Request<'a>,
    ) -> OfFonts<'a, font::methods::remove::Reply<'a>> {
        let task = self.begins(format!("font.remove {}", &*req.family))?;
        Ok(font::methods::remove::Reply {
            task,
            unknown_: u(),
        })
    }

    fn choose<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: font::methods::choose::Request<'a>,
    ) -> OfFonts<'a, font::methods::choose::Reply<'a>> {
        let task = self.begins(format!("font.choose {:?}", req.family.as_deref()))?;
        Ok(font::methods::choose::Reply {
            task,
            unknown_: u(),
        })
    }

    fn task<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: font::methods::task::Request<'a>,
    ) -> OfFonts<'a, font::methods::task::Reply<'a>> {
        use font::errors::{Error, detail};

        self.came(format!("font.task {}", req.task));
        let Some((progress, problem)) = self.script.borrow().font_task else {
            return Err(Fail::app(Error::NoTask(detail::NoTask { unknown_: u() })));
        };
        Ok(font::methods::task::Reply {
            progress: font::types::Progress(progress),
            problem: problem.map(font::types::FontProblem),
            family: Some("Mine".into()),
            unknown_: u(),
        })
    }
}

impl Objects for Fakes {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Local(0))
    }
}

impl Source for Fakes {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        panic!("there is no stream");
    }

    fn ended(&mut self, _: u64) {}
}

impl Service<CSlot> for Fakes {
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
        self.is_programs = host.session().label.as_str() == "node";
        match served {
            0 => time::dispatch(self, req, resp),
            1 => control::dispatch(self, req, resp),
            2 => udp::dispatch(self, req, resp),
            3 => status::dispatch(self, req, resp),
            4 => root::dispatch(self, req, resp),
            _ => font::dispatch(self, req, resp),
        }
    }
}

const fn serves(meta: &'static InterfaceMeta) -> Served {
    Served {
        meta,
        highest_minor: meta.minor,
    }
}

static OTHERS: [Served; 6] = [
    serves(&time::META),
    serves(&control::META),
    serves(&udp::META),
    serves(&status::META),
    serves(&root::META),
    serves(&font::META),
];

const THEIRS: Limits = Limits {
    slots: 80,
    runtime_slots: 16,
    grants: 2,
    issued: 0,
    badges: Bound { floor: 2, max: 16 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 24,
        floor: 2,
        max: 12,
    },
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 5,
    cells_per_badge: 6,
    marks_per_badge: 0,
    streams_per_session: 0,
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};
type Theirs = Server<'static, Thread, Bootstrap, 2, 3, 48, 0, 24, 0>;

// ---- The log ----------------------------------------------------------------

/// A line of the ring's.
#[derive(Clone, Debug)]
pub struct Written {
    pub number: u64,
    pub at: u64,
    pub level: Rung,
    pub tag: String,
    pub text: String,
}

/// The tag of an entry's second run.
pub fn tag(entry: usize) -> String {
    let run = Run { entry, run: 2 };
    format!("user:{:x}", Writer::Entry(run).badge().unwrap())
}

/// The kernel's ring, and the node manager's log. A record is ten octets long,
/// so its position is 10 times its number and 10.
#[derive(Default)]
pub struct Paper {
    pub ring: VecDeque<Written>,
    /// Written after so many reads of a record: what overwrites the oldest.
    pub busy: Option<(u32, Vec<Written>)>,
    pub is_broken: bool,
    /// How many records were read.
    pub read: usize,
    pub told: Vec<Told>,
}

#[derive(Clone, Default)]
pub struct Shared(pub Rc<RefCell<Paper>>);

impl Shared {
    pub fn write(&self, entry: Option<usize>, level: Rung, text: &str) {
        let mut paper = self.0.borrow_mut();
        let number = paper.ring.back().map_or(0, |w| w.number + 1);
        paper.ring.push_back(Written {
            number,
            at: number * 1_000,
            level,
            tag: entry.map_or("sched".into(), tag),
            text: text.into(),
        });
    }
}

impl Ring for Shared {
    fn read(
        &mut self,
        after: Option<u64>,
        each: &mut dyn FnMut(&Record<'_>) -> bool,
    ) -> Result<(), Unreadable> {
        let mut paper = self.0.borrow_mut();
        if paper.is_broken {
            return Err(Unreadable);
        }
        let mut after = after.unwrap_or(0);
        loop {
            if let Some((left, _)) = &mut paper.busy {
                if *left == 0 {
                    let new = paper.busy.take().unwrap().1;
                    // Each takes the place of an old one.
                    for w in new {
                        paper.ring.pop_front();
                        paper.ring.push_back(w);
                    }
                } else {
                    *left -= 1;
                }
            }
            let position = |w: &Written| w.number * 10 + 10;
            let next = paper.ring.iter().find(|w| position(w) > after).cloned();
            let Some(w) = next else { return Ok(()) };
            paper.read += 1;
            after = position(&w);
            let record = Record {
                position: after,
                number: w.number,
                at: w.at,
                level: w.level,
                tag: &w.tag,
                text: &w.text,
            };
            if !each(&record) {
                return Ok(());
            }
        }
    }
}

impl Outside for Shared {
    fn tell(&mut self, told: &Told) {
        self.0.borrow_mut().told.push(told.clone());
    }
}

// ---- The processes ----------------------------------------------------------

pub fn process(node: &Node, prefix: fn() -> Option<[u8; 8]>) -> Caller<'static, Thread> {
    let k = node.process();
    let space = Box::leak(Box::new(Space::new(&mut k.many_slots())));
    Caller {
        kernel: k,
        space,
        prefix,
        timing: Timing::at(HZ),
    }
}

/// The root server's part: it mints what each may do.
struct Minter {
    of: Caller<'static, Thread>,
    to: grants::Client<Session<'static, Thread>>,
    minted: u32,
}

impl Minter {
    fn new(node: &Node, server: &Caller<'static, Thread>, minter: CSlot) -> Minter {
        let of = process(node, || Some(*b"rootserv"));
        let its = of.kernel.slot(1);
        node.give((&server.kernel, minter), (&of.kernel, its), Rights(15), 0);
        server.space.discard(&server.kernel, minter);
        let channel = Session::new(&of, its, 0);
        Minter {
            of,
            to: grants::Client { channel },
            minted: 0,
        }
    }

    /// A grant for these groups of these interfaces, on this slot.
    fn gives(
        &mut self,
        node: &Node,
        to: &Thread,
        at: u64,
        object: Option<ObjectId>,
        allows: &[(&InterfaceMeta, &[&str])],
    ) -> CSlot {
        self.minted += 1;
        let number = self.minted;
        let req = minting::mint::Request {
            number,
            object: object.map(|o| o.octets()),
            role: None,
            label: "client".into(),
            remote: false,
            unknown_: u(),
        };
        let mut got = self.to.mint(&ASK, req).expect("a grant");
        let cap = got.caps.take(got.reply.grant).expect("a grant");
        let grant = to.slot(at);
        node.give((&self.of.kernel, cap), (to, grant), Rights(14), 0);
        for (meta, groups) in allows {
            let names: Vec<Str<'_>> = groups.iter().map(|g| (*g).into()).collect();
            let req = minting::allow::Request {
                number,
                allows: grants::types::Allowed {
                    interface: meta.id,
                    major: meta.major,
                    groups: Some(Seq::Slice(&names)),
                    unknown_: u(),
                },
                unknown_: u(),
            };
            self.to.allow(&ASK, req).expect("it is allowed");
        }
        grant
    }
}

fn session(
    of: &Caller<'static, Thread>,
    grant: CSlot,
    object: Option<ObjectId>,
    meta: &InterfaceMeta,
    groups: &[&str],
) -> Result<Session<'static, Thread>, &'static str> {
    let names: Vec<Str<'_>> = groups.iter().map(|g| (*g).into()).collect();
    let want = Want {
        object: object.map(|o| o.octets()),
        groups: Some(&names),
        ..Want::all(meta, "client")
    };
    let mut binder = Binder::new(of, grant);
    binder.bind(&want, Until::Never).map_err(|e| match e {
        NotBound::Call(e) => e.rpc().and_then(|e| e.name()).unwrap_or("?"),
        NotBound::Short { .. } => "short",
    })
}

pub struct World {
    pub node: Node,
    pub script: Rc<RefCell<Script>>,
    pub paper: Shared,
    pub own: Own,
    /// The node manager's process, and the other servers'.
    #[allow(dead_code)] // Not every test has it go wrong.
    pub manager: Caller<'static, Thread>,
    others: Caller<'static, Thread>,
    theirs: Rc<RefCell<Theirs>>,
    fakes: Rc<RefCell<Fakes>>,
    minter: Minter,
    /// Does what the node manager's check has due, and says when the next is.
    #[allow(dead_code)] // A grant has nothing due.
    pub tend: Rc<dyn Fn() -> Option<u64>>,
}

const ENDPOINT: u64 = 3;
const REPLY: u64 = 4;
const PAGES: usize = BUFFER.div_ceil(4_096);

impl World {
    /// A node whose node manager asks nobody: a grant alone says who may do
    /// what.
    #[allow(dead_code)] // Where there is a real check it isn't used.
    pub fn new() -> World {
        let node = Node::new();
        let manager = process(&node, || Some(*b"nodemanr"));
        World::on(node, manager, 1, |_| Bootstrap)
    }

    /// The same with this process as the node manager's, whose slots from `at`
    /// on are free, and with the check that `guard` makes.
    pub fn on<U: Authorizer + 'static>(
        node: Node,
        manager: Caller<'static, Thread>,
        at: u64,
        guard: impl FnOnce(&Own) -> U,
    ) -> World {
        let script = Rc::new(RefCell::new(Script {
            has_date: true,
            confirms: Confirms::Number(6),
            under_way: None,
            entries: ["memory", "names", "time"].map(Shown::named).to_vec(),
            fonts: ["Mine", "Yours"].map(String::from).to_vec(),
            fonts_change: 0,
            fonts_busy: false,
            font_task: Some((2, None)),
            programs: Some(Vec::new()),
            is_stuck: false,
            came: Vec::new(),
            slow: VecDeque::new(),
        }));

        let others = process(&node, || Some(*b"thefakes"));
        let fakes = Rc::new(RefCell::new(Fakes {
            k: others.kernel.clone(),
            script: script.clone(),
            page: Vec::new(),
            is_programs: false,
        }));
        let (theirs, minter) = begin_others(&others, 1);
        let theirs = Rc::new(RefCell::new(theirs));
        serve_others(&node, &others, &theirs, &fakes);

        let mut to_others = Minter::new(&node, &others, minter);
        let k = &manager.kernel;
        let allows: [(&InterfaceMeta, &[&str]); 4] = [
            (&status::META, &["read"]),
            (&time::META, &["read"]),
            (&control::META, &["confirm"]),
            (&udp::META, &["observe"]),
        ];
        let grant = to_others.gives(&node, k, at, None, &allows);
        // A grant is for four interfaces at the most, so the fonts' is here.
        let allows: [(&InterfaceMeta, &[&str]); 3] = [
            (&status::META, &["read"]),
            (&root::META, &["shutdown"]),
            (&font::META, &["read", "change"]),
        ];
        let to_root = to_others.gives(&node, k, at + 1, None, &allows);
        let given = |meta, group| session(&manager, to_root, None, meta, &[group]).unwrap();
        let given = Given {
            time: grant,
            control: grant,
            network: grant,
            fonts: Some(to_root),
            status: given(&status::META, "read"),
            root: given(&root::META, "shutdown"),
            programs: Some(grant),
        };
        let own = Own {
            node: this_node(),
            who: Rc::default(),
        };
        let paper = Shared::default();
        let desk = Desk::new(&own, Others::new(&manager, given), paper.clone());

        let (endpoint, reply) = (manager.kernel.slot(at + 2), manager.kernel.slot(at + 3));
        manager.kernel.endpoint(endpoint);
        manager.kernel.reply_object(reply);
        let k = &manager.kernel;
        let buffers = (0..u64::from(SHARES.total)).map(|n| {
            let at = k.slot(at + 4 + n);
            k.memory(at, PAGES);
            let window = k.map(at, 0, PAGES as u64, true).unwrap();
            Buffer::new(k, manager.space, at, window).unwrap()
        });
        let buffers: Vec<_> = buffers.collect();
        let long = LongParts {
            copier: k.copier(PAGES as u64 + 1),
            room: Vec::leak(vec![0; BODY_LEN]),
            buffers: Vec::leak(buffers),
            loans: Vec::leak(vec![aspis_call::loans::Loan::Free; SHARES.total as usize]),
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
        let guard = guard(&own);
        let mut server: Sessions<'static, U, Thread> =
            Server::start(parts, &manager, guard).expect("it starts");
        let (core, port) = server.split();
        let minter = core.issue_minter(port).unwrap().cap;
        let minter = Minter::new(&node, &manager, minter);
        let both = Rc::new(RefCell::new((server, desk)));
        let turns = both.clone();
        node.serve(&manager.kernel, endpoint, move || {
            let (server, desk) = &mut *turns.borrow_mut();
            match server.turn(desk, &mut [0; BUFFER]) {
                Turn::Message | Turn::Stop(Stop::Canceled) => {}
                other => panic!("{other:?}"),
            }
        });
        World {
            node,
            script,
            paper,
            own,
            manager,
            others,
            theirs,
            fakes,
            minter,
            tend: Rc::new(move || {
                let (server, desk) = &mut *both.borrow_mut();
                server.tend(desk)
            }),
        }
    }

    pub fn came(&self) -> Vec<String> {
        std::mem::take(&mut self.script.borrow_mut().came)
    }

    pub fn told(&self) -> Vec<Told> {
        std::mem::take(&mut self.paper.0.borrow_mut().told)
    }

    /// The time service, the IP server and the font service have lost their sessions, as after a
    /// restart. Their grants stay good.
    pub fn others_restart(&self) {
        let mut theirs = self.theirs.borrow_mut();
        let (core, port) = theirs.split();
        for served in [0, 1, 2, 5] {
            let fakes = &mut *self.fakes.borrow_mut();
            core.end_sessions_on(&Object::Local(0), served, fakes, port);
        }
    }

    /// The root server has lost its sessions, which it never does.
    pub fn root_server_forgets(&self) {
        let mut theirs = self.theirs.borrow_mut();
        let (core, port) = theirs.split();
        for served in 3..5 {
            let fakes = &mut *self.fakes.borrow_mut();
            core.end_sessions_on(&Object::Local(0), served, fakes, port);
        }
    }

    /// The other servers take no calls, until they do again.
    pub fn others_stop(&self) {
        let k = &self.others.kernel;
        self.node.stop(k, k.slot(ENDPOINT));
    }

    pub fn others_go_on(&self) {
        serve_others(&self.node, &self.others, &self.theirs, &self.fakes);
    }

    /// Gives this process a grant on every method of the node's, in this slot.
    #[allow(dead_code)] // Without a real check nobody gets that much.
    pub fn grants_all(&mut self, to: &Thread, at: u64) -> CSlot {
        let allows = [(&node::META, node::META.groups)];
        (self.minter).gives(&self.node, to, at, None, &allows)
    }

    /// A client whose grant has these groups of the node's.
    #[allow(dead_code)] // With a real check a client shows tokens.
    pub fn client(&mut self, groups: &[&str]) -> Client {
        let of = process(&self.node, || Some(*b"client01"));
        let node = Some(this_node());
        let allows = [(&node::META, groups)];
        let grant = (self.minter).gives(&self.node, &of.kernel, 1, node, &allows);
        Client { of, grant }
    }

    /// A session with these groups, of somebody who may use them.
    #[allow(dead_code)] // As above.
    pub fn may(&mut self, groups: &[&str]) -> node::Client<Session<'static, Thread>> {
        self.client(groups).bind(groups).unwrap()
    }
}

fn begin_others(of: &Caller<'static, Thread>, epoch: u16) -> (Theirs, CSlot) {
    let k = &of.kernel;
    let (endpoint, reply) = (k.slot(ENDPOINT), k.slot(REPLY));
    k.endpoint(endpoint);
    k.reply_object(reply);
    let parts = Parts {
        endpoint,
        reply,
        limits: THEIRS,
        epoch,
        served: &OTHERS,
        long: None,
    };
    let mut server: Theirs = Server::start(parts, of, Bootstrap).expect("they start");
    let (core, port) = server.split();
    let minter = core.issue_minter(port).unwrap().cap;
    (server, minter)
}

fn serve_others(
    node: &Node,
    of: &Caller<'static, Thread>,
    theirs: &Rc<RefCell<Theirs>>,
    fakes: &Rc<RefCell<Fakes>>,
) {
    let (theirs, fakes) = (theirs.clone(), fakes.clone());
    node.serve(&of.kernel, of.kernel.slot(ENDPOINT), move || {
        let fakes = &mut *fakes.borrow_mut();
        match theirs.borrow_mut().turn(fakes, &mut [0; MAX_INLINE]) {
            Turn::Message | Turn::Stop(Stop::Canceled) => {}
            other => panic!("{other:?}"),
        }
    });
}

pub struct Client {
    pub of: Caller<'static, Thread>,
    pub grant: CSlot,
}

impl Client {
    pub fn bind(
        &self,
        groups: &[&str],
    ) -> Result<node::Client<Session<'static, Thread>>, &'static str> {
        let k = &self.of.kernel;
        let mut session = session(&self.of, self.grant, Some(this_node()), &node::META, groups)?;
        // For the long answers.
        let long = Long {
            copier: k.copier(PAGES as u64 + 1),
            answer: Vec::leak(vec![0; BUFFER]),
            out: None,
        };
        assert!(session.set_long(Some(long)).is_none());
        Ok(node::Client { channel: session })
    }
}
